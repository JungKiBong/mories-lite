"""Multi-Agent Collaborative Memory Conflict Detection & Fail-Closed Resolution.

When multiple agents (coordinator, verifier, architect, worker, external) write
conflicting claims into the same namespace, this module detects contradictions
deterministically (structured spec + optional Conformal NLI scorer) and issues
non-destructive resolution proposals plus 0-token, 0-PII metadata handoff payloads.

Fail-Closed invariants:
  1. Zero auto-mutation (`auto_mutated=False`): active memories are never silently
     overwritten or deleted; every outcome is a `propose_supersede` or
     `escalate_human_review` proposal.
  2. Protected anchors (`PROTECTED_LABELS`: `ConstitutionalAnchor`, `FlashbulbMemory`)
     always escalate to `escalate_human_review` regardless of policy.
  3. Zero plaintext / zero PII handoff payloads (`<= 4096` UTF-8 bytes) validated
     against `hooks.validate_zero_pii_event`.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
import hashlib
import json
import logging
import math
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import dream_audit
from . import hooks

logger = logging.getLogger("mories_lite.collab_conflict")

VALID_RESOLUTION_POLICIES: frozenset[str] = frozenset({
    "authority_weighted_quorum",
    "bitemporal_recency_nli",
    "strict_human_escalation",
})

DEFAULT_AUTHORITY_WEIGHTS: Dict[str, float] = {
    "coordinator": 3.0,
    "verifier": 2.5,
    "architect": 2.0,
    "worker": 1.0,
    "external": 0.5,
}

PROTECTED_LABELS: frozenset[str] = frozenset({
    "ConstitutionalAnchor",
    "FlashbulbMemory",
    "constitutional_anchor",
    "flashbulb_memory",
})

ELEVATED_ROLES: frozenset[str] = frozenset({"coordinator", "verifier"})
DEFAULT_CONTRADICTION_THRESHOLD = 0.72
DEFAULT_CONTRADICTION_MARGIN = 0.20
DEFAULT_TOPICAL_OVERLAP_MIN = 0.15
AUTHORITY_QUORUM_MIN_MARGIN = 1.0

MAX_HANDOFF_PAYLOAD_BYTES = 4096
MAX_HANDOFF_ITEM_IDS = 32
MAX_CONTENT_CHARS = 8192

_ENCRYPTED_MARKER_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_])(?:ENC|VAULT|CIPHERTEXT|FERNET):|\[E2EE_ENCRYPTED_VAULT_PAYLOAD\])"
)
VALID_RECOMMENDED_ACTIONS: frozenset[str] = frozenset({
    "propose_supersede",
    "escalate_human_review",
})
_FORBIDDEN_HANDOFF_KEYS: frozenset[str] = frozenset({
    "verbatim_text",
    "content",
    "plaintext",
    "raw_text",
    "body",
    "pii",
    "secret",
    "password",
    "summary_markdown",
    "working_state",
})

_ID_RE = re.compile(r"\A[A-Za-z0-9_.:-]{1,128}\Z")
_AGENT_ID_RE = re.compile(r"\A[A-Za-z0-9_.:@-]{1,128}\Z")
_NS_RE = re.compile(r"\A[A-Za-z0-9_.:/-]{1,128}\Z")
_ROLE_RE = re.compile(r"\A[a-z0-9_.-]{1,64}\Z")
_REASON_CODE_RE = re.compile(r"\A[A-Za-z0-9_.:/-]{1,128}(?:[,;][A-Za-z0-9_.:/-]{1,128}){0,7}\Z")
_PII_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PII_PHONE_RE = re.compile(r"(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{2,4}\)?[-.\s]?)\d{3,4}[-.\s]?\d{4}")
_PROTECTED_LABELS_CANONICAL: frozenset[str] = frozenset(
    re.sub(r"[\s_-]+", "", lbl.lower()) for lbl in PROTECTED_LABELS
)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _clean_ident(value: Any, field: str, *, pattern: re.Pattern[str] = _ID_RE) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or ".." in value
        or _has_control_chars(value)
        or not pattern.fullmatch(value)
    ):
        raise ValueError(f"Invalid {field}")
    return value


def _parse_iso_rfc3339(value: Any, field: str) -> Optional[Tuple[str, datetime]]:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field} must be an ISO/RFC3339 string or None")
    raw = value.strip()
    if not raw:
        return None
    if _has_control_chars(raw) or len(raw) > 64:
        raise ValueError(f"Invalid {field}")
    norm_input = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    try:
        dt = datetime.fromisoformat(norm_input)
    except ValueError as exc:
        raise ValueError(f"Invalid ISO/RFC3339 timestamp in {field}") from exc
    dt_utc = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return dt_utc.isoformat().replace("+00:00", "Z"), dt_utc


def _tokenize_topic(text: str) -> set[str]:
    return set(dream_audit._tokenize_topic(text))


def _is_protected_claim(claim: Mapping[str, Any]) -> bool:
    labels = claim.get("labels") or ()
    for lbl in labels:
        s = str(lbl).strip()
        if s in PROTECTED_LABELS or re.sub(r"[\s_-]+", "", s.lower()) in _PROTECTED_LABELS_CANONICAL:
            return True
    return False


def _parse_nli_score_value(score: Any, field: str, default: float) -> float:
    if not isinstance(score, Mapping):
        raise ValueError("invalid_non_finite_nli_score")
    raw = score.get(field, default)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError("invalid_non_finite_nli_score")
    val = float(raw)
    if not math.isfinite(val):
        raise ValueError("invalid_non_finite_nli_score")
    return val


def _validate_unit_float(value: Any, field: str, *, low: float = 0.0, high: float = 1.0) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field} must be a finite number between {low} and {high}")
    fval = float(value)
    if not math.isfinite(fval) or fval < low or fval > high:
        raise ValueError(f"{field} must be a finite number between {low} and {high}")
    return fval


def normalize_agent_claim(raw: Mapping[str, Any]) -> Dict[str, Any]:
    """Validate and normalize an agent claim Fail-Closed."""
    if not isinstance(raw, Mapping):
        raise ValueError("Agent claim must be a mapping")

    item_id = _clean_ident(raw.get("item_id"), "item_id", pattern=_ID_RE)
    agent_id = _clean_ident(raw.get("agent_id"), "agent_id", pattern=_AGENT_ID_RE)

    raw_content = raw.get("content")
    if not isinstance(raw_content, str) or _has_control_chars(raw_content):
        raise ValueError("content must be a non-empty printable string without control characters")
    content = raw_content.strip()
    if not content:
        raise ValueError("content must be non-empty")
    if len(content) > MAX_CONTENT_CHARS:
        raise ValueError(f"content exceeds {MAX_CONTENT_CHARS} characters")
    if _ENCRYPTED_MARKER_RE.search(content):
        raise ValueError("Encrypted/opaque payload marker (ENC:/VAULT:/CIPHERTEXT:/FERNET:) is forbidden in content")

    raw_role = raw.get("role", "worker")
    if raw_role is None or (isinstance(raw_role, str) and not raw_role.strip()):
        role = "worker"
    else:
        if not isinstance(raw_role, str) or _has_control_chars(raw_role):
            raise ValueError("Invalid role")
        role = raw_role.strip().lower()
        if not _ROLE_RE.fullmatch(role):
            raise ValueError("Invalid role")

    raw_ns = raw.get("namespace", "default")
    if raw_ns is None or (isinstance(raw_ns, str) and not raw_ns.strip()):
        namespace = "default"
    else:
        namespace = _clean_ident(raw_ns, "namespace", pattern=_NS_RE)

    parsed_valid = _parse_iso_rfc3339(raw.get("valid_from"), "valid_from")
    parsed_updated = _parse_iso_rfc3339(raw.get("updated_at"), "updated_at")
    valid_from = parsed_valid[0] if parsed_valid else None
    updated_at = parsed_updated[0] if parsed_updated else None

    raw_conf = raw.get("confidence", 0.5)
    confidence = 0.5 if raw_conf is None else _validate_unit_float(raw_conf, "confidence", low=0.0, high=1.0)

    raw_ev = raw.get("evidence_ids")
    evidence_ids: List[str] = []
    if raw_ev is not None:
        if isinstance(raw_ev, (str, bytes, Mapping)) or not isinstance(raw_ev, Sequence):
            raise ValueError("evidence_ids must be a list of safe ID strings")
        for eid in raw_ev:
            clean_eid = _clean_ident(eid, "evidence_id", pattern=_ID_RE)
            if clean_eid not in evidence_ids:
                evidence_ids.append(clean_eid)

    raw_labels = raw.get("labels")
    labels: List[str] = []
    if raw_labels is not None:
        if isinstance(raw_labels, (str, bytes, Mapping)) or not isinstance(raw_labels, Sequence):
            raise ValueError("labels must be a list of strings")
        for lbl in raw_labels:
            if not isinstance(lbl, str) or _has_control_chars(lbl):
                raise ValueError("Invalid label entry")
            clean_lbl = lbl.strip()
            if not clean_lbl or len(clean_lbl) > 64:
                raise ValueError("Invalid label entry")
            if clean_lbl not in labels:
                labels.append(clean_lbl)

    raw_corr = raw.get("corroborated_by")
    corroborated_by: List[str] = []
    if raw_corr is not None:
        if isinstance(raw_corr, (str, bytes, Mapping)) or not isinstance(raw_corr, Sequence):
            raise ValueError("corroborated_by must be a list of agent_id strings")
        for cid in raw_corr:
            clean_cid = _clean_ident(cid, "corroborated_by", pattern=_AGENT_ID_RE)
            if clean_cid == agent_id:
                continue
            if clean_cid not in corroborated_by:
                corroborated_by.append(clean_cid)

    return {
        "item_id": item_id,
        "agent_id": agent_id,
        "content": content,
        "role": role,
        "namespace": namespace,
        "valid_from": valid_from,
        "updated_at": updated_at,
        "confidence": round(confidence, 6),
        "evidence_ids": evidence_ids,
        "labels": labels,
        "corroborated_by": corroborated_by,
    }


def detect_multi_agent_conflicts(
    claims: Sequence[Mapping[str, Any]],
    *,
    entailment_scorer: Optional[Callable[[Sequence[Tuple[str, str]]], Tuple[List[Dict[str, float]], str]]] = None,
    contradiction_threshold: float = DEFAULT_CONTRADICTION_THRESHOLD,
    contradiction_margin: float = DEFAULT_CONTRADICTION_MARGIN,
    mem_os: Any = None,
) -> Dict[str, Any]:
    """Detect conflicts across multi-agent claims in the same namespace."""
    if isinstance(claims, (str, bytes, Mapping)) or not isinstance(claims, Sequence):
        raise ValueError("claims must be a sequence of claim mappings")

    eff_thresh = _validate_unit_float(contradiction_threshold, "contradiction_threshold", low=0.5, high=0.99)
    eff_margin = _validate_unit_float(contradiction_margin, "contradiction_margin", low=0.05, high=0.8)

    normalized: List[Dict[str, Any]] = [normalize_agent_claim(c) for c in claims]
    by_namespace: Dict[str, List[Dict[str, Any]]] = {}
    for cl in normalized:
        by_namespace.setdefault(cl["namespace"], []).append(cl)

    candidate_pairs: List[Tuple[str, Dict[str, Any], Dict[str, Any], float, Optional[str]]] = []
    seen_pair_keys: set[Tuple[str, str, str, str, str]] = set()

    for ns in sorted(by_namespace.keys()):
        ns_claims = by_namespace[ns]
        tokens_cache = [_tokenize_topic(c["content"]) for c in ns_claims]
        n = len(ns_claims)
        for i in range(n):
            for j in range(i + 1, n):
                ca = ns_claims[i]
                cb = ns_claims[j]
                if ca["agent_id"] == cb["agent_id"] and ca["item_id"] == cb["item_id"]:
                    continue

                if (ca["item_id"], ca["agent_id"]) <= (cb["item_id"], cb["agent_id"]):
                    first, second = ca, cb
                    tok_first, tok_second = tokens_cache[i], tokens_cache[j]
                else:
                    first, second = cb, ca
                    tok_first, tok_second = tokens_cache[j], tokens_cache[i]

                pair_key = (ns, first["item_id"], first["agent_id"], second["item_id"], second["agent_id"])
                if pair_key in seen_pair_keys:
                    continue
                seen_pair_keys.add(pair_key)

                if tok_first and tok_second:
                    inter = len(tok_first & tok_second)
                    overlap = inter / max(1, min(len(tok_first), len(tok_second)))
                else:
                    overlap = 0.0

                struct_conflict = dream_audit.detect_structural_conflict(first["content"], second["content"])
                if overlap < DEFAULT_TOPICAL_OVERLAP_MIN and struct_conflict is None:
                    continue
                candidate_pairs.append((ns, first, second, overlap, struct_conflict))

    scorer = entailment_scorer or dream_audit._default_conformal_scorer
    scores: List[Dict[str, float]] = []
    backend_used = "none"
    if candidate_pairs:
        raw_pairs = [(first["content"], second["content"]) for _, first, second, _, _ in candidate_pairs]
        scores, backend_used = scorer(raw_pairs)
        if len(scores) != len(candidate_pairs):
            raise RuntimeError(
                f"entailment_scorer returned {len(scores)} scores for {len(candidate_pairs)} candidate pairs"
            )

    conflicts: List[Dict[str, Any]] = []
    is_fallback_backend = backend_used in ("deterministic_fallback", "fallback_hdc_0mib", "inproc_hdc_0mib")
    derived_fn = getattr(dream_audit, "_find_causal_derived_warnings", None)

    for (ns, first, second, overlap, struct_conflict), score in zip(candidate_pairs, scores):
        p_contra = _parse_nli_score_value(score, "p_contradict", 0.0)
        p_entail = _parse_nli_score_value(score, "p_entail", 0.0)
        p_neutral = _parse_nli_score_value(score, "p_neutral", 1.0)
        margin = _parse_nli_score_value(score, "margin_score", 0.5)

        nli_contradiction = p_contra >= eff_thresh and (p_contra - p_entail) >= eff_margin
        hybrid_structural_contradiction = bool(
            struct_conflict is not None
            and (is_fallback_backend or (p_entail < 0.25 and p_contra >= p_entail))
        )
        if not (nli_contradiction or hybrid_structural_contradiction):
            continue

        seed = json.dumps(
            [ns, first["item_id"], first["agent_id"], second["item_id"], second["agent_id"]],
            ensure_ascii=False,
            separators=(",", ":"),
        )
        conflict_id = "conf-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]

        derived_warnings: List[Dict[str, Any]] = []
        seen_warn_keys: set[Tuple[str, str]] = set()
        if mem_os is not None and callable(derived_fn):
            for src_item_id in (first["item_id"], second["item_id"]):
                for w in derived_fn(mem_os, src_item_id):
                    art_id = str(w.get("artifact_id") or "")
                    w_key = (src_item_id, art_id)
                    if not art_id or w_key in seen_warn_keys:
                        continue
                    seen_warn_keys.add(w_key)
                    entry = dict(w)
                    entry["source_item_id"] = src_item_id
                    derived_warnings.append(entry)

        reason_parts: List[str] = []
        if nli_contradiction:
            reason_parts.append(
                f"conformal_nli_contradiction(p_contradict={p_contra:.3f},p_entail={p_entail:.3f})"
            )
        if struct_conflict:
            reason_parts.append(struct_conflict)

        conflicts.append({
            "conflict_id": conflict_id,
            "namespace": ns,
            "claim_a": dict(first),
            "claim_b": dict(second),
            "topic_overlap": round(overlap, 4),
            "structural_conflict": struct_conflict,
            "nli_contradiction": nli_contradiction,
            "p_contradict": round(p_contra, 4),
            "p_entail": round(p_entail, 4),
            "p_neutral": round(p_neutral, 4),
            "margin_score": round(margin, 4),
            "backend": backend_used,
            "detection_reason": "; ".join(reason_parts),
            "derived_warnings": derived_warnings,
        })

    conflicts.sort(key=lambda c: c["conflict_id"])
    return {
        "claims_count": len(normalized),
        "namespaces_evaluated": sorted(by_namespace.keys()),
        "pairs_evaluated": len(candidate_pairs),
        "conflicts_found": len(conflicts),
        "conformal_backend": backend_used,
        "conflicts": conflicts,
    }


def _validate_authority_weights(authority_weights: Optional[Mapping[str, float]]) -> Dict[str, float]:
    merged = dict(DEFAULT_AUTHORITY_WEIGHTS)
    if authority_weights is None:
        return merged
    if not isinstance(authority_weights, Mapping):
        raise ValueError("authority_weights must be a mapping of role -> positive float")
    for raw_role, raw_w in authority_weights.items():
        if not isinstance(raw_role, str) or _has_control_chars(raw_role):
            raise ValueError("Invalid role key in authority_weights")
        role = raw_role.strip().lower()
        if not _ROLE_RE.fullmatch(role):
            raise ValueError("Invalid role key in authority_weights")
        if isinstance(raw_w, bool) or not isinstance(raw_w, (int, float)):
            raise ValueError(f"Invalid authority weight for role '{role}'")
        w = float(raw_w)
        if not math.isfinite(w) or w <= 0.0:
            raise ValueError(f"Authority weight for role '{role}' must be a finite positive number")
        merged[role] = w
    return merged


def _authority_score(claim: Mapping[str, Any], weights: Mapping[str, float]) -> float:
    role_w = float(weights.get(claim["role"], weights.get("external", 0.5)))
    quorum_factor = 1.0 + 0.5 * len(claim["corroborated_by"])
    conf_factor = 0.5 + 0.5 * float(claim["confidence"])
    evidence_bonus = 0.5 if claim["evidence_ids"] else 0.0
    return role_w * quorum_factor * conf_factor + evidence_bonus


def _effective_claim_dt(claim: Mapping[str, Any]) -> Optional[datetime]:
    raw_ts = claim.get("valid_from") or claim.get("updated_at")
    if not raw_ts:
        return None
    parsed = _parse_iso_rfc3339(raw_ts, "timestamp")
    return parsed[1] if parsed else None


def _assert_no_forbidden_keys_recursive(obj: Any, path: str = "") -> None:
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            k_str = str(k)
            k_low = k_str.strip().lower()
            cur_path = f"{path}.{k_str}" if path else k_str
            if k_low in _FORBIDDEN_HANDOFF_KEYS:
                raise ValueError(f"Forbidden key in conflict handoff payload: '{cur_path}'")
            _assert_no_forbidden_keys_recursive(v, cur_path)
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _assert_no_forbidden_keys_recursive(item, f"{path}[{idx}]")


def _require_sequence_or_empty(raw_val: Any, field: str) -> Sequence[Any]:
    if raw_val is None:
        return ()
    if isinstance(raw_val, (str, bytes, bytearray, Mapping)) or not isinstance(raw_val, Sequence):
        raise ValueError(f"{field} must be a sequence, not {type(raw_val).__name__}")
    return raw_val


def build_conflict_handoff_payload(
    proposal: Mapping[str, Any],
    *,
    from_agent: str = "conflict_resolver",
    to_agent: str = "coordinator",
) -> Dict[str, Any]:
    """Convert a conflict proposal into a 0-token, 0-PII metadata handoff payload (`<= 4096B`)."""
    if not isinstance(proposal, Mapping):
        raise ValueError("proposal must be a mapping")

    clean_from = _clean_ident(from_agent, "from_agent", pattern=_AGENT_ID_RE)
    clean_to = _clean_ident(to_agent, "to_agent", pattern=_AGENT_ID_RE)
    conflict_id = _clean_ident(proposal.get("conflict_id"), "conflict_id", pattern=_ID_RE)
    clean_ns = _clean_ident(proposal.get("namespace") or "default", "namespace", pattern=_NS_RE)

    policy = str(proposal.get("policy") or "strict_human_escalation").strip()
    if policy not in VALID_RESOLUTION_POLICIES:
        raise ValueError(f"Unsupported policy '{policy}' in proposal")

    raw_action = proposal.get("recommended_action")
    if raw_action is None:
        recommended_action = "escalate_human_review"
    else:
        if not isinstance(raw_action, str) or _has_control_chars(raw_action):
            raise ValueError("Invalid recommended_action in proposal")
        recommended_action = raw_action.strip()
    if recommended_action not in VALID_RECOMMENDED_ACTIONS:
        raise ValueError(
            f"Unsupported recommended_action '{recommended_action}' "
            f"(valid: {sorted(VALID_RECOMMENDED_ACTIONS)})"
        )

    raw_reason_val = proposal.get("reason")
    if raw_reason_val is None or (isinstance(raw_reason_val, str) and not raw_reason_val.strip()):
        reason_str = recommended_action
    else:
        if not isinstance(raw_reason_val, str) or _has_control_chars(raw_reason_val):
            raise ValueError("Invalid reason in proposal")
        reason_str = raw_reason_val.strip()
        if (
            len(reason_str) > 200
            or _ENCRYPTED_MARKER_RE.search(reason_str)
            or _PII_EMAIL_RE.search(reason_str)
            or _PII_PHONE_RE.search(reason_str)
            or not _REASON_CODE_RE.fullmatch(reason_str)
        ):
            raise ValueError(
                "Invalid reason in proposal: only machine reason codes without whitespace/PII/encrypted markers are allowed"
            )

    item_ids: List[str] = []
    for iid in _require_sequence_or_empty(proposal.get("item_ids"), "item_ids"):
        clean_iid = _clean_ident(iid, "item_id", pattern=_ID_RE)
        if clean_iid not in item_ids:
            item_ids.append(clean_iid)
    for key in ("claim_a", "claim_b"):
        cl = proposal.get(key)
        if isinstance(cl, Mapping) and cl.get("item_id"):
            clean_iid = _clean_ident(cl["item_id"], "item_id", pattern=_ID_RE)
            if clean_iid not in item_ids:
                item_ids.append(clean_iid)

    agent_ids: List[str] = []
    for aid in _require_sequence_or_empty(proposal.get("agent_ids"), "agent_ids"):
        clean_aid = _clean_ident(aid, "agent_id", pattern=_AGENT_ID_RE)
        if clean_aid not in agent_ids:
            agent_ids.append(clean_aid)
    for key in ("claim_a", "claim_b"):
        cl = proposal.get(key)
        if isinstance(cl, Mapping) and cl.get("agent_id"):
            clean_aid = _clean_ident(cl["agent_id"], "agent_id", pattern=_AGENT_ID_RE)
            if clean_aid not in agent_ids:
                agent_ids.append(clean_aid)

    derived_artifact_ids: List[str] = []
    for did in _require_sequence_or_empty(proposal.get("derived_artifact_ids"), "derived_artifact_ids"):
        clean_did = _clean_ident(did, "derived_artifact_id", pattern=_ID_RE)
        if clean_did not in derived_artifact_ids:
            derived_artifact_ids.append(clean_did)
    for warn in _require_sequence_or_empty(proposal.get("derived_warnings"), "derived_warnings"):
        if not isinstance(warn, Mapping):
            raise ValueError("derived_warnings entries must be mappings")
        if warn.get("artifact_id"):
            clean_did = _clean_ident(warn["artifact_id"], "derived_artifact_id", pattern=_ID_RE)
            if clean_did not in derived_artifact_ids:
                derived_artifact_ids.append(clean_did)

    winner_item_id = (
        _clean_ident(proposal["winner_item_id"], "winner_item_id", pattern=_ID_RE)
        if proposal.get("winner_item_id")
        else None
    )
    loser_item_id = (
        _clean_ident(proposal["loser_item_id"], "loser_item_id", pattern=_ID_RE)
        if proposal.get("loser_item_id")
        else None
    )

    topic = f"conflict:{conflict_id}"[:128]
    metadata: Dict[str, Any] = {
        "conflict_id": conflict_id,
        "namespace": clean_ns,
        "policy": policy,
        "recommended_action": recommended_action,
        "item_ids": item_ids[:MAX_HANDOFF_ITEM_IDS],
        "agent_ids": agent_ids[:MAX_HANDOFF_ITEM_IDS],
        "derived_artifact_ids": derived_artifact_ids[:MAX_HANDOFF_ITEM_IDS],
    }
    if winner_item_id is not None:
        metadata["winner_item_id"] = winner_item_id
    if loser_item_id is not None:
        metadata["loser_item_id"] = loser_item_id

    payload: Dict[str, Any] = {
        "event_type": "agent_handoff",
        "from_agent": clean_from,
        "to_agent": clean_to,
        "namespace": clean_ns,
        "topic": topic,
        "item_ids": item_ids[:MAX_HANDOFF_ITEM_IDS],
        "reason": reason_str,
        "metadata": metadata,
    }

    _assert_no_forbidden_keys_recursive(payload)

    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    while len(encoded) > MAX_HANDOFF_PAYLOAD_BYTES and metadata["derived_artifact_ids"]:
        metadata["derived_artifact_ids"].pop()
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_HANDOFF_PAYLOAD_BYTES:
        raise ValueError(f"Conflict handoff payload exceeds {MAX_HANDOFF_PAYLOAD_BYTES} UTF-8 bytes")

    hooks.validate_zero_pii_event(payload)
    return payload


def resolve_multi_agent_conflicts(
    claims: Sequence[Mapping[str, Any]],
    *,
    policy: str = "bitemporal_recency_nli",
    authority_weights: Optional[Mapping[str, float]] = None,
    entailment_scorer: Optional[Callable[[Sequence[Tuple[str, str]]], Tuple[List[Dict[str, float]], str]]] = None,
    contradiction_threshold: float = DEFAULT_CONTRADICTION_THRESHOLD,
    contradiction_margin: float = DEFAULT_CONTRADICTION_MARGIN,
    mem_os: Any = None,
) -> Dict[str, Any]:
    """Detect multi-agent conflicts and issue Fail-Closed non-destructive proposals."""
    if not isinstance(policy, str) or policy not in VALID_RESOLUTION_POLICIES:
        raise ValueError(
            f"Unsupported resolution policy '{policy}' (valid: {sorted(VALID_RESOLUTION_POLICIES)})"
        )
    weights = _validate_authority_weights(authority_weights)
    detection = detect_multi_agent_conflicts(
        claims,
        entailment_scorer=entailment_scorer,
        contradiction_threshold=contradiction_threshold,
        contradiction_margin=contradiction_margin,
        mem_os=mem_os,
    )

    proposals: List[Dict[str, Any]] = []
    handoff_payloads: List[Dict[str, Any]] = []

    for conflict in detection["conflicts"]:
        claim_a = conflict["claim_a"]
        claim_b = conflict["claim_b"]
        derived_warnings = list(conflict["derived_warnings"])
        derived_artifact_ids = list(
            dict.fromkeys(str(w["artifact_id"]) for w in derived_warnings if w.get("artifact_id"))
        )

        status = "needs_review"
        recommended_action = "escalate_human_review"
        reason = "fail_closed_default"
        winner_item_id: Optional[str] = None
        loser_item_id: Optional[str] = None
        score_details: Dict[str, Any] = {}

        if _is_protected_claim(claim_a) or _is_protected_claim(claim_b):
            status = "needs_review"
            recommended_action = "escalate_human_review"
            reason = "protected_anchor_conflict"
        elif policy == "strict_human_escalation":
            status = "needs_review"
            recommended_action = "escalate_human_review"
            reason = "strict_human_escalation_policy"
        elif policy == "authority_weighted_quorum":
            score_a = _authority_score(claim_a, weights)
            score_b = _authority_score(claim_b, weights)
            margin = abs(score_a - score_b)
            score_details = {
                "score_a": round(score_a, 4),
                "score_b": round(score_b, 4),
                "margin": round(margin, 4),
            }
            if score_a > score_b:
                winner, loser = claim_a, claim_b
            else:
                winner, loser = claim_b, claim_a
            winner_qualified = bool(
                winner["evidence_ids"]
                or winner["corroborated_by"]
                or winner["role"] in ELEVATED_ROLES
            )
            if margin >= AUTHORITY_QUORUM_MIN_MARGIN and winner_qualified:
                status = "proposed"
                recommended_action = "propose_supersede"
                winner_item_id = winner["item_id"]
                loser_item_id = loser["item_id"]
                reason = "authority_weighted_quorum_passed"
            else:
                status = "needs_review"
                recommended_action = "escalate_human_review"
                reason = (
                    "authority_quorum_margin_insufficient"
                    if margin < AUTHORITY_QUORUM_MIN_MARGIN
                    else "authority_quorum_winner_unqualified"
                )
        elif policy == "bitemporal_recency_nli":
            dt_a = _effective_claim_dt(claim_a)
            dt_b = _effective_claim_dt(claim_b)
            contradiction_confirmed = bool(conflict["nli_contradiction"] or conflict["structural_conflict"])
            if dt_a is None or dt_b is None or dt_a == dt_b:
                status = "needs_review"
                recommended_action = "escalate_human_review"
                reason = "missing_or_tied_bitemporal_timestamp"
            elif not contradiction_confirmed:
                status = "needs_review"
                recommended_action = "escalate_human_review"
                reason = "contradiction_not_confirmed"
            else:
                newer, older = (claim_a, claim_b) if dt_a > dt_b else (claim_b, claim_a)
                w_newer = float(weights.get(newer["role"], weights.get("external", 0.5)))
                w_older = float(weights.get(older["role"], weights.get("external", 0.5)))
                lower_uncorroborated_vs_elevated = (
                    older["role"] in ELEVATED_ROLES
                    and w_newer < w_older
                    and len(newer["corroborated_by"]) == 0
                )
                if lower_uncorroborated_vs_elevated:
                    status = "needs_review"
                    recommended_action = "escalate_human_review"
                    reason = "lower_authority_uncorroborated_vs_elevated"
                else:
                    status = "proposed"
                    recommended_action = "propose_supersede"
                    winner_item_id = newer["item_id"]
                    loser_item_id = older["item_id"]
                    reason = "bitemporal_recency_nli_confirmed"

        proposal: Dict[str, Any] = {
            "conflict_id": conflict["conflict_id"],
            "namespace": conflict["namespace"],
            "policy": policy,
            "status": status,
            "recommended_action": recommended_action,
            "reason": reason,
            "winner_item_id": winner_item_id,
            "loser_item_id": loser_item_id,
            "item_ids": list(dict.fromkeys([claim_a["item_id"], claim_b["item_id"]])),
            "agent_ids": list(dict.fromkeys([claim_a["agent_id"], claim_b["agent_id"]])),
            "claim_a": claim_a,
            "claim_b": claim_b,
            "structural_conflict": conflict["structural_conflict"],
            "nli_contradiction": conflict["nli_contradiction"],
            "p_contradict": conflict["p_contradict"],
            "p_entail": conflict["p_entail"],
            "derived_warnings": derived_warnings,
            "derived_artifact_ids": derived_artifact_ids,
            "auto_mutated": False,
        }
        if score_details:
            proposal["authority_scores"] = score_details

        proposals.append(proposal)
        handoff_payloads.append(build_conflict_handoff_payload(proposal))

    return {
        "policy": policy,
        "auto_mutated": False,
        "claims_count": detection["claims_count"],
        "namespaces_evaluated": detection["namespaces_evaluated"],
        "pairs_evaluated": detection["pairs_evaluated"],
        "conflicts_found": detection["conflicts_found"],
        "conformal_backend": detection["conformal_backend"],
        "proposals": proposals,
        "handoff_payloads": handoff_payloads,
    }


__all__ = [
    "AUTHORITY_QUORUM_MIN_MARGIN",
    "DEFAULT_AUTHORITY_WEIGHTS",
    "DEFAULT_CONTRADICTION_MARGIN",
    "DEFAULT_CONTRADICTION_THRESHOLD",
    "DEFAULT_TOPICAL_OVERLAP_MIN",
    "ELEVATED_ROLES",
    "MAX_HANDOFF_ITEM_IDS",
    "MAX_HANDOFF_PAYLOAD_BYTES",
    "PROTECTED_LABELS",
    "VALID_RESOLUTION_POLICIES",
    "build_conflict_handoff_payload",
    "detect_multi_agent_conflicts",
    "normalize_agent_claim",
    "resolve_multi_agent_conflicts",
]
