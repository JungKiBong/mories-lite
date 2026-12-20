"""Deterministic 0-LLM spec-conflict & contradiction auditor for Mories Lite.

Extracts structured engineering specs (ports, timeouts/durations, byte sizes,
numeric units, versions, cloud regions) and directional/polarity flips at the
clause level, scoped by service/entity subjects so unrelated services do not
trigger false positives.

Design invariants:
  - 100% pure Python stdlib, 0 LLM tokens, 0 external network calls.
  - Non-destructive: never modifies, deletes, or auto-supersedes active memories
    (`auto_mutated` is always `False`).
  - Protected anchors (`ConstitutionalAnchor`, `FlashbulbMemory`) are always
    escalated for human review.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
import hashlib
import json
import math
import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple

DEFAULT_DECISION_BLOAT_THRESHOLD = 25
DEFAULT_STALE_DECISION_DAYS = 90


def _parse_iso_utc(raw: Any) -> Optional[datetime]:
    s = str(raw or "").strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _compute_rule_hygiene(
    candidates: Sequence[Mapping[str, Any]],
    *,
    bloat_threshold: int = DEFAULT_DECISION_BLOAT_THRESHOLD,
    stale_days: int = DEFAULT_STALE_DECISION_DAYS,
) -> Dict[str, Any]:
    """Read-only 0-LLM rule bloat & stale-decision hygiene check (advisory only; never auto-deletes)."""
    now_dt = datetime.now(timezone.utc)
    active_decisions = [
        it for it in candidates if str(it.get("memory_kind") or "").strip().lower() == "decision"
    ]
    stale_ids: List[str] = []
    for it in active_decisions:
        ts_dt = _parse_iso_utc(it.get("valid_time")) or _parse_iso_utc(it.get("updated_at")) or _parse_iso_utc(it.get("created_at"))
        if ts_dt is not None and (now_dt - ts_dt).total_seconds() > (stale_days * 86_400):
            stale_ids.append(str(it.get("item_id") or ""))
    active_dec_cnt = len(active_decisions)
    bloat_warn = active_dec_cnt > bloat_threshold
    advisories: List[str] = []
    if bloat_warn:
        advisories.append(
            f"{active_dec_cnt} active decisions exceed the concise priming target ({bloat_threshold}); "
            "review and link superseded rules with SUPERSEDES or revoke obsolete ones."
        )
    if stale_ids:
        advisories.append(
            f"{len(stale_ids)} active decision(s) are older than {stale_days} days; "
            "verify they are still current or supersede/revoke outdated rules."
        )
    return {
        "active_decisions_count": active_dec_cnt,
        "decision_bloat_threshold": bloat_threshold,
        "decision_bloat_warning": bloat_warn,
        "stale_decision_days": stale_days,
        "stale_decisions_count": len(stale_ids),
        "stale_decision_ids_sample": stale_ids[:10],
        "advisories": advisories,
    }


PROTECTED_MEMORY_LABELS: frozenset[str] = frozenset({
    "ConstitutionalAnchor",
    "FlashbulbMemory",
    "constitutional_anchor",
    "flashbulb_memory",
})

DEFAULT_CONTRADICTION_THRESHOLD = 0.72
DEFAULT_CONTRADICTION_MARGIN = 0.20
DEFAULT_TOPICAL_OVERLAP_MIN = 0.15

_TOKEN_RE = re.compile(r"[가-힣]{2,}|[A-Za-z0-9_.:/-]{2,}")
_SUBJECT_TOKEN_RE = re.compile(r"[가-힣]{2,}|[A-Za-z][A-Za-z0-9_-]{1,}")
_TAG_PREFIX_RE = re.compile(r"\[(?:Repo|Tag|Scope|Project):[^\]]+\]", re.IGNORECASE)
_CLAUSE_SPLIT_RE = re.compile(
    r"(?:\r?\n+|(?<=[.!?;])\s+|,\s+|\s+(?:and|but|while|whereas)\s+|(?:이며|이고|하지만|반면|및)\s+)",
    re.IGNORECASE,
)
_PORT_RE = re.compile(
    r"(?:(?<!\w):(\d{4,5})\b"
    r"|(?:localhost|(?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})\b"
    r"|\bport\s*[:=]?\s*(\d{1,5})\b"
    r"|포트\s*[:=]?\s*(\d{1,5}))",
    re.IGNORECASE,
)
_NON_PORT_PREFIX_RE = re.compile(r"(?:\b(?:error|err|errno|code|status|http|exit)\s*(?:code)?\s*)$", re.IGNORECASE)
_KO_JOSA_RE = re.compile(r"(?:에서|으로|까지|부터|은|는|이|가|을|를|의|에|로|과|와)$")
_DURATION_RE = re.compile(
    r"(?<![A-Za-z0-9._-])(\d+(?:\.\d+)?)\s*"
    r"(milliseconds?|msecs?|ms|seconds?|secs?|sec|s|minutes?|mins?|min|hours?|hrs?|hr|days?|초|분|시간|일)"
    r"(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
_SIZE_RE = re.compile(
    r"(?<![A-Za-z0-9._-])(\d+(?:\.\d+)?)\s*(TiB|GiB|MiB|KiB|TB|GB|MB|KB)(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
_METRIC_UNIT_RE = re.compile(
    r"(?<![A-Za-z0-9._-])(\d+(?:\.\d+)?)\s*"
    r"(wt%|mol%|vol%|%|°C|mV|V|Hz|QPS|req/s|MPa|nm|mOhm)"
    r"(?![A-Za-z0-9_%])",
    re.IGNORECASE,
)
_VERSION_RE = re.compile(
    r"(?:\bv(\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9._-]+)?)\b|"
    r"\bversion\s*[:=]?\s*v?(\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9._-]+)?)\b|"
    r"버전\s*[:=]?\s*v?(\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9._-]+)?))",
    re.IGNORECASE,
)
_REGION_RE = re.compile(
    r"\b((?:us|eu|ap|ca|sa|me|af)-(?:north|south|east|west|central|northeast|northwest|southeast|southwest)-\d|"
    r"(?:us|asia|europe)-(?:north|south|east|west|central|northeast|southeast)\d|"
    r"koreacentral|koreasouth|eastus2?|westus[23]?|northeurope|westeurope)\b",
    re.IGNORECASE,
)
_DIRECTION_OPPOSITES: Tuple[Tuple[re.Pattern[str], re.Pattern[str], str], ...] = (
    (re.compile(r"\b(?:east|동쪽)\b", re.IGNORECASE), re.compile(r"\b(?:west|서쪽)\b", re.IGNORECASE), "east_vs_west"),
    (re.compile(r"\b(?:north|북쪽)\b", re.IGNORECASE), re.compile(r"\b(?:south|남쪽)\b", re.IGNORECASE), "north_vs_south"),
    (
        re.compile(r"\b(?:enabled|allowed|active|true|성공|허용|활성)\b", re.IGNORECASE),
        re.compile(r"\b(?:disabled|blocked|denied|revoked|false|실패|차단|금지|비활성)\b", re.IGNORECASE),
        "polarity_flip",
    ),
)

_SPEC_CONTEXT_STOPWORDS = frozenset({
    "the", "and", "for", "with", "from", "that", "this", "into", "onto", "over", "under",
    "is", "are", "was", "were", "be", "been", "being", "has", "have", "had", "to", "of",
    "in", "on", "at", "by", "as", "it", "its", "or", "an", "not", "no", "all", "any",
    "run", "runs", "running", "listen", "listens", "listening", "locate", "located",
    "set", "sets", "setting", "settings", "config", "configured", "configure",
    "update", "updated", "change", "changed", "move", "moved", "switch", "switched",
    "use", "uses", "using", "used", "now", "currently", "previously", "initially",
    "confirm", "confirms", "confirmed", "verify", "verified", "raw", "session",
    "transcript", "note", "notes", "value", "values", "default", "production", "prod",
    "staging", "dev", "local", "server", "service", "endpoint", "host", "node", "app",
    "system", "process", "daemon", "port", "ports", "version", "versions", "region",
    "regions", "enabled", "disabled", "allowed", "blocked", "denied", "revoked",
    "active", "inactive", "true", "false", "east", "west", "north", "south",
    "sec", "secs", "second", "seconds", "min", "mins", "minute", "minutes",
    "hr", "hrs", "hour", "hours", "day", "days", "ms", "msec", "kb", "mb", "gb",
    "kib", "mib", "gib", "tb", "tib", "wt", "mol", "vol", "mv", "hz", "qps",
    "mpa", "nm", "mohm", "repo", "should", "must", "will", "can", "may",
    "포트", "버전", "지역", "리전", "설정", "현재", "기준", "적용", "실행", "운영",
    "확인", "변경", "수정", "업데이트", "성공", "실패", "허용", "차단", "금지",
    "활성", "비활성", "동쪽", "서쪽", "북쪽", "남쪽",
})

_GENERIC_ROLE_TOKENS = frozenset({
    "api", "db", "database", "worker", "gateway", "proxy", "client", "cache",
    "store", "cluster", "instance", "backend", "frontend", "feature", "flag",
    "deployment", "primary", "secondary", "main",
})

_ATTR_ALIAS_MAP: Dict[str, str] = {
    "timeout": "timeout",
    "timeouts": "timeout",
    "타임아웃": "timeout",
    "ttl": "ttl",
    "interval": "interval",
    "주기": "interval",
    "latency": "latency",
    "지연": "latency",
    "delay": "delay",
    "retry": "retry",
    "backoff": "backoff",
    "window": "window",
    "sla": "sla",
    "deadline": "deadline",
    "heartbeat": "heartbeat",
    "retention": "retention",
    "보관": "retention",
    "expiry": "expiry",
    "expiration": "expiry",
    "만료": "expiry",
    "rss": "rss",
    "budget": "budget",
    "예산": "budget",
    "memory": "memory",
    "메모리": "memory",
    "ram": "memory",
    "heap": "heap",
    "cap": "cap",
    "limit": "limit",
    "한도": "limit",
    "quota": "quota",
    "size": "size",
    "용량": "size",
    "크기": "size",
    "buffer": "buffer",
    "disk": "disk",
    "threshold": "threshold",
    "임계": "threshold",
    "임계값": "threshold",
    "rate": "rate",
    "ratio": "ratio",
    "비율": "ratio",
    "bound": "bound",
    "margin": "margin",
    "temp": "temperature",
    "temperature": "temperature",
    "thermal": "temperature",
    "온도": "temperature",
    "voltage": "voltage",
    "전압": "voltage",
    "pressure": "pressure",
    "압력": "pressure",
    "concentration": "concentration",
    "농도": "concentration",
}

_DURATION_FACTORS: Dict[str, float] = {
    "ms": 0.001, "msec": 0.001, "msecs": 0.001, "millisecond": 0.001, "milliseconds": 0.001,
    "s": 1.0, "sec": 1.0, "secs": 1.0, "second": 1.0, "seconds": 1.0, "초": 1.0,
    "min": 60.0, "mins": 60.0, "minute": 60.0, "minutes": 60.0, "분": 60.0,
    "hr": 3600.0, "hrs": 3600.0, "hour": 3600.0, "hours": 3600.0, "시간": 3600.0,
    "day": 86400.0, "days": 86400.0, "일": 86400.0,
}

_SIZE_FACTORS: Dict[str, float] = {
    "kb": 1000.0, "mb": 1000.0 ** 2, "gb": 1000.0 ** 3, "tb": 1000.0 ** 4,
    "kib": 1024.0, "mib": 1024.0 ** 2, "gib": 1024.0 ** 3, "tib": 1024.0 ** 4,
}


def _now_utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso_dt(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith(("Z", "z")):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _tokenize_topic(text: str) -> Set[str]:
    if not isinstance(text, str) or not text.strip():
        return set()
    return {t.lower() for t in _TOKEN_RE.findall(text)}


def _extract_ports(text: str) -> Set[str]:
    found: Set[str] = set()
    for m in _PORT_RE.finditer(str(text or "")):
        for g in m.groups():
            if g:
                found.add(g)
    return found


def _is_protected_memory(item: Mapping[str, Any]) -> bool:
    """Return True if an item carries a protected anchor marker."""
    if item.get("protected") is True:
        return True
    meta = item.get("metadata") if isinstance(item.get("metadata"), Mapping) else {}
    if meta.get("protected") is True:
        return True
    raw_item_labels = item.get("labels")
    raw_meta_labels = meta.get("labels")
    labels: List[Any] = []
    for src_lbl in (raw_item_labels, raw_meta_labels):
        if isinstance(src_lbl, str):
            labels.append(src_lbl)
        elif isinstance(src_lbl, (list, tuple, set)):
            labels.extend(src_lbl)
    for lbl in labels:
        s = str(lbl).strip()
        if s in PROTECTED_MEMORY_LABELS or re.sub(r"[\s_-]+", "", s.lower()) in {
            "constitutionalanchor",
            "flashbulbmemory",
        }:
            return True
    source = str(item.get("source") or meta.get("source") or "")
    if any(tok in source for tok in ("ConstitutionalAnchor", "FlashbulbMemory")):
        return True
    return False


def _split_spec_clauses(text: str) -> List[str]:
    cleaned = _TAG_PREFIX_RE.sub(" ", str(text or ""))
    parts = [p.strip() for p in _CLAUSE_SPLIT_RE.split(cleaned) if p and p.strip()]
    return parts or ([cleaned.strip()] if cleaned.strip() else [])


def _normalize_subject_token(tok: str) -> str:
    low = tok.lower().strip("_-")
    if len(low) >= 3 and re.fullmatch(r"[가-힣]+", low):
        stripped = _KO_JOSA_RE.sub("", low)
        if len(stripped) >= 2:
            low = stripped
    return low


def _extract_clause_subjects(clause: str, *, exclude_attr: str = "") -> Set[str]:
    # Strip deployment region / version literals so co-located services in the same
    # region (e.g. "Billing :8080 in us-east-1" vs "Graph DB :7687 in us-east-1")
    # do not match as the same service subject.
    scrubbed = _REGION_RE.sub(" ", clause)
    scrubbed = _VERSION_RE.sub(" ", scrubbed)
    out: Set[str] = set()
    for tok in _SUBJECT_TOKEN_RE.findall(scrubbed):
        low = _normalize_subject_token(tok)
        if len(low) < 2 or low in _SPEC_CONTEXT_STOPWORDS:
            continue
        if exclude_attr and (_ATTR_ALIAS_MAP.get(low) == exclude_attr or low == exclude_attr):
            continue
        out.add(low)
    return out


def _infer_clause_attr(clause: str, fallback_attr: str) -> str:
    for tok in _SUBJECT_TOKEN_RE.findall(clause):
        canon = _ATTR_ALIAS_MAP.get(tok.lower().strip("_-"))
        if canon:
            return canon
    return fallback_attr


def _clause_without_span(clause: str, span: Tuple[int, int]) -> str:
    return f"{clause[:span[0]]} {clause[span[1]:]}"


def extract_structured_specs(text: str) -> List[Dict[str, Any]]:
    """Extract clause-level structured specs `(family, attr_key, value, display, subjects)`."""
    specs: List[Dict[str, Any]] = []
    for clause in _split_spec_clauses(text):
        for m in _PORT_RE.finditer(clause):
            port_val = next((g for g in m.groups() if g), "")
            if not port_val:
                continue
            port_num = int(port_val)
            if port_num < 1 or port_num > 65535:
                continue
            # Avoid mistaking error/status codes like "Billing error code :4001" for network ports
            if m.group(1) is not None:
                prefix_ctx = clause[max(0, m.start() - 28) : m.start()]
                if _NON_PORT_PREFIX_RE.search(prefix_ctx):
                    continue
            specs.append({
                "family": "port",
                "attr_key": "port",
                "value": port_val,
                "display": f":{port_val}",
                "subjects": _extract_clause_subjects(_clause_without_span(clause, m.span()), exclude_attr="port"),
            })

        for m in _DURATION_RE.finditer(clause):
            num_s, unit_s = m.group(1), m.group(2)
            factor = _DURATION_FACTORS.get(unit_s.lower())
            if factor is None:
                continue
            masked = _clause_without_span(clause, m.span())
            attr = _infer_clause_attr(masked, "duration")
            specs.append({
                "family": "duration_sec",
                "attr_key": attr,
                "value": float(num_s) * factor,
                "display": f"{num_s}{unit_s}",
                "subjects": _extract_clause_subjects(masked, exclude_attr=attr),
            })

        for m in _SIZE_RE.finditer(clause):
            num_s, unit_s = m.group(1), m.group(2)
            factor = _SIZE_FACTORS.get(unit_s.lower())
            if factor is None:
                continue
            masked = _clause_without_span(clause, m.span())
            attr = _infer_clause_attr(masked, "size")
            specs.append({
                "family": "bytes",
                "attr_key": attr,
                "value": float(num_s) * factor,
                "display": f"{num_s}{unit_s}",
                "subjects": _extract_clause_subjects(masked, exclude_attr=attr),
            })

        for m in _METRIC_UNIT_RE.finditer(clause):
            num_s, unit_s = m.group(1), m.group(2)
            u_low = unit_s.lower()
            if u_low == "mv":
                fam, val = "voltage_v", float(num_s) * 0.001
            elif u_low == "v":
                fam, val = "voltage_v", float(num_s)
            elif u_low == "wt%":
                fam, val = "wt_percent", float(num_s)
            elif u_low == "%":
                fam, val = "percent", float(num_s)
            elif u_low in ("req/s", "qps"):
                fam, val = "qps", float(num_s)
            else:
                fam, val = f"unit_{u_low}", float(num_s)
            masked = _clause_without_span(clause, m.span())
            attr = _infer_clause_attr(masked, fam)
            specs.append({
                "family": fam,
                "attr_key": attr,
                "value": val,
                "display": f"{num_s}{unit_s}",
                "subjects": _extract_clause_subjects(masked, exclude_attr=attr),
            })

        for m in _VERSION_RE.finditer(clause):
            ver_val = next((g for g in m.groups() if g), "")
            if ver_val:
                specs.append({
                    "family": "version",
                    "attr_key": "version",
                    "value": ver_val.lower(),
                    "display": f"v{ver_val}",
                    "subjects": _extract_clause_subjects(
                        _clause_without_span(clause, m.span()), exclude_attr="version"
                    ),
                })

        for m in _REGION_RE.finditer(clause):
            reg_val = m.group(1).lower()
            specs.append({
                "family": "region",
                "attr_key": "region",
                "value": reg_val,
                "display": reg_val,
                "subjects": _extract_clause_subjects(_clause_without_span(clause, m.span()), exclude_attr="region"),
            })
    return specs


_extract_structured_specs = extract_structured_specs


def _subjects_match(subj_a: Set[str], subj_b: Set[str], *, require_subject: bool = False) -> bool:
    """Return True if two specs refer to the same service/feature context.

    Prevents both cross-service FPs (`Graph DB :7687` vs `Billing :9443`) and
    distinct-subfeature FPs on the same service (`Auth MFA enabled` vs
    `Auth debug logging disabled`; `Billing warmup 10s` vs `Billing shutdown 60s`).
    """
    if not subj_a or not subj_b:
        return not require_subject
    spec_a = subj_a - _GENERIC_ROLE_TOKENS
    spec_b = subj_b - _GENERIC_ROLE_TOKENS
    if spec_a and spec_b:
        inter = spec_a & spec_b
        if not inter:
            return False
        # Reject when BOTH sides carry distinct non-overlapping subfeature tokens
        if (spec_a - inter) and (spec_b - inter):
            return False
        return True
    return bool(subj_a & subj_b)


def _spec_values_equal(val_a: Any, val_b: Any) -> bool:
    if isinstance(val_a, (int, float)) and isinstance(val_b, (int, float)):
        return math.isclose(float(val_a), float(val_b), rel_tol=1e-6, abs_tol=1e-9)
    return str(val_a) == str(val_b)


def _precompute_audit_features(text: str) -> Dict[str, Any]:
    """Pre-extract structured specs and polarity features once per item (`O(N)` total regex work)."""
    specs = extract_structured_specs(text)
    clauses = _split_spec_clauses(text)
    pol_flags: List[Tuple[bool, bool, Set[str]]] = []
    for pat_a, pat_b, _ in _DIRECTION_OPPOSITES:
        has_a = bool(pat_a.search(text))
        has_b = bool(pat_b.search(text))
        subj: Set[str] = set()
        if (has_a and not has_b) or (has_b and not has_a):
            for cl in clauses:
                if pat_a.search(cl) or pat_b.search(cl):
                    subj |= _extract_clause_subjects(cl)
        pol_flags.append((has_a, has_b, subj))
    return {"specs": specs, "pol_flags": pol_flags}


def _detect_conflict_from_features(feat_a: Mapping[str, Any], feat_b: Mapping[str, Any]) -> Optional[str]:
    note_specs = feat_a["specs"]
    ev_specs = feat_b["specs"]

    if note_specs and ev_specs:
        spec_keys = {(s["family"], s["attr_key"]) for s in note_specs} & {
            (s["family"], s["attr_key"]) for s in ev_specs
        }
        for family, attr_key in sorted(spec_keys):
            n_list = [s for s in note_specs if s["family"] == family and s["attr_key"] == attr_key]
            e_list = [s for s in ev_specs if s["family"] == family and s["attr_key"] == attr_key]
            require_subj = family in ("port", "version", "region") or attr_key == family

            for ns in n_list:
                peer_ev = [
                    es
                    for es in e_list
                    if _subjects_match(ns["subjects"], es["subjects"], require_subject=require_subj)
                ]
                if not peer_ev:
                    continue
                peer_note = [
                    n2
                    for n2 in n_list
                    if _subjects_match(ns["subjects"], n2["subjects"], require_subject=require_subj)
                ]
                has_shared_val = any(
                    _spec_values_equal(n2["value"], es["value"])
                    for n2 in peer_note
                    for es in peer_ev
                )
                if not has_shared_val:
                    n_disp = sorted({n2["display"] for n2 in peer_note})
                    e_disp = sorted({es["display"] for es in peer_ev})
                    if family == "port":
                        return f"port_mismatch:{n_disp}!={e_disp}"
                    if family == "version":
                        return f"version_mismatch:{n_disp}!={e_disp}"
                    if family == "region":
                        return f"region_mismatch:{n_disp}!={e_disp}"
                    return f"spec_conflict:{attr_key}({n_disp}!={e_disp})"

    for idx, (_, _, label) in enumerate(_DIRECTION_OPPOSITES):
        a_n, b_n, subj_n = feat_a["pol_flags"][idx]
        a_e, b_e, subj_e = feat_b["pol_flags"][idx]
        if (a_n and not b_n and b_e and not a_e) or (b_n and not a_n and a_e and not b_e):
            if _subjects_match(subj_n, subj_e, require_subject=True):
                return f"directional_or_polarity_conflict:{label}"
    return None


def detect_structural_conflict(note_text: str, evidence_text: str) -> Optional[str]:
    """Deterministically detect same-subject spec mismatches or polarity flips (0 LLM tokens)."""
    return _detect_conflict_from_features(
        _precompute_audit_features(note_text),
        _precompute_audit_features(evidence_text),
    )


_detect_structural_conflict = detect_structural_conflict


def _default_conformal_scorer(
    pairs: Sequence[Tuple[str, str]],
) -> Tuple[List[Dict[str, float]], str]:
    """Zero-dependency deterministic fallback scorer (returns neutral NLI probabilities)."""
    return (
        [
            {
                "p_entail": 0.0,
                "p_contradict": 0.0,
                "p_neutral": 1.0,
                "margin_score": 0.5,
            }
            for _ in pairs
        ],
        "deterministic_fallback",
    )


def _item_sort_key(item: Mapping[str, Any]) -> Tuple[datetime, datetime, str]:
    epoch_min = datetime(1970, 1, 1, tzinfo=timezone.utc)
    vt = _parse_iso_dt(item.get("valid_time")) or epoch_min
    ct = _parse_iso_dt(item.get("created_at")) or epoch_min
    return (vt, ct, str(item.get("item_id") or ""))


def _make_local_nli_contradiction_scorer(
    model_name: str = "MoritzLaurer/DeBERTa-v3-base-mnli-fever-anli",
) -> Any:
    """Build an offline 3-class NLI contradiction scorer (`local_files_only=True`)."""
    from .local_ml import _resolve_hf_local_snapshot

    snap = _resolve_hf_local_snapshot(model_name)
    if snap is None:
        raise RuntimeError(
            f"Local offline NLI model snapshot not found for {model_name!r}. "
            "Install `pip install 'mories-lite[local-ml]'` and pre-cache the HF snapshot."
        )
    try:
        import torch  # type: ignore[import-not-found]
        from transformers import AutoModelForSequenceClassification, AutoTokenizer  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError("Opt-in --nli requires `pip install 'mories-lite[local-ml]'`") from exc

    tok = AutoTokenizer.from_pretrained(snap, local_files_only=True)
    allow_pickle = os.environ.get("MORIES_LITE_ALLOW_PICKLE_WEIGHTS", "0").strip().lower() in ("1", "true", "yes")
    mdl = AutoModelForSequenceClassification.from_pretrained(
        snap, local_files_only=True, use_safetensors=(not allow_pickle)
    )
    mdl.eval()
    device = "cpu"
    if torch.cuda.is_available():
        device = "cuda"
    elif getattr(torch.backends, "mps", None) is not None and torch.backends.mps.is_available():
        device = "mps"
    mdl.to(device)
    id2label = getattr(mdl.config, "id2label", {}) or {}
    contra_idx = next((int(k) for k, v in id2label.items() if "contra" in str(v).lower()), 0)
    ent_idx = next((int(k) for k, v in id2label.items() if "entail" in str(v).lower()), 2)

    def _score(pairs: Sequence[Tuple[str, str]]) -> Tuple[List[Dict[str, float]], str]:
        out: List[Dict[str, float]] = []
        with torch.no_grad():
            for start in range(0, len(pairs), 16):
                chunk = pairs[start : start + 16]
                left = [str(a) for a, _ in chunk]
                right = [str(b) for _, b in chunk]
                enc = tok(left, right, padding=True, truncation=True, max_length=256, return_tensors="pt")
                enc = {k: v.to(device) for k, v in enc.items()}
                probs = torch.softmax(mdl(**enc).logits, dim=-1).detach().cpu().tolist()
                for row in probs:
                    p_c = float(row[contra_idx])
                    p_e = float(row[ent_idx])
                    p_n = max(0.0, 1.0 - p_c - p_e)
                    out.append({
                        "p_contradict": p_c,
                        "p_entail": p_e,
                        "p_neutral": p_n,
                        "margin_score": p_c - p_e,
                    })
        return out, f"local_nli:{model_name}"

    return _score


DEFAULT_MAX_AUDIT_ITEMS = 10_000
DEFAULT_MAX_AUDIT_PAIRS = 100_000
DEFAULT_MAX_NLI_PAIRS = 512


def audit_store_conflicts(
    store: Any,
    *,
    namespace: str = "default",
    viewer_agent_id: Optional[str] = None,
    include_experience: bool = False,
    auto_link_contradicts: bool = False,
    bundle: Optional[Mapping[str, Any]] = None,
    use_nli: bool = False,
    nli_model: str = "MoritzLaurer/DeBERTa-v3-base-mnli-fever-anli",
    entailment_scorer: Optional[Any] = None,
    contradiction_threshold: float = DEFAULT_CONTRADICTION_THRESHOLD,
    contradiction_margin: float = DEFAULT_CONTRADICTION_MARGIN,
    max_items: int = DEFAULT_MAX_AUDIT_ITEMS,
    max_pairs: int = DEFAULT_MAX_AUDIT_PAIRS,
    max_nli_pairs: int = DEFAULT_MAX_NLI_PAIRS,
) -> Dict[str, Any]:
    """Audit active non-superseded items in a MoriesLiteStore for deterministic (and opt-in NLI) conflicts.

    Non-destructive guarantee:
      - Never deletes, overwrites, or auto-supersedes active items (`auto_mutated=False`).
      - Default (`use_nli=False`): 0 LLM tokens, 0 neural inference, 100% deterministic.
      - Opt-in (`use_nli=True` or custom `entailment_scorer`): additionally checks topically
        overlapping active pairs with a local 3-class NLI model to catch pure semantic contradictions.
    """
    eff_bundle = (
        bundle
        if bundle is not None
        else store.export_bundle(
            namespace=namespace,
            include_revoked=False,
            viewer_agent_id=viewer_agent_id,
        )
    )
    items: List[Dict[str, Any]] = list(eff_bundle.get("items") or [])
    relations: List[Dict[str, Any]] = list(eff_bundle.get("relations") or [])

    superseded_ids: Set[str] = set()
    contradict_pairs: Set[Tuple[str, str]] = set()
    for rel in relations:
        rtype = str(rel.get("rel_type") or "")
        src = str(rel.get("source_id") or "")
        tgt = str(rel.get("target_id") or "")
        if rtype == "SUPERSEDES" and tgt:
            superseded_ids.add(tgt)
        elif rtype == "CONTRADICTS" and src and tgt:
            contradict_pairs.add(tuple(sorted((src, tgt))))

    candidates: List[Dict[str, Any]] = []
    for it in items:
        iid = str(it.get("item_id") or "")
        if not iid or iid in superseded_ids:
            continue
        kind = str(it.get("memory_kind") or "fact").lower()
        if not include_experience and kind == "experience":
            continue
        candidates.append(it)

    candidates.sort(key=lambda x: str(x["item_id"]))
    total_candidates = len(candidates)
    max_audit_items = int(max_items)
    max_audit_pairs = int(max_pairs)
    eff_max_nli_pairs = max(1, int(max_nli_pairs))
    if max_audit_items < 0 or max_audit_pairs < 0:
        raise ValueError("max_items and max_pairs must be >= 0 (0 = unlimited)")
    audit_truncated = False
    if max_audit_items > 0 and len(candidates) > max_audit_items:
        candidates = candidates[-max_audit_items:]
        audit_truncated = True

    precomputed = [_precompute_audit_features(str(it.get("content") or "")) for it in candidates]
    topic_tokens = [_tokenize_topic(str(it.get("content") or "")) for it in candidates] if (use_nli or entailment_scorer) else []

    active_scorer = entailment_scorer
    if active_scorer is None and use_nli:
        active_scorer = _make_local_nli_contradiction_scorer(nli_model)

    detected_pairs: List[Tuple[Dict[str, Any], Dict[str, Any], str]] = []
    nli_candidate_pairs: List[Tuple[int, int]] = []
    pairs_evaluated = 0

    # Inverted bucket index:
    # 1) Spec buckets by (family, attr_key)
    # 2) Subject-keyed opposite-polarity buckets ((p_idx, subject) -> (side_a, side_b))
    #    Eliminates wasted same-polarity pairs and avoids truncating large wikis (4,000+ items).
    det_buckets: Dict[str, List[int]] = {}
    pol_buckets: Dict[Tuple[int, str], Tuple[List[int], List[int]]] = {}
    for idx, feat in enumerate(precomputed):
        sp_keys: Set[str] = set()
        for sp in feat["specs"]:
            sp_keys.add(f"sp:{sp['family']}:{sp['attr_key']}")
        for k in sp_keys:
            det_buckets.setdefault(k, []).append(idx)
        for p_idx, (a_f, b_f, subjs) in enumerate(feat["pol_flags"]):
            if not subjs:
                continue
            if a_f and not b_f:
                for s_tok in subjs:
                    pol_buckets.setdefault((p_idx, s_tok), ([], []))[0].append(idx)
            elif b_f and not a_f:
                for s_tok in subjs:
                    pol_buckets.setdefault((p_idx, s_tok), ([], []))[1].append(idx)

    seen_pair_idxs: Set[Tuple[int, int]] = set()
    max_spec_bucket = 1_000 if max_audit_pairs > 0 else 0
    for bucket_idxs in det_buckets.values():
        if len(bucket_idxs) < 2:
            continue
        if max_spec_bucket > 0 and len(bucket_idxs) > max_spec_bucket:
            bucket_idxs = bucket_idxs[-max_spec_bucket:]
            audit_truncated = True
        for bi in range(len(bucket_idxs)):
            i = bucket_idxs[bi]
            for bj in range(bi + 1, len(bucket_idxs)):
                j = bucket_idxs[bj]
                pair_ij = (i, j) if i < j else (j, i)
                if pair_ij in seen_pair_idxs:
                    continue
                if max_audit_pairs > 0 and pairs_evaluated >= max_audit_pairs:
                    audit_truncated = True
                    break
                seen_pair_idxs.add(pair_ij)
                pairs_evaluated += 1
                reason_code = _detect_conflict_from_features(precomputed[pair_ij[0]], precomputed[pair_ij[1]])
                if reason_code is not None:
                    detected_pairs.append((candidates[pair_ij[0]], candidates[pair_ij[1]], reason_code))
            if max_audit_pairs > 0 and pairs_evaluated >= max_audit_pairs:
                break
        if max_audit_pairs > 0 and pairs_evaluated >= max_audit_pairs:
            break

    # Opposite-polarity subject-matched pairs
    if max_audit_pairs == 0 or pairs_evaluated < max_audit_pairs:
        for side_a, side_b in pol_buckets.values():
            if not side_a or not side_b:
                continue
            for i in side_a:
                for j in side_b:
                    if i == j:
                        continue
                    pair_ij = (i, j) if i < j else (j, i)
                    if pair_ij in seen_pair_idxs:
                        continue
                    if max_audit_pairs > 0 and pairs_evaluated >= max_audit_pairs:
                        audit_truncated = True
                        break
                    seen_pair_idxs.add(pair_ij)
                    pairs_evaluated += 1
                    reason_code = _detect_conflict_from_features(precomputed[pair_ij[0]], precomputed[pair_ij[1]])
                    if reason_code is not None:
                        detected_pairs.append((candidates[pair_ij[0]], candidates[pair_ij[1]], reason_code))
                if max_audit_pairs > 0 and pairs_evaluated >= max_audit_pairs:
                    break
            if max_audit_pairs > 0 and pairs_evaluated >= max_audit_pairs:
                break

    if active_scorer is not None:
        tok_buckets: Dict[str, List[int]] = {}
        for idx, toks in enumerate(topic_tokens):
            for t in toks:
                tok_buckets.setdefault(t, []).append(idx)
        nli_seen: Set[Tuple[int, int]] = set(seen_pair_idxs)
        for bucket_idxs in tok_buckets.values():
            if len(bucket_idxs) < 2 or len(bucket_idxs) > 200:
                continue
            for bi in range(len(bucket_idxs)):
                i = bucket_idxs[bi]
                for bj in range(bi + 1, len(bucket_idxs)):
                    j = bucket_idxs[bj]
                    pair_ij = (i, j) if i < j else (j, i)
                    if pair_ij in nli_seen:
                        continue
                    nli_seen.add(pair_ij)
                    ta, tb = topic_tokens[pair_ij[0]], topic_tokens[pair_ij[1]]
                    if ta and tb:
                        overlap = len(ta & tb) / max(1, min(len(ta), len(tb)))
                        if overlap >= DEFAULT_TOPICAL_OVERLAP_MIN:
                            nli_candidate_pairs.append(pair_ij)
                            if len(nli_candidate_pairs) >= eff_max_nli_pairs:
                                audit_truncated = True
                                break
                if len(nli_candidate_pairs) >= eff_max_nli_pairs:
                    break
            if len(nli_candidate_pairs) >= eff_max_nli_pairs:
                break

    nli_backend = "none"
    if active_scorer is not None and nli_candidate_pairs:
        raw_nli_pairs = [
            (str(candidates[i].get("content") or ""), str(candidates[j].get("content") or ""))
            for i, j in nli_candidate_pairs
        ]
        nli_scores, nli_backend = active_scorer(raw_nli_pairs)
        pairs_evaluated += len(nli_candidate_pairs)
        for (i, j), sc in zip(nli_candidate_pairs, nli_scores):
            p_c = float(sc.get("p_contradict", 0.0))
            p_e = float(sc.get("p_entail", 0.0))
            if p_c >= contradiction_threshold and (p_c - p_e) >= contradiction_margin:
                detected_pairs.append(
                    (
                        candidates[i],
                        candidates[j],
                        f"nli_semantic_contradiction(p_contra={p_c:.3f},p_entail={p_e:.3f})",
                    )
                )

    conflicts: List[Dict[str, Any]] = []
    auto_linked_count = 0

    for a, b, reason_code in detected_pairs:

            key_a = _item_sort_key(a)
            key_b = _item_sort_key(b)
            if key_a[:2] == key_b[:2]:
                older, newer = (a, b) if str(a["item_id"]) < str(b["item_id"]) else (b, a)
                tied_time = True
            elif key_a < key_b:
                older, newer = a, b
                tied_time = False
            else:
                older, newer = b, a
                tied_time = False

            protected = _is_protected_memory(a) or _is_protected_memory(b)
            if protected:
                recommended_action = "escalate_human_review"
                resolution_reason = "protected_anchor_conflict"
                winner_id: Optional[str] = None
                loser_id: Optional[str] = None
            elif tied_time:
                recommended_action = "escalate_human_review"
                resolution_reason = "tied_bitemporal_timestamp"
                winner_id = None
                loser_id = None
            else:
                recommended_action = "propose_supersede"
                resolution_reason = "newer_valid_time_supersede_proposal"
                winner_id = str(newer["item_id"])
                loser_id = str(older["item_id"])

            pair_key = tuple(sorted((str(a["item_id"]), str(b["item_id"]))))
            already_linked = pair_key in contradict_pairs
            linked_now = False
            if auto_link_contradicts and not already_linked:
                try:
                    store.link_relation(
                        source_id=str(newer["item_id"]),
                        target_id=str(older["item_id"]),
                        rel_type="CONTRADICTS",
                        namespace=namespace,
                        viewer_agent_id=viewer_agent_id,
                        reason=reason_code[:120],
                    )
                    contradict_pairs.add(pair_key)
                    already_linked = True
                    linked_now = True
                    auto_linked_count += 1
                except Exception:
                    linked_now = False

            seed = json.dumps([namespace, pair_key[0], pair_key[1], reason_code], separators=(",", ":"))
            conflict_id = "aud-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]
            conflicts.append({
                "conflict_id": conflict_id,
                "namespace": namespace,
                "structural_conflict": reason_code,
                "older_item_id": str(older["item_id"]),
                "newer_item_id": str(newer["item_id"]),
                "older_valid_time": str(older.get("valid_time") or ""),
                "newer_valid_time": str(newer.get("valid_time") or ""),
                "older_agent_id": str(older.get("agent_id") or "default"),
                "newer_agent_id": str(newer.get("agent_id") or "default"),
                "older_preview": re.sub(r"\s+", " ", str(older.get("content") or ""))[:140],
                "newer_preview": re.sub(r"\s+", " ", str(newer.get("content") or ""))[:140],
                "recommended_action": recommended_action,
                "resolution_reason": resolution_reason,
                "winner_item_id": winner_id,
                "loser_item_id": loser_id,
                "contradicts_edge_active": already_linked,
                "linked_now": linked_now,
                "auto_mutated": False,
            })

    conflicts.sort(key=lambda c: c["conflict_id"])
    hygiene = _compute_rule_hygiene(candidates)
    return {
        "ok": True,
        "namespace": namespace,
        "audited_at": _now_utc_iso(),
        "items_scanned": len(candidates),
        "total_candidates": total_candidates,
        "superseded_excluded": len(superseded_ids),
        "pairs_evaluated": pairs_evaluated,
        "audit_truncated": audit_truncated,
        "conflicts_found": len(conflicts),
        "auto_link_contradicts": bool(auto_link_contradicts),
        "auto_linked_count": auto_linked_count,
        "auto_mutated": False,
        "llm_tokens_used": 0,
        "nli_backend": nli_backend,
        "hygiene": hygiene,
        "conflicts": conflicts,
    }


__all__ = [
    "DEFAULT_CONTRADICTION_MARGIN",
    "DEFAULT_CONTRADICTION_THRESHOLD",
    "DEFAULT_MAX_AUDIT_ITEMS",
    "DEFAULT_MAX_AUDIT_PAIRS",
    "DEFAULT_MAX_NLI_PAIRS",
    "DEFAULT_TOPICAL_OVERLAP_MIN",
    "PROTECTED_MEMORY_LABELS",
    "audit_store_conflicts",
    "detect_structural_conflict",
    "extract_structured_specs",
]
