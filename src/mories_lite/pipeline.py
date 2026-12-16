"""3-Stage 0-LLM Deterministic Migration & Ingestion Pipeline.

Stage 1: Parse local Obsidian / LLM-Wiki / CLAUDE.md or offline Graph (JSON/APOC/GraphML) safely.
Stage 2: Idempotent 2-pass ingestion (`content_sha256` cross-root dedup + `request_id` replay +
         multi-tier SUPERSEDES/CONTRADICTS/RELATED_TO resolution across bundle & existing DB + working_state).
Stage 3: Post-import 0-LLM conflict audit (opt-in local `--nli`, configurable `max_items`/`max_pairs`)
         + optional Obsidian Wiki & Cypher/GraphML/JSON-LD outputs.
"""
from __future__ import annotations

from collections import Counter
import hashlib
from pathlib import Path
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple
import unicodedata

from .dream_audit import (
    DEFAULT_MAX_AUDIT_ITEMS,
    DEFAULT_MAX_AUDIT_PAIRS,
    audit_store_conflicts,
)
from .graph_interop import (
    SUPPORTED_GRAPH_EXPORT_FORMATS,
    export_graph_to_file,
    parse_graph_file,
)
from .importers import ParsedWikiBundle, parse_wiki_source
from .store import (
    MoriesPersonalLiteEngine,
    PersonalLiteValidationError,
    _validate_namespace,
)
from .wiki_export import export_markdown_wiki

ALLOWED_DEDUP_MODES: frozenset[str] = frozenset({"content", "warn", "path"})
_NORM_STRIP_RE = re.compile(r"[^0-9a-z가-힣]+")
_PAREN_NOISE_RE = re.compile(r"\([^)]{1,64}\)|\[[^\]]{1,64}\]")
_BRACKET_TITLE_RE = re.compile(r"^\[([^\]]{1,200})\]")


def _content_sha256(text: str) -> str:
    return hashlib.sha256(str(text or "").encode("utf-8")).hexdigest()


def _norm_ref_variants(raw: str) -> List[str]:
    """Build deterministic normalized lookup slugs for free-text titles, file paths, and Korean/EN labels."""
    s = unicodedata.normalize("NFKC", str(raw or "")).strip().lower()
    if not s:
        return []
    # Strip markdown extensions & wikilink wrappers if present
    s = s.strip("[]")
    if "|" in s:
        s = s.split("|", 1)[0].strip()
    if "#" in s:
        s = s.split("#", 1)[0].strip()
    for ext in (".markdown", ".md", ".txt"):
        if s.endswith(ext):
            s = s[: -len(ext)]
            break
    out: List[str] = []
    seen: Set[str] = set()

    def _add(val: str) -> None:
        compact = _NORM_STRIP_RE.sub("", val)
        if compact and compact not in seen:
            seen.add(compact)
            out.append(compact)

    _add(s)
    # Also register basename if path-like
    if "/" in s:
        _add(s.rsplit("/", 1)[-1])
    # Also register parenthetical-stripped form (e.g., "구버전 스펙 (v1)" -> "구버전스펙")
    no_paren = _PAREN_NOISE_RE.sub(" ", s).strip()
    if no_paren and no_paren != s:
        _add(no_paren)
    return out


def _extract_existing_db_index(
    engine: MoriesPersonalLiteEngine,
    *,
    namespace: str,
    viewer_agent_id: str,
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, List[str]], Dict[str, List[str]], Dict[str, str]]:
    """Index active DB items for cross-root content dedup and relation target resolution."""
    by_content_hash: Dict[str, Dict[str, Any]] = {}
    exact_keys: Dict[str, List[str]] = {}
    norm_keys: Dict[str, List[str]] = {}
    id_to_doc_key: Dict[str, str] = {}

    if engine.crypto_enabled:
        # Avoid decrypting full store if crypto is enabled and caller did not need plaintext scan;
        # still index by plaintext content_sha256 column via export_bundle (engine holds active DEK).
        pass
    try:
        existing_bundle = engine.export_bundle(
            namespace=namespace,
            include_revoked=False,
            viewer_agent_id=viewer_agent_id,
        )
    except Exception:
        return by_content_hash, exact_keys, norm_keys, id_to_doc_key

    def _reg_exact(k: str, iid: str) -> None:
        clean = str(k or "").strip().lower()
        if clean:
            lst = exact_keys.setdefault(clean, [])
            if iid not in lst:
                lst.append(iid)

    def _reg_norm(k: str, iid: str) -> None:
        for v in _norm_ref_variants(k):
            lst = norm_keys.setdefault(v, [])
            if iid not in lst:
                lst.append(iid)

    for it in existing_bundle.get("items") or []:
        if not isinstance(it, Mapping):
            continue
        iid = str(it.get("item_id") or "").strip()
        if not iid:
            continue
        content = str(it.get("content") or "")
        ch = str(it.get("content_sha256") or _content_sha256(content))
        meta = it.get("metadata") if isinstance(it.get("metadata"), Mapping) else {}
        src_file = str(meta.get("source_file") or "")
        doc_key = src_file.lower() if src_file else iid
        id_to_doc_key[iid] = doc_key

        if ch and ch not in by_content_hash:
            by_content_hash[ch] = {
                "item_id": iid,
                "state": str(it.get("state") or "active"),
                "source_file": src_file,
            }

        # Register item_id, source_file, stem, heading, bracket title, and identifiers
        _reg_exact(iid, iid)
        _reg_norm(iid, iid)
        if src_file:
            p = Path(src_file)
            for k in (src_file, p.with_suffix("").as_posix(), p.stem):
                _reg_exact(k, iid)
                _reg_norm(k, iid)
        heading = str(meta.get("heading") or "").strip()
        if heading:
            _reg_exact(heading, iid)
            _reg_norm(heading, iid)
        bm = _BRACKET_TITLE_RE.match(content.strip())
        if bm:
            raw_title_part = bm.group(1).strip()
            _reg_exact(raw_title_part, iid)
            _reg_norm(raw_title_part, iid)
            if " / " in raw_title_part:
                t_head = raw_title_part.split(" / ", 1)[0].strip()
                _reg_exact(t_head, iid)
                _reg_norm(t_head, iid)
        for ident in meta.get("identifiers") or []:
            if isinstance(ident, str) and ident.strip():
                _reg_exact(ident, iid)
                _reg_norm(ident, iid)

    return by_content_hash, exact_keys, norm_keys, id_to_doc_key


def _resolve_relation_target_ids(
    ref: str,
    *,
    src_id: str,
    exact_keys: Mapping[str, List[str]],
    norm_keys: Mapping[str, List[str]],
    id_to_doc_key: Mapping[str, str],
) -> Tuple[List[str], str]:
    """Deterministic 3-tier resolver: exact key -> normalized slug -> unique substring match.

    Returns `(target_ids, resolution_status)` where status is one of:
    `'exact' | 'normalized' | 'substring' | 'ambiguous_target' | 'target_not_found'`.
    """
    clean = str(ref or "").strip().lower()
    if not clean:
        return [], "target_not_found"

    # Tier 1: Exact match (item_id, rel_no_ext, stem, id, title, heading)
    t1 = [t for t in exact_keys.get(clean, ()) if t != src_id]
    if t1:
        return t1, "exact"

    # Tier 2: Normalized slug match (handles spaces/hyphens/punctuation/parentheticals)
    variants = _norm_ref_variants(ref)
    for v in variants:
        t2 = [t for t in norm_keys.get(v, ()) if t != src_id]
        if t2:
            # Ensure target resolves unambiguously to at most 1 logical document (all its chunks ok)
            docs = {id_to_doc_key.get(t, t) for t in t2}
            if len(docs) == 1:
                return t2, "normalized"
            return [], "ambiguous_target"

    # Tier 3: Unambiguous substring match on normalized keys (len >= 4, unique logical doc only)
    for v in variants:
        if len(v) < 4:
            continue
        matched_ids: List[str] = []
        matched_docs: Set[str] = set()
        for nk, iids in norm_keys.items():
            if len(nk) < 4:
                continue
            if v in nk or (len(nk) >= 6 and nk in v):
                for t in iids:
                    if t == src_id:
                        continue
                    dk = id_to_doc_key.get(t, t)
                    matched_docs.add(dk)
                    if t not in matched_ids:
                        matched_ids.append(t)
                    if len(matched_docs) > 1:
                        break
            if len(matched_docs) > 1:
                break
        if len(matched_docs) == 1 and matched_ids:
            return matched_ids, "substring"
        if len(matched_docs) > 1:
            return [], "ambiguous_target"

    return [], "target_not_found"


def ingest_parsed_bundle(
    engine: MoriesPersonalLiteEngine,
    bundle: ParsedWikiBundle,
    *,
    namespace: str = "default",
    agent_id: str = "importer",
    source_type: str = "wiki",
    dry_run: bool = False,
    dedup_mode: str = "content",
    run_audit: bool = True,
    auto_link_contradicts: bool = False,
    auto_link_related: bool = True,
    max_auto_related_per_doc: int = 5,
    audit_max_items: int = DEFAULT_MAX_AUDIT_ITEMS,
    audit_max_pairs: int = DEFAULT_MAX_AUDIT_PAIRS,
    use_nli: bool = False,
    nli_model: str = "MoritzLaurer/DeBERTa-v3-base-mnli-fever-anli",
    wiki_out: Optional[str | Path] = None,
    graph_out: Optional[str | Path] = None,
    graph_format: str = "cypher",
    allow_plaintext_export: bool = False,
) -> Dict[str, Any]:
    """Execute 2-pass idempotent ingestion + optional 0-LLM conflict audit and outbound exports."""
    ns = _validate_namespace(namespace)
    eff_dedup = str(dedup_mode or "content").strip().lower()
    if eff_dedup not in ALLOWED_DEDUP_MODES:
        raise PersonalLiteValidationError(
            f"Unsupported dedup_mode {dedup_mode!r}; expected one of {sorted(ALLOWED_DEDUP_MODES)}"
        )
    # Fail closed BEFORE mutating SQLite if outbound export options are invalid or forbidden under crypto mode
    if not dry_run:
        if graph_out is not None and str(graph_format or "cypher").strip().lower() not in SUPPORTED_GRAPH_EXPORT_FORMATS:
            raise PersonalLiteValidationError(
                f"Unsupported graph format {graph_format!r}; expected {sorted(SUPPORTED_GRAPH_EXPORT_FORMATS)}"
            )
        if engine.crypto_enabled and not allow_plaintext_export and (wiki_out is not None or graph_out is not None):
            raise PersonalLiteValidationError(
                "Refusing plaintext outbound wiki/graph export from crypto_enabled=True database "
                "(pass allow_plaintext_export=True / --allow-plaintext-export to override)"
            )

    # Index existing active DB items for cross-root content dedup AND relation resolution (also used in dry_run!)
    existing_by_hash, db_exact_keys, db_norm_keys, db_id_to_doc = _extract_existing_db_index(
        engine, namespace=ns, viewer_agent_id=agent_id
    )

    counts_by_kind = Counter(rec.memory_kind for rec in bundle.records)
    counts_by_doc_type = Counter(str(rec.metadata.get("doc_type") or "knowledge") for rec in bundle.records)
    declared_sup = sum(len(rec.supersedes_refs) for rec in bundle.records)
    declared_con = sum(len(rec.contradicts_refs) for rec in bundle.records)
    declared_rel = sum(len(rec.related_refs) for rec in bundle.records)

    # Dry-run simulation using the EXACT same content dedup & 3-tier relation resolver as live execution!
    if dry_run:
        sim_exact: Dict[str, List[str]] = {k: list(v) for k, v in db_exact_keys.items()}
        sim_norm: Dict[str, List[str]] = {k: list(v) for k, v in db_norm_keys.items()}
        sim_id_to_doc: Dict[str, str] = dict(db_id_to_doc)
        sim_primary_by_key: Dict[str, str] = {}
        sim_seen_hashes: Dict[str, Dict[str, Any]] = dict(existing_by_hash)

        planned_new = 0
        planned_dedup_skips = 0
        dup_warnings: List[Dict[str, str]] = []
        sim_recs: List[Tuple[Any, str]] = []

        for idx, rec in enumerate(bundle.records):
            ch = _content_sha256(rec.content)
            existing = sim_seen_hashes.get(ch)
            if existing is not None:
                sim_iid = existing["item_id"]
                if existing.get("source_file") and existing["source_file"] != rec.source_file and len(dup_warnings) < 20:
                    dup_warnings.append({
                        "source_file": rec.source_file,
                        "existing_source_file": existing["source_file"],
                        "existing_item_id": sim_iid,
                    })
                if eff_dedup == "content":
                    planned_dedup_skips += 1
                else:
                    planned_new += 1
            else:
                sim_iid = f"planned:{idx}"
                planned_new += 1
                sim_seen_hashes[ch] = {"item_id": sim_iid, "source_file": rec.source_file}
            sim_id_to_doc[sim_iid] = rec.source_file.lower()
            for k in rec.source_keys:
                lst = sim_exact.setdefault(k, [])
                if sim_iid not in lst:
                    lst.append(sim_iid)
                for nv in _norm_ref_variants(k):
                    nl = sim_norm.setdefault(nv, [])
                    if sim_iid not in nl:
                        nl.append(sim_iid)
                if rec.chunk_index == 0:
                    sim_primary_by_key.setdefault(k, sim_iid)
            heading = str(rec.metadata.get("heading") or "").strip()
            if heading:
                hl = sim_exact.setdefault(heading.lower(), [])
                if sim_iid not in hl:
                    hl.append(sim_iid)
                for nv in _norm_ref_variants(heading):
                    nl = sim_norm.setdefault(nv, [])
                    if sim_iid not in nl:
                        nl.append(sim_iid)
            sim_recs.append((rec, sim_iid))

        resolvable_sup = 0
        resolvable_con = 0
        resolvable_rel = 0
        planned_unresolved = 0
        unresolved_samples: List[Dict[str, str]] = []
        for rec, src_id in sim_recs:
            for rel_type, refs in (("SUPERSEDES", rec.supersedes_refs), ("CONTRADICTS", rec.contradicts_refs)):
                for ref in refs:
                    tgts, status = _resolve_relation_target_ids(
                        ref,
                        src_id=src_id,
                        exact_keys=sim_exact,
                        norm_keys=sim_norm,
                        id_to_doc_key=sim_id_to_doc,
                    )
                    if tgts:
                        if rel_type == "SUPERSEDES":
                            resolvable_sup += 1
                        else:
                            resolvable_con += 1
                    else:
                        planned_unresolved += 1
                        if len(unresolved_samples) < 30:
                            unresolved_samples.append({
                                "source_file": rec.source_file,
                                "rel_type": rel_type,
                                "ref": ref,
                                "reason": status,
                            })
            for ref in rec.related_refs:
                tgt_id = sim_primary_by_key.get(ref)
                if tgt_id and tgt_id != src_id:
                    resolvable_rel += 1

        return {
            "ok": True,
            "dry_run": True,
            "namespace": ns,
            "profile": bundle.profile,
            "dedup_mode": eff_dedup,
            "source_root": bundle.source_root,
            "files_scanned": bundle.files_scanned,
            "files_skipped_sensitive": bundle.files_skipped_sensitive,
            "files_skipped_symlink": bundle.files_skipped_symlink,
            "files_skipped_oversized": bundle.files_skipped_oversized,
            "planned_items": len(bundle.records),
            "planned_new_items": planned_new,
            "planned_dedup_skips": planned_dedup_skips,
            "planned_by_kind": dict(sorted(counts_by_kind.items())),
            "planned_by_doc_type": dict(sorted(counts_by_doc_type.items())),
            "planned_working_states": len(bundle.working_states),
            "planned_relations": {
                "SUPERSEDES": resolvable_sup,
                "CONTRADICTS": resolvable_con,
                "RELATED_TO": resolvable_rel,
            },
            "declared_relations": {
                "SUPERSEDES": declared_sup,
                "CONTRADICTS": declared_con,
                "RELATED_TO": declared_rel,
            },
            "planned_unresolved_relations": planned_unresolved,
            "unresolved_refs": unresolved_samples,
            "duplicate_warnings": dup_warnings,
        }

    # Pass 1: Idempotent item ingestion with cross-root content-hash dedup
    imported = 0
    replayed = 0
    deduped_by_content = 0
    duplicate_warnings: List[Dict[str, str]] = []
    key_to_item_ids: Dict[str, List[str]] = {k: list(v) for k, v in db_exact_keys.items()}
    norm_to_item_ids: Dict[str, List[str]] = {k: list(v) for k, v in db_norm_keys.items()}
    id_to_doc_key: Dict[str, str] = dict(db_id_to_doc)
    seen_content_hashes: Dict[str, Dict[str, Any]] = dict(existing_by_hash)
    rec_to_item: List[Tuple[Any, str, str]] = []

    for rec in bundle.records:
        req_id = rec.idempotent_request_id(source_type=source_type)
        ch = _content_sha256(rec.content)
        existing_match = seen_content_hashes.get(ch)

        if existing_match is not None and eff_dedup == "content":
            iid = str(existing_match["item_id"])
            item_state = str(existing_match.get("state") or "active")
            if existing_match.get("source_file") == rec.source_file:
                replayed += 1
            else:
                deduped_by_content += 1
                if existing_match.get("source_file") and len(duplicate_warnings) < 20:
                    duplicate_warnings.append({
                        "source_file": rec.source_file,
                        "existing_source_file": str(existing_match["source_file"]),
                        "existing_item_id": iid,
                    })
        else:
            if (
                existing_match is not None
                and eff_dedup == "warn"
                and len(duplicate_warnings) < 20
            ):
                duplicate_warnings.append({
                    "source_file": rec.source_file,
                    "existing_source_file": str(existing_match.get("source_file") or ""),
                    "existing_item_id": str(existing_match["item_id"]),
                })
            res = engine.remember(
                content=rec.content,
                namespace=ns,
                memory_kind=rec.memory_kind,
                valid_time=rec.valid_time,
                subject_id=rec.subject_id,
                agent_id=agent_id,
                visibility="shared_local",
                metadata=rec.metadata,
                request_id=req_id,
                detect_lineage_hints=False,
            )
            iid = str(res["item_id"])
            item_state = str(res.get("state") or "active")
            if res.get("idempotent_replay"):
                replayed += 1
            else:
                imported += 1
            seen_content_hashes.setdefault(
                ch, {"item_id": iid, "state": item_state, "source_file": rec.source_file}
            )

        id_to_doc_key[iid] = rec.source_file.lower()
        for k in rec.source_keys:
            lst = key_to_item_ids.setdefault(k, [])
            if iid not in lst:
                lst.append(iid)
            for nv in _norm_ref_variants(k):
                nl = norm_to_item_ids.setdefault(nv, [])
                if iid not in nl:
                    nl.append(iid)
        heading = str(rec.metadata.get("heading") or "").strip()
        if heading:
            hl = key_to_item_ids.setdefault(heading.lower(), [])
            if iid not in hl:
                hl.append(iid)
            for nv in _norm_ref_variants(heading):
                nl = norm_to_item_ids.setdefault(nv, [])
                if iid not in nl:
                    nl.append(iid)
        rec_to_item.append((rec, iid, item_state))

    # Pass 2: Link explicit SUPERSEDES / CONTRADICTS / RELATED_TO edges across bundle + existing DB
    edges_linked = 0
    related_linked = 0
    edges_unresolved = 0
    unresolved_samples: List[Dict[str, str]] = []
    superseded_item_ids: Set[str] = set()

    primary_item_by_key: Dict[str, str] = {}
    primary_records: List[Tuple[Any, str]] = []
    seen_files: Set[str] = set()
    for rec, iid, _ in rec_to_item:
        if rec.chunk_index == 0 and rec.source_file not in seen_files:
            seen_files.add(rec.source_file)
            primary_records.append((rec, iid))
            for k in rec.source_keys:
                primary_item_by_key.setdefault(k, iid)

    linked_related_pairs: Set[Tuple[str, str]] = set()
    for rec, src_id, _ in rec_to_item:
        for rel_type, refs in (("SUPERSEDES", rec.supersedes_refs), ("CONTRADICTS", rec.contradicts_refs)):
            for ref in refs:
                tgt_ids, status = _resolve_relation_target_ids(
                    ref,
                    src_id=src_id,
                    exact_keys=key_to_item_ids,
                    norm_keys=norm_to_item_ids,
                    id_to_doc_key=id_to_doc_key,
                )
                if not tgt_ids:
                    edges_unresolved += 1
                    if len(unresolved_samples) < 30:
                        unresolved_samples.append({
                            "source_file": rec.source_file,
                            "rel_type": rel_type,
                            "ref": ref,
                            "reason": status,
                        })
                    continue
                for tgt_id in tgt_ids:
                    try:
                        lres = engine.link_relation(
                            source_id=src_id,
                            target_id=tgt_id,
                            rel_type=rel_type,
                            namespace=ns,
                            viewer_agent_id=agent_id,
                            reason=f"imported:{source_type}:{status}",
                        )
                        if lres.get("ok") and not lres.get("already_active"):
                            edges_linked += 1
                        if rel_type == "SUPERSEDES":
                            superseded_item_ids.add(tgt_id)
                    except Exception:
                        edges_unresolved += 1
        for ref in rec.related_refs:
            tgt_id = primary_item_by_key.get(ref)
            if not tgt_id:
                cand_tgts, _ = _resolve_relation_target_ids(
                    ref,
                    src_id=src_id,
                    exact_keys=key_to_item_ids,
                    norm_keys=norm_to_item_ids,
                    id_to_doc_key=id_to_doc_key,
                )
                tgt_id = cand_tgts[0] if cand_tgts else None
            if not tgt_id or tgt_id == src_id:
                continue
            pair = (src_id, tgt_id) if src_id < tgt_id else (tgt_id, src_id)
            if pair in linked_related_pairs:
                continue
            try:
                lres = engine.link_relation(
                    source_id=src_id,
                    target_id=tgt_id,
                    rel_type="RELATED_TO",
                    namespace=ns,
                    viewer_agent_id=agent_id,
                    reason=f"link:{source_type}",
                )
                if lres.get("ok"):
                    linked_related_pairs.add(pair)
                    if not lres.get("already_active"):
                        related_linked += 1
            except Exception:
                pass

    # Deterministic 0-LLM auto-linking by shared R&D identifiers (DOI/arXiv/patent/standard) or >=2 shared rare tags
    if auto_link_related and len(primary_records) >= 2:
        cap_per_doc = max(1, min(10, int(max_auto_related_per_doc)))
        ident_postings: Dict[str, List[str]] = {}
        tag_postings: Dict[str, List[str]] = {}
        doc_idents: Dict[str, Set[str]] = {}
        doc_tags: Dict[str, Set[str]] = {}
        for rec, iid in primary_records:
            idents = {str(x).strip().lower() for x in (rec.metadata.get("identifiers") or []) if str(x).strip()}
            tags = {str(x).strip().lstrip("#").lower() for x in (rec.metadata.get("tags") or []) if str(x).strip()}
            doc_idents[iid] = idents
            doc_tags[iid] = tags
            for ident in idents:
                ident_postings.setdefault(ident, []).append(iid)
            for tg in tags:
                tag_postings.setdefault(tg, []).append(iid)

        n_primary = len(primary_records)
        max_tag_df = min(64, max(4, int(n_primary * 0.30))) if n_primary >= 10 else n_primary
        auto_deg: Counter[str] = Counter()
        for _, src_id in primary_records:
            if auto_deg[src_id] >= cap_per_doc:
                continue
            cand_scores: Counter[str] = Counter()
            cand_reason: Dict[str, str] = {}
            for ident in doc_idents.get(src_id, ()):
                plist = ident_postings.get(ident, ())
                if len(plist) <= 20:
                    for nb in plist:
                        if nb != src_id and auto_deg[nb] < cap_per_doc:
                            cand_scores[nb] += 10
                            cand_reason.setdefault(nb, f"shared_id:{ident[:40]}")
            src_tags = doc_tags.get(src_id, ())
            if len(src_tags) >= 2:
                tag_overlap: Counter[str] = Counter()
                for tg in src_tags:
                    plist = tag_postings.get(tg, ())
                    if len(plist) <= max_tag_df:
                        for nb in plist:
                            if nb != src_id and auto_deg[nb] < cap_per_doc:
                                tag_overlap[nb] += 1
                for nb, cnt in tag_overlap.items():
                    if cnt >= 2:
                        cand_scores[nb] += cnt * 2
                        cand_reason.setdefault(nb, f"shared_tags:{cnt}")
            for nb, _ in cand_scores.most_common(cap_per_doc * 2):
                if auto_deg[src_id] >= cap_per_doc:
                    break
                if auto_deg[nb] >= cap_per_doc:
                    continue
                pair = (src_id, nb) if src_id < nb else (nb, src_id)
                if pair in linked_related_pairs:
                    continue
                try:
                    lres = engine.link_relation(
                        source_id=src_id,
                        target_id=nb,
                        rel_type="RELATED_TO",
                        namespace=ns,
                        viewer_agent_id=agent_id,
                        reason=cand_reason.get(nb, "auto_related"),
                    )
                    if lres.get("ok"):
                        linked_related_pairs.add(pair)
                        auto_deg[src_id] += 1
                        auto_deg[nb] += 1
                        if not lres.get("already_active"):
                            related_linked += 1
                except Exception:
                    pass

    deprecated_revoked = 0
    for rec, iid, item_state in rec_to_item:
        if rec.deprecated and item_state == "active" and iid not in superseded_item_ids:
            try:
                rres = engine.revoke_item(
                    iid,
                    namespace=ns,
                    viewer_agent_id=agent_id,
                    reason=f"imported_deprecated:{source_type}",
                )
                if rres.get("ok"):
                    deprecated_revoked += 1
            except Exception:
                pass

    ws_upserted = 0
    for topic, ws_payload in bundle.working_states.items():
        engine.memory_index(
            action="upsert_synthesis",
            namespace=ns,
            topic=topic,
            summary_markdown=str(ws_payload.get("summary_markdown") or f"Imported {topic}"),
            working_state=ws_payload.get("working_state"),
            viewer_agent_id=agent_id,
        )
        ws_upserted += 1

    out: Dict[str, Any] = {
        "ok": True,
        "dry_run": False,
        "namespace": ns,
        "profile": bundle.profile,
        "dedup_mode": eff_dedup,
        "source_root": bundle.source_root,
        "files_scanned": bundle.files_scanned,
        "files_skipped_sensitive": bundle.files_skipped_sensitive,
        "files_skipped_symlink": bundle.files_skipped_symlink,
        "files_skipped_oversized": bundle.files_skipped_oversized,
        "planned_items": len(bundle.records),
        "planned_by_kind": dict(sorted(counts_by_kind.items())),
        "planned_by_doc_type": dict(sorted(counts_by_doc_type.items())),
        "planned_working_states": len(bundle.working_states),
        "declared_relations": {
            "SUPERSEDES": declared_sup,
            "CONTRADICTS": declared_con,
            "RELATED_TO": declared_rel,
        },
        "planned_relations": {
            "SUPERSEDES": declared_sup,
            "CONTRADICTS": declared_con,
            "RELATED_TO": declared_rel,
        },
        "items_imported": imported,
        "items_replayed": replayed,
        "items_deduped_by_content": deduped_by_content,
        "duplicate_warnings": duplicate_warnings,
        "relations_linked": edges_linked,
        "related_linked": related_linked,
        "relations_unresolved": edges_unresolved,
        "unresolved_refs": unresolved_samples,
        "deprecated_revoked": deprecated_revoked,
        "working_states_upserted": ws_upserted,
    }

    if run_audit and not engine.crypto_enabled:
        out["audit"] = audit_store_conflicts(
            engine,
            namespace=ns,
            viewer_agent_id=agent_id,
            auto_link_contradicts=bool(auto_link_contradicts),
            use_nli=bool(use_nli),
            nli_model=nli_model,
            max_items=audit_max_items,
            max_pairs=audit_max_pairs,
        )

    if wiki_out is not None:
        out["wiki_export"] = export_markdown_wiki(
            engine,
            wiki_out,
            namespace=ns,
            viewer_agent_id=agent_id,
            include_superseded=True,
            allow_plaintext_export=bool(allow_plaintext_export),
        )

    if graph_out is not None:
        out["graph_export"] = export_graph_to_file(
            engine,
            graph_out,
            fmt=graph_format,
            namespace=ns,
            viewer_agent_id=agent_id,
            include_superseded=True,
            allow_plaintext_export=bool(allow_plaintext_export),
        )

    return out


def run_migration_pipeline(
    engine: MoriesPersonalLiteEngine,
    *,
    from_wiki: Optional[str | Path] = None,
    wiki_profile: str = "obsidian",
    from_graph: Optional[str | Path] = None,
    default_kind: str = "fact",
    namespace: str = "default",
    agent_id: str = "importer",
    dry_run: bool = False,
    dedup_mode: str = "content",
    run_audit: bool = True,
    auto_link_contradicts: bool = False,
    auto_link_related: bool = True,
    audit_max_items: int = DEFAULT_MAX_AUDIT_ITEMS,
    audit_max_pairs: int = DEFAULT_MAX_AUDIT_PAIRS,
    use_nli: bool = False,
    nli_model: str = "MoritzLaurer/DeBERTa-v3-base-mnli-fever-anli",
    wiki_out: Optional[str | Path] = None,
    graph_out: Optional[str | Path] = None,
    graph_format: str = "cypher",
    allow_plaintext_export: bool = False,
) -> Dict[str, Any]:
    """One-stop 0-LLM migration pipeline from Obsidian/LLM-Wiki/CLAUDE.md or offline Graph dump."""
    if bool(from_wiki) == bool(from_graph):
        raise PersonalLiteValidationError("Specify exactly one of from_wiki or from_graph")
    if from_wiki is not None:
        bundle = parse_wiki_source(from_wiki, profile=wiki_profile, default_kind=default_kind)
        src_type = "wiki"
    else:
        assert from_graph is not None
        bundle = parse_graph_file(from_graph, default_kind=default_kind)
        src_type = "graph"
    return ingest_parsed_bundle(
        engine,
        bundle,
        namespace=namespace,
        agent_id=agent_id,
        source_type=src_type,
        dry_run=dry_run,
        dedup_mode=dedup_mode,
        run_audit=run_audit,
        auto_link_contradicts=auto_link_contradicts,
        auto_link_related=auto_link_related,
        audit_max_items=audit_max_items,
        audit_max_pairs=audit_max_pairs,
        use_nli=use_nli,
        nli_model=nli_model,
        wiki_out=wiki_out,
        graph_out=graph_out,
        graph_format=graph_format,
        allow_plaintext_export=allow_plaintext_export,
    )
