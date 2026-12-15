"""3-Stage 0-LLM Deterministic Migration & Ingestion Pipeline.

Stage 1: Parse local Obsidian / LLM-Wiki / CLAUDE.md or offline Graph (JSON/APOC/GraphML) safely.
Stage 2: Idempotent 2-pass ingestion (`request_id`-deduplicated items + explicit SUPERSEDES/CONTRADICTS edges + working_state).
Stage 3: Post-import 0-LLM conflict audit (opt-in local `--nli`) + optional Obsidian Wiki & Cypher/GraphML/JSON-LD outputs.
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

from .dream_audit import audit_store_conflicts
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


def ingest_parsed_bundle(
    engine: MoriesPersonalLiteEngine,
    bundle: ParsedWikiBundle,
    *,
    namespace: str = "default",
    agent_id: str = "importer",
    source_type: str = "wiki",
    dry_run: bool = False,
    run_audit: bool = True,
    auto_link_contradicts: bool = False,
    auto_link_related: bool = True,
    max_auto_related_per_doc: int = 5,
    use_nli: bool = False,
    nli_model: str = "MoritzLaurer/DeBERTa-v3-base-mnli-fever-anli",
    wiki_out: Optional[str | Path] = None,
    graph_out: Optional[str | Path] = None,
    graph_format: str = "cypher",
    allow_plaintext_export: bool = False,
) -> Dict[str, Any]:
    """Execute 2-pass idempotent ingestion + optional 0-LLM conflict audit and outbound exports."""
    ns = _validate_namespace(namespace)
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
    counts_by_kind = Counter(rec.memory_kind for rec in bundle.records)
    counts_by_doc_type = Counter(str(rec.metadata.get("doc_type") or "knowledge") for rec in bundle.records)
    planned_sup = sum(len(rec.supersedes_refs) for rec in bundle.records)
    planned_con = sum(len(rec.contradicts_refs) for rec in bundle.records)
    planned_rel = sum(len(rec.related_refs) for rec in bundle.records)

    base_summary: Dict[str, Any] = {
        "ok": True,
        "dry_run": bool(dry_run),
        "namespace": ns,
        "profile": bundle.profile,
        "source_root": bundle.source_root,
        "files_scanned": bundle.files_scanned,
        "files_skipped_sensitive": bundle.files_skipped_sensitive,
        "files_skipped_symlink": bundle.files_skipped_symlink,
        "files_skipped_oversized": bundle.files_skipped_oversized,
        "planned_items": len(bundle.records),
        "planned_by_kind": dict(sorted(counts_by_kind.items())),
        "planned_by_doc_type": dict(sorted(counts_by_doc_type.items())),
        "planned_working_states": len(bundle.working_states),
        "planned_relations": {"SUPERSEDES": planned_sup, "CONTRADICTS": planned_con, "RELATED_TO": planned_rel},
    }
    if dry_run:
        return base_summary

    # Pass 1: Idempotent item ingestion + source-key lookup table (all chunks mapped per key)
    imported = 0
    replayed = 0
    key_to_item_ids: Dict[str, List[str]] = {}
    rec_to_item: List[tuple[Any, str, str]] = []

    for rec in bundle.records:
        req_id = rec.idempotent_request_id(source_type=source_type)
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
        for k in rec.source_keys:
            lst = key_to_item_ids.setdefault(k, [])
            if iid not in lst:
                lst.append(iid)
        rec_to_item.append((rec, iid, item_state))

    # Pass 2: Link explicit SUPERSEDES / CONTRADICTS / RELATED_TO edges & auto-link R&D docs by shared identifiers/rare tags
    edges_linked = 0
    related_linked = 0
    edges_unresolved = 0
    superseded_item_ids: set[str] = set()
    # Track canonical primary chunk per source file for RELATED_TO linking (avoids O(C^2) chunk explosion)
    primary_item_by_key: Dict[str, str] = {}
    primary_records: List[tuple[Any, str]] = []
    seen_files: set[str] = set()
    for rec, iid, _ in rec_to_item:
        if rec.chunk_index == 0 and rec.source_file not in seen_files:
            seen_files.add(rec.source_file)
            primary_records.append((rec, iid))
            for k in rec.source_keys:
                primary_item_by_key.setdefault(k, iid)

    linked_related_pairs: set[tuple[str, str]] = set()
    for rec, src_id, _ in rec_to_item:
        for rel_type, refs in (("SUPERSEDES", rec.supersedes_refs), ("CONTRADICTS", rec.contradicts_refs)):
            for ref in refs:
                tgt_ids = [t for t in key_to_item_ids.get(ref, []) if t != src_id]
                if not tgt_ids:
                    edges_unresolved += 1
                    continue
                for tgt_id in tgt_ids:
                    try:
                        lres = engine.link_relation(
                            source_id=src_id,
                            target_id=tgt_id,
                            rel_type=rel_type,
                            namespace=ns,
                            viewer_agent_id=agent_id,
                            reason=f"imported:{source_type}",
                        )
                        if lres.get("ok") and not lres.get("already_active"):
                            edges_linked += 1
                        if rel_type == "SUPERSEDES":
                            superseded_item_ids.add(tgt_id)
                    except Exception:
                        edges_unresolved += 1
        for ref in rec.related_refs:
            tgt_id = primary_item_by_key.get(ref)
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
        doc_idents: Dict[str, set[str]] = {}
        doc_tags: Dict[str, set[str]] = {}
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
        # Hard absolute ceiling (64) + 30% ratio prevents O(N^2) blowup on large vaults/graphs and hairball hubs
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

    # Upsert any extracted out-of-band working_state topics (e.g. CLAUDE.md blocked_paths)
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
        **base_summary,
        "items_imported": imported,
        "items_replayed": replayed,
        "relations_linked": edges_linked,
        "related_linked": related_linked,
        "relations_unresolved": edges_unresolved,
        "deprecated_revoked": deprecated_revoked,
        "working_states_upserted": ws_upserted,
    }

    # Stage 3: Post-import 0-LLM hygiene audit + optional outbound renders
    if run_audit and not engine.crypto_enabled:
        out["audit"] = audit_store_conflicts(
            engine,
            namespace=ns,
            viewer_agent_id=agent_id,
            auto_link_contradicts=bool(auto_link_contradicts),
            use_nli=bool(use_nli),
            nli_model=nli_model,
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
    run_audit: bool = True,
    auto_link_contradicts: bool = False,
    auto_link_related: bool = True,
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
        run_audit=run_audit,
        auto_link_contradicts=auto_link_contradicts,
        auto_link_related=auto_link_related,
        use_nli=use_nli,
        nli_model=nli_model,
        wiki_out=wiki_out,
        graph_out=graph_out,
        graph_format=graph_format,
        allow_plaintext_export=allow_plaintext_export,
    )
