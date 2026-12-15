"""Deterministic Markdown Wiki View exporter for Mories Lite.

Projects Mories Lite's bi-temporal SQLite WAL Source of Record into a browseable,
Obsidian/GitHub-friendly Markdown directory (`INDEX.md`, `ACTIVE_DECISIONS.md`,
`WORKING_STATE.md`, `CONFLICTS.md`, `EXPERIENCES.md`, and `topics/<topic>.md`).

Design invariants:
  - Source of Record remains SQLite WAL; Markdown is a deterministic, reproducible view.
  - 0 LLM tokens, 0 external dependencies, 100% offline.
  - Superseded and revoked items are automatically excluded from `ACTIVE_DECISIONS.md`.
  - Unresolved deterministic spec conflicts (`dream_audit`) and explicit `CONTRADICTS`
    edges are surfaced in `CONFLICTS.md` and highlighted in `INDEX.md`.
"""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Dict, List, Optional, Set, Tuple

from .dream_audit import audit_store_conflicts

_SLUG_UNSAFE_RE = re.compile(r"[^A-Za-z0-9가-힣_-]+")


def _now_utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _safe_topic_slug(topic: str, used: Set[str]) -> str:
    raw = str(topic or "untitled").strip()
    slug = _SLUG_UNSAFE_RE.sub("-", raw).strip("-_").lower()[:64]
    if not slug:
        slug = "topic"
    if slug in used:
        suffix = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
        slug = f"{slug[:55]}-{suffix}"
    used.add(slug)
    return slug


def _escape_inline(text: str) -> str:
    return re.sub(r"\s+", " ", str(text or "")).replace("`", "'").strip()


def _escape_md_label(text: str) -> str:
    return _escape_inline(text).replace("[", "\\[").replace("]", "\\]")


_OS_SYSTEM_ROOT_SYMLINKS: frozenset[str] = frozenset({"/var", "/tmp", "/etc"})


def _assert_no_symlink_components(target: Path, *, label: str) -> None:
    if ".." in target.parts:
        raise ValueError(f"Path traversal '..' is forbidden in {label}: {target}")
    if target.is_symlink():
        raise ValueError(f"Refusing to access symlink {label}: {target}")
    # Inspect ancestor components for symlink traversal (catches dangling symlinks too),
    # while permitting standard macOS OS-level root aliases (/var -> /private/var, /tmp -> /private/tmp).
    for anc in target.parents:
        if str(anc) in _OS_SYSTEM_ROOT_SYMLINKS:
            continue
        if anc.is_symlink():
            raise ValueError(f"Refusing to traverse symlink component in {label}: {anc}")


def _atomic_write_md(path: Path, content: str) -> None:
    if path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink target: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".wiki_", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _format_working_state_md(ws: Optional[Mapping[str, Any]]) -> List[str]:
    if not isinstance(ws, Mapping) or not ws:
        return ["_No structured `working_state` recorded._"]
    lines: List[str] = []
    cur = ws.get("current_state")
    if cur:
        lines.append(f"- **Current State**: {_escape_inline(str(cur))}")
    for field, label in (
        ("discovered_rules", "Discovered Rules"),
        ("blocked_paths", "Blocked Paths (Out-of-Band — Never Concatenated into Search Queries)"),
        ("next_actions", "Next Actions"),
    ):
        vals = ws.get(field)
        if isinstance(vals, list) and vals:
            lines.append(f"- **{label}**:")
            for v in vals:
                lines.append(f"  - {_escape_inline(str(v))}")
    if not lines:
        lines.append("_Empty `working_state` object._")
    return lines


def export_markdown_wiki(
    store: Any,
    out_dir: str | os.PathLike[str],
    *,
    namespace: str = "default",
    viewer_agent_id: Optional[str] = None,
    include_superseded: bool = False,
    run_audit: bool = True,
    allow_plaintext_export: bool = False,
) -> Dict[str, Any]:
    """Render a Mories Lite namespace into a deterministic Markdown Wiki folder."""
    if getattr(store, "crypto_enabled", False) and not allow_plaintext_export:
        raise ValueError(
            "Refusing to export decrypted plaintext Markdown from a crypto_enabled=True store "
            "without explicit allow_plaintext_export=True"
        )
    raw_root = Path(out_dir).expanduser()
    _assert_no_symlink_components(raw_root, label="out_dir")
    if raw_root.exists() and not raw_root.is_dir():
        raise ValueError(f"out_dir exists and is not a directory: {raw_root}")

    root = raw_root
    managed_marker = root / ".mories-wiki-managed"
    was_managed = managed_marker.is_file() and not managed_marker.is_symlink()
    root.mkdir(parents=True, exist_ok=True)
    topics_dir = root / "topics"
    _assert_no_symlink_components(topics_dir, label="topics_dir")
    topics_dir.mkdir(parents=True, exist_ok=True)

    bundle = store.export_bundle(
        namespace=namespace,
        include_revoked=False,
        viewer_agent_id=viewer_agent_id,
    )
    items: List[Dict[str, Any]] = list(bundle.get("items") or [])
    relations: List[Dict[str, Any]] = list(bundle.get("relations") or [])
    working_states: List[Dict[str, Any]] = list(bundle.get("working_states") or [])
    epoch_info = bundle.get("namespace_epoch") or {}
    epoch_num = epoch_info.get("epoch", 0)
    generated_at = _now_utc_iso()

    items_by_id: Dict[str, Dict[str, Any]] = {str(it["item_id"]): it for it in items}
    superseded_by: Dict[str, List[str]] = {}
    explicit_contradicts: List[Tuple[str, str, str]] = []

    related_peers: Dict[str, List[str]] = {}
    for rel in relations:
        rtype = str(rel.get("rel_type") or "")
        src = str(rel.get("source_id") or "")
        tgt = str(rel.get("target_id") or "")
        if rtype == "SUPERSEDES" and src and tgt:
            superseded_by.setdefault(tgt, []).append(src)
        elif rtype == "CONTRADICTS" and src and tgt:
            explicit_contradicts.append((src, tgt, str(rel.get("created_at") or "")))
        elif rtype == "RELATED_TO" and src and tgt:
            related_peers.setdefault(src, []).append(tgt)
            related_peers.setdefault(tgt, []).append(src)

    superseded_ids: Set[str] = set(superseded_by.keys())
    # Filter explicit contradicts where either side was already superseded
    active_explicit_contradicts = [
        (src, tgt, ts)
        for src, tgt, ts in explicit_contradicts
        if src not in superseded_ids and tgt not in superseded_ids
    ]
    contradict_ids: Set[str] = set()
    for src, tgt, _ in active_explicit_contradicts:
        contradict_ids.add(src)
        contradict_ids.add(tgt)

    active_decisions: List[Dict[str, Any]] = []
    experiences: List[Dict[str, Any]] = []
    superseded_items: List[Dict[str, Any]] = []

    for it in items:
        iid = str(it["item_id"])
        kind = str(it.get("memory_kind") or "fact").lower()
        if iid in superseded_ids:
            superseded_items.append(it)
            continue
        if kind == "experience":
            experiences.append(it)
        else:
            active_decisions.append(it)

    active_decisions.sort(key=lambda x: (str(x.get("valid_time") or ""), str(x.get("item_id") or "")), reverse=True)
    experiences.sort(key=lambda x: (str(x.get("valid_time") or ""), str(x.get("item_id") or "")), reverse=True)
    superseded_items.sort(key=lambda x: (str(x.get("valid_time") or ""), str(x.get("item_id") or "")), reverse=True)

    audit_report = (
        audit_store_conflicts(
            store,
            namespace=namespace,
            viewer_agent_id=viewer_agent_id,
            auto_link_contradicts=False,
            bundle=bundle,
        )
        if run_audit
        else {
            "ok": True,
            "conflicts_found": 0,
            "conflicts": [],
            "items_scanned": len(active_decisions),
        }
    )
    audit_conflicts: List[Dict[str, Any]] = list(audit_report.get("conflicts") or [])

    files_written: List[str] = []

    # 1. ACTIVE_DECISIONS.md
    dec_lines = [
        f"# Active Decisions & Facts (`{namespace}`)",
        "",
        f"> Generated from Mories Lite SQLite WAL (epoch `{epoch_num}`, `{generated_at}`).  ",
        "> Superseded and revoked items are automatically pruned from this view.",
        "",
    ]
    if not active_decisions:
        dec_lines.append("_No active decisions or facts in this namespace._")
    else:
        for it in active_decisions:
            iid = str(it["item_id"])
            kind = str(it.get("memory_kind") or "fact")
            vt = str(it.get("valid_time") or "")
            agent = str(it.get("agent_id") or "default")
            badge = " `[CONFLICT_HOLD]`" if iid in contradict_ids else ""
            dec_lines.append(f"## `{iid}` ({kind}){badge}")
            dec_lines.append("")
            dec_lines.append(f"- **Valid Time**: `{vt}` | **Agent**: `@{agent}` | **Visibility**: `{it.get('visibility', 'shared_local')}`")
            meta = it.get("metadata") if isinstance(it.get("metadata"), Mapping) else {}
            dt = str(meta.get("doc_type") or "").strip()
            tags = [str(t) for t in (meta.get("tags") or [])[:12]] if isinstance(meta.get("tags"), list) else []
            if dt or tags:
                tag_str = " ".join(f"`#{_escape_inline(t)}`" for t in tags)
                parts_m = []
                if dt:
                    parts_m.append(f"**Doc Type**: `{_escape_inline(dt)}`")
                if tag_str:
                    parts_m.append(f"**Tags**: {tag_str}")
                dec_lines.append("- " + " | ".join(parts_m))
            peers = [p for p in dict.fromkeys(related_peers.get(iid, ())) if p not in superseded_ids][:8]
            if peers:
                dec_lines.append("- **Related**: " + ", ".join(f"`{p}`" for p in peers))
            if it.get("subject_id"):
                dec_lines.append(f"- **Subject**: `{it['subject_id']}`")
            dec_lines.append("")
            dec_lines.append(str(it.get("content") or "").strip())
            dec_lines.append("")
    _atomic_write_md(root / "ACTIVE_DECISIONS.md", "\n".join(dec_lines).rstrip() + "\n")
    files_written.append("ACTIVE_DECISIONS.md")

    # 2. WORKING_STATE.md + topics/<slug>.md
    ws_lines = [
        f"# Working State & Topic Syntheses (`{namespace}`)",
        "",
        f"> Epoch `{epoch_num}` | Generated `{generated_at}`.  ",
        "> `blocked_paths` are stored out-of-band here and never concatenated into search queries (Anti-Pink-Elephant rule).",
        "",
    ]
    used_slugs: Set[str] = set()
    topic_links: List[Tuple[str, str]] = []
    if not working_states:
        ws_lines.append("_No topic syntheses or working states recorded._")
    else:
        for entry in working_states:
            topic = str(entry.get("topic") or "untitled")
            slug = _safe_topic_slug(topic, used_slugs)
            rel_path = f"topics/{slug}.md"
            topic_links.append((topic, rel_path))

            src_ep = entry.get("source_epoch", 0)
            freshness = "fresh" if src_ep == epoch_num else f"stale (source_epoch={src_ep}, current={epoch_num})"
            summary_md = str(entry.get("summary_markdown") or "").strip()
            ev_ids = list(entry.get("evidence_ids") or [])

            ws_lines.append(f"## [{_escape_md_label(topic)}]({rel_path})")
            ws_lines.append("")
            ws_lines.append(f"- **Freshness**: `{freshness}` | **Updated**: `{entry.get('updated_at', '')}`")
            ws_lines.append("")
            if summary_md:
                ws_lines.append(summary_md)
                ws_lines.append("")
            ws_lines.extend(_format_working_state_md(entry.get("working_state")))
            ws_lines.append("")

            # Per-topic file
            t_lines = [
                f"# Topic: {topic}",
                "",
                f"- **Namespace**: `{namespace}` | **Freshness**: `{freshness}` | **Updated**: `{entry.get('updated_at', '')}`",
            ]
            if ev_ids:
                t_lines.append(f"- **Evidence IDs**: {', '.join(f'`{e}`' for e in ev_ids)}")
            t_lines.extend([
                "",
                "## Synthesis",
                "",
                summary_md or "_No summary markdown._",
                "",
                "## Working State",
                "",
            ])
            t_lines.extend(_format_working_state_md(entry.get("working_state")))
            t_lines.extend(["", "[← Back to INDEX](../INDEX.md)", ""])
            _atomic_write_md(root / rel_path, "\n".join(t_lines))
            files_written.append(rel_path)

    # Remove orphaned topic pages ONLY in directories previously initialized by Mories Wiki export
    if was_managed:
        expected_topic_names = {Path(rp).name for _, rp in topic_links}
        for existing in topics_dir.iterdir():
            if existing.suffix == ".md" and not existing.is_symlink() and existing.name not in expected_topic_names:
                try:
                    existing.unlink()
                except OSError:
                    pass
    _atomic_write_md(managed_marker, "mories-lite-wiki-export-v1\n")

    _atomic_write_md(root / "WORKING_STATE.md", "\n".join(ws_lines).rstrip() + "\n")
    files_written.append("WORKING_STATE.md")

    # 3. CONFLICTS.md
    conf_lines = [
        f"# Active Conflicts & Self-Audit Report (`{namespace}`)",
        "",
        f"> Deterministic 0-LLM audit (`dream_audit`) + active `CONTRADICTS` edges | Epoch `{epoch_num}`.",
        "",
    ]
    if not active_explicit_contradicts and not audit_conflicts:
        conf_lines.append("_No active contradictions or deterministic spec conflicts detected._")
    else:
        if active_explicit_contradicts:
            conf_lines.append("## Explicit Active `CONTRADICTS` Edges")
            conf_lines.append("")
            for src, tgt, ts in active_explicit_contradicts:
                src_txt = _escape_inline(str((items_by_id.get(src) or {}).get("content") or ""))[:120]
                tgt_txt = _escape_inline(str((items_by_id.get(tgt) or {}).get("content") or ""))[:120]
                conf_lines.append(f"- **`{src}` ↔ `{tgt}`** (linked `{ts}`)")
                conf_lines.append(f"  - `{src}`: {src_txt}")
                conf_lines.append(f"  - `{tgt}`: {tgt_txt}")
            conf_lines.append("")

        if audit_conflicts:
            conf_lines.append("## Deterministic Spec Conflicts (`dream_audit`, 0 LLM Tokens)")
            conf_lines.append("")
            for c in audit_conflicts:
                conf_lines.append(f"### `{c['conflict_id']}` — `{c['structural_conflict']}`")
                conf_lines.append("")
                conf_lines.append(
                    f"- **Recommended Action**: `{c['recommended_action']}` (`{c['resolution_reason']}`)"
                )
                conf_lines.append(
                    f"- **Older**: `{c['older_item_id']}` (`{c['older_valid_time']}`, `@{c['older_agent_id']}`) — {c['older_preview']}"
                )
                conf_lines.append(
                    f"- **Newer**: `{c['newer_item_id']}` (`{c['newer_valid_time']}`, `@{c['newer_agent_id']}`) — {c['newer_preview']}"
                )
                conf_lines.append(
                    f"- **Graph Edge Active**: `{c['contradicts_edge_active']}` | **Auto-Mutated**: `False`"
                )
                if c.get("winner_item_id") and c.get("loser_item_id"):
                    conf_lines.append(
                        f"- **Resolution Hint**: `store.link_relation(source_id='{c['winner_item_id']}', "
                        f"target_id='{c['loser_item_id']}', rel_type='SUPERSEDES', namespace='{namespace}')`"
                    )
                conf_lines.append("")
    _atomic_write_md(root / "CONFLICTS.md", "\n".join(conf_lines).rstrip() + "\n")
    files_written.append("CONFLICTS.md")

    # 4. EXPERIENCES.md
    exp_lines = [
        f"# Chronological Experience Logs (`{namespace}`)",
        "",
        "> Separated from `ACTIVE_DECISIONS.md` so episodic run logs do not pollute active truth.",
        "",
    ]
    if not experiences:
        exp_lines.append("_No experience records in this namespace._")
    else:
        for it in experiences:
            exp_lines.append(
                f"- **`{it['item_id']}`** (`{it.get('valid_time', '')}`, `@{it.get('agent_id', 'default')}`): "
                f"{_escape_inline(str(it.get('content') or ''))}"
            )
    _atomic_write_md(root / "EXPERIENCES.md", "\n".join(exp_lines).rstrip() + "\n")
    files_written.append("EXPERIENCES.md")

    # 5. Optional SUPERSEDED_HISTORY.md
    if include_superseded:
        sup_lines = [
            f"# Superseded History (`{namespace}`)",
            "",
            "> Archived items replaced by newer `SUPERSEDES` edges. Excluded from active retrieval.",
            "",
        ]
        if not superseded_items:
            sup_lines.append("_No superseded items._")
        else:
            for it in superseded_items:
                iid = str(it["item_id"])
                repl = ", ".join(f"`{x}`" for x in superseded_by.get(iid, ()))
                sup_lines.append(
                    f"- **`{iid}`** (`{it.get('valid_time', '')}`, superseded by {repl}): "
                    f"{_escape_inline(str(it.get('content') or ''))}"
                )
        _atomic_write_md(root / "SUPERSEDED_HISTORY.md", "\n".join(sup_lines).rstrip() + "\n")
        files_written.append("SUPERSEDED_HISTORY.md")

    # 6. INDEX.md
    total_conflicts = len(audit_conflicts)
    idx_lines = [
        f"# Mories Lite Wiki View — `{namespace}`",
        "",
        f"- **Namespace Epoch**: `{epoch_num}`",
        f"- **Generated At**: `{generated_at}`",
        f"- **Source of Record**: SQLite WAL (this Markdown folder is a deterministic, read-only projection)",
        "",
    ]
    if total_conflicts > 0 or active_explicit_contradicts:
        idx_lines.extend([
            f"> **ATTENTION**: {total_conflicts} deterministic spec conflict(s) and "
            f"{len(active_explicit_contradicts)} active `CONTRADICTS` edge(s) require review. "
            "See [CONFLICTS.md](CONFLICTS.md).",
            "",
        ])

    idx_lines.extend([
        "## Summary",
        "",
        "| View | Count | File |",
        "|---|---:|---|",
        f"| Active Decisions & Facts | {len(active_decisions)} | [ACTIVE_DECISIONS.md](ACTIVE_DECISIONS.md) |",
        f"| Working-State Topics | {len(working_states)} | [WORKING_STATE.md](WORKING_STATE.md) |",
        f"| Deterministic Spec Conflicts (0-LLM) | {total_conflicts} | [CONFLICTS.md](CONFLICTS.md) |",
        f"| Explicit `CONTRADICTS` Edges | {len(active_explicit_contradicts)} | [CONFLICTS.md](CONFLICTS.md) |",
        f"| Chronological Experiences | {len(experiences)} | [EXPERIENCES.md](EXPERIENCES.md) |",
        f"| Superseded Items Pruned | {len(superseded_items)} | "
        + ("[SUPERSEDED_HISTORY.md](SUPERSEDED_HISTORY.md)" if include_superseded else "_excluded_")
        + " |",
        "",
    ])
    if topic_links:
        idx_lines.append("## Topic Pages")
        idx_lines.append("")
        for topic, rel_path in topic_links:
            idx_lines.append(f"- [{_escape_md_label(topic)}]({rel_path})")
        idx_lines.append("")

    _atomic_write_md(root / "INDEX.md", "\n".join(idx_lines).rstrip() + "\n")
    files_written.insert(0, "INDEX.md")

    return {
        "ok": True,
        "namespace": namespace,
        "namespace_epoch": epoch_num,
        "out_dir": str(root),
        "generated_at": generated_at,
        "files_written": files_written,
        "counts": {
            "active_decisions": len(active_decisions),
            "superseded_excluded": len(superseded_items),
            "experiences": len(experiences),
            "working_state_topics": len(working_states),
            "explicit_contradicts": len(active_explicit_contradicts),
            "deterministic_conflicts": total_conflicts,
        },
        "conflicts_found": total_conflicts,
        "llm_tokens_used": 0,
    }


__all__ = ["export_markdown_wiki"]
