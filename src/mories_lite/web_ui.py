"""Pure-Stdlib Local Read-Only Memory Dashboard & Search UI (`mories-lite ui`).

Security invariants:
  - Strictly loopback-only bind (`127.0.0.1` / `localhost` / `::1`, IPv4 + IPv6); non-loopback hosts fail closed.
  - Strictly read-only (`GET` / `HEAD` only; ALL other verbs return JSON `405 Method Not Allowed` with security headers).
  - DNS-rebinding defense: requires exactly one HTTP `Host` header strictly matching loopback host + valid port (`403` otherwise).
  - Zero external CDN assets; strict CSP (`default-src 'none'; script-src 'self'; form-action 'none'`); all memory text rendered via `textContent`.
  - Fail-closed on `crypto_enabled=True` / `lite_deks` / `ENC_V1:` / corrupt DBs unless explicitly opted in (`allow_plaintext_ui=True`).
  - Only serves allowlisted existing projects from `mories_home` (or symlink-validated `--db-path`); never exposes filesystem `db_path` over HTTP.
"""
from __future__ import annotations

from collections import Counter
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import socket
import sqlite3
import threading
import urllib.parse
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .dream_audit import audit_store_conflicts
from .projects import list_projects, resolve_db_path, resolve_lite_home, validate_project_slug
from .store import (
    ALLOWED_DOC_TYPES,
    ALLOWED_MEMORY_KINDS,
    MoriesPersonalLiteEngine,
    PersonalLiteKeyDestroyedError,
    PersonalLiteValidationError,
    _ENC_PREFIX,
    _is_item_visible_to_viewer,
    _validate_db_path,
    _validate_namespace,
)

ALLOWED_UI_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_LOOPBACK_HOST_RE = re.compile(r"\A(?:127\.0\.0\.1|localhost|\[::1\])(?::(\d{1,5}))?\Z")
_CSP_HEADER = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "script-src 'self'; "
    "connect-src 'self'; "
    "img-src 'none'; "
    "form-action 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)
MAX_OVERVIEW_SYNC_AUDIT_ITEMS = 1_000
MAX_AUDIT_RESPONSE_CONFLICTS = 100


def _detect_db_crypto_fail_closed(db_path: Path) -> bool:
    """Validate path safety (no symlinks/traversal) and detect encrypted DB fail-closed."""
    validated = _validate_db_path(db_path)
    if not validated.is_file():
        raise PersonalLiteValidationError(f"Mories Lite DB does not exist: {validated.name}")
    uri = f"file:{urllib.parse.quote(validated.as_posix(), safe='/:')}?mode=ro"
    try:
        con = sqlite3.connect(uri, uri=True, timeout=2.0)
    except sqlite3.Error as exc:
        raise PersonalLiteValidationError(f"Unable to open SQLite DB fail-closed: {exc}") from exc
    try:
        con.execute("PRAGMA query_only = ON")
        con.execute("PRAGMA trusted_schema = OFF")
        tables = {
            str(r[0])
            for r in con.execute("SELECT name, sql FROM sqlite_master WHERE type = 'table'").fetchall()
            if str(r[1] or "").lstrip().upper().startswith("CREATE TABLE")
        }
        if "lite_meta" not in tables or "lite_items" not in tables:
            raise PersonalLiteValidationError("Target file is not a valid Mories Lite database")
        row = con.execute("SELECT v FROM lite_meta WHERE k = 'crypto_enabled'").fetchone()
        if row is not None and str(row[0]).strip().lower() in ("1", "true", "yes"):
            return True
        if "lite_deks" in tables and con.execute("SELECT 1 FROM lite_deks LIMIT 1").fetchone() is not None:
            return True
        enc_row = con.execute(
            "SELECT 1 FROM lite_items WHERE content LIKE ? LIMIT 1",
            (f"{_ENC_PREFIX}%",),
        ).fetchone()
        return enc_row is not None
    except sqlite3.Error as exc:
        raise PersonalLiteValidationError(f"SQLite metadata inspection failed (fail-closed): {exc}") from exc
    finally:
        con.close()


def _is_loopback_host_headers(host_headers: Optional[Sequence[str]]) -> bool:
    """Strictly require exactly one Host header matching loopback host + optional valid TCP port."""
    if not host_headers or len(host_headers) != 1:
        return False
    raw = str(host_headers[0] or "").strip().lower()
    m = _LOOPBACK_HOST_RE.match(raw)
    if not m:
        return False
    port_str = m.group(1)
    if port_str is not None:
        try:
            pnum = int(port_str)
        except ValueError:
            return False
        if pnum < 1 or pnum > 65535:
            return False
    return True


def _overview_payload(
    store: MoriesPersonalLiteEngine,
    *,
    namespace: str = "default",
    viewer_agent_id: Optional[str] = None,
    projects: Sequence[Mapping[str, Any]] = (),
    active_project: str = "personal",
) -> Dict[str, Any]:
    ns = _validate_namespace(namespace)
    conn = store._require_conn()
    with store._lock:
        visible = store._fetch_visible_items_locked(
            conn, ns, viewer_agent_id=viewer_agent_id, include_all_visibilities=False
        )
        raw_rels = store._active_relations_snapshot(conn, ns)
        ws_rows = conn.execute(
            "SELECT topic_key, topic, summary_markdown, working_state_json, updated_at FROM lite_working_state "
            "WHERE namespace = ? ORDER BY updated_at DESC LIMIT 32",
            (ns,),
        ).fetchall()
        topics: List[Dict[str, Any]] = []
        for r in ws_rows:
            try:
                dec_topic = store._decrypt_working_state_topic_locked(conn, ns, r)
                summary_txt, ws_obj = store._decrypt_working_state_row_locked(conn, ns, r)
            except PersonalLiteKeyDestroyedError:
                continue
            topics.append(
                {
                    "topic": str(dec_topic),
                    "summary_markdown": str(summary_txt or "")[:300],
                    "working_state": ws_obj if isinstance(ws_obj, Mapping) else None,
                    "updated_at": str(r["updated_at"] or ""),
                }
            )
        ep = store._get_namespace_epoch_locked(conn, ns)

    vis_ids = {str(it["item_id"]) for it in visible}
    rels = [
        r
        for r in raw_rels
        if str(r["source_id"]) in vis_ids and str(r["target_id"]) in vis_ids
    ]
    sup_targets = {str(r["target_id"]) for r in rels if str(r["rel_type"]) == "SUPERSEDES"}

    by_kind: Counter[str] = Counter()
    by_doc_type: Counter[str] = Counter()
    by_tag: Counter[str] = Counter()
    by_pack: Counter[str] = Counter()
    by_rel: Counter[str] = Counter(str(r["rel_type"]) for r in rels)

    recent_items: List[Dict[str, Any]] = []
    for it in visible:
        iid = str(it["item_id"])
        is_sup = iid in sup_targets
        by_kind[str(it.get("memory_kind") or "fact")] += 1
        meta = it.get("metadata") if isinstance(it.get("metadata"), Mapping) else {}
        dt = str(meta.get("doc_type") or "knowledge").strip().lower()
        by_doc_type[dt] += 1
        sp = str(meta.get("source_pack") or "").strip()
        if sp:
            by_pack[sp] += 1
        raw_tags = meta.get("tags")
        if isinstance(raw_tags, list):
            for t in raw_tags[:20]:
                ts = str(t or "").strip().lstrip("#")
                if ts:
                    by_tag[ts] += 1
        if len(recent_items) < 12 and not is_sup:
            recent_items.append(
                {
                    "item_id": iid,
                    "memory_kind": it.get("memory_kind"),
                    "doc_type": dt,
                    "valid_time": it.get("valid_time"),
                    "preview": str(it.get("content") or "")[:200],
                    "source_file": meta.get("source_file"),
                    "line_start": meta.get("line_start"),
                    "line_end": meta.get("line_end"),
                    "page": meta.get("page"),
                    "source_pack": sp or None,
                    "tags": list(raw_tags[:8]) if isinstance(raw_tags, list) else [],
                }
            )

    audit_deferred = len(visible) > MAX_OVERVIEW_SYNC_AUDIT_ITEMS
    if audit_deferred:
        conflicts_found = 0
        conflicts_list: List[Dict[str, Any]] = []
    else:
        bundle_snap = {"items": visible, "relations": rels}
        audit = audit_store_conflicts(
            store,
            namespace=ns,
            viewer_agent_id=viewer_agent_id,
            auto_link_contradicts=False,
            bundle=bundle_snap,
        )
        conflicts_found = int(audit.get("conflicts_found") or 0)
        conflicts_list = list(audit.get("conflicts") or [])[:12]

    # Strip filesystem db_path before returning project catalog over HTTP
    public_projects = [
        {"slug": str(p.get("slug") or ""), "is_default": bool(p.get("is_default"))}
        for p in projects
        if p.get("slug")
    ]
    return {
        "ok": True,
        "active_project": active_project,
        "namespace": ns,
        "epoch": ep.get("epoch", 0),
        "total_active": len(visible),
        "superseded_count": len(sup_targets),
        "current_active": max(0, len(visible) - len(sup_targets)),
        "by_memory_kind": dict(sorted(by_kind.items())),
        "by_doc_type": dict(sorted(by_doc_type.items())),
        "by_rel_type": dict(sorted(by_rel.items())),
        "top_tags": [{"tag": t, "count": c} for t, c in by_tag.most_common(24)],
        "source_packs": [{"pack": p, "count": c} for p, c in by_pack.most_common(24)],
        "audit_deferred": audit_deferred,
        "conflicts_found": conflicts_found,
        "conflicts": conflicts_list,
        "working_states": topics,
        "recent_items": recent_items,
        "projects": public_projects,
    }


def _item_detail_with_links(
    store: MoriesPersonalLiteEngine,
    item_id: str,
    *,
    namespace: str = "default",
    viewer_agent_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Single-item O(deg) lookup with visibility-checked direct neighbors (never full-table scans)."""
    ns = _validate_namespace(namespace)
    conn = store._require_conn()
    with store._lock:
        trow = conn.execute(
            "SELECT * FROM lite_items WHERE namespace = ? AND state = 'active' AND item_id = ?",
            (ns, item_id),
        ).fetchone()
        if trow is None or not _is_item_visible_to_viewer(
            dict(trow), viewer_agent_id=viewer_agent_id, conversation_id=None
        ):
            return {"ok": False, "error": "not_found", "detail": f"Item not found: {item_id}"}
        try:
            target = store._row_to_item_dict(conn, trow, include_content=True)
        except PersonalLiteKeyDestroyedError:
            return {"ok": False, "error": "not_found", "detail": f"Item not found: {item_id}"}

        rel_rows = conn.execute(
            """
            SELECT r.rel_type, r.source_id, r.target_id, r.reason
            FROM lite_relations r
            WHERE r.namespace = ? AND r.state = 'active'
              AND (r.source_id = ? OR r.target_id = ?)
            ORDER BY r.created_at ASC, r.rel_id ASC
            LIMIT 64
            """,
            (ns, item_id, item_id),
        ).fetchall()
        peer_ids = sorted(
            {
                str(r["target_id"]) if str(r["source_id"]) == item_id else str(r["source_id"])
                for r in rel_rows
            }
        )[:32]
        peers_by_id: Dict[str, Dict[str, Any]] = {}
        if peer_ids:
            ph = ",".join("?" for _ in peer_ids)
            prows = conn.execute(
                f"SELECT * FROM lite_items WHERE namespace = ? AND state = 'active' AND item_id IN ({ph})",
                (ns, *peer_ids),
            ).fetchall()
            for pr in prows:
                if not _is_item_visible_to_viewer(
                    dict(pr), viewer_agent_id=viewer_agent_id, conversation_id=None
                ):
                    continue
                try:
                    pdict = store._row_to_item_dict(conn, pr, include_content=True)
                    peers_by_id[str(pdict["item_id"])] = pdict
                except PersonalLiteKeyDestroyedError:
                    continue

    links: List[Dict[str, Any]] = []
    for r in rel_rows:
        s, t = str(r["source_id"]), str(r["target_id"])
        if s == item_id and t in peers_by_id:
            peer = peers_by_id[t]
            links.append(
                {
                    "direction": "outbound",
                    "rel_type": str(r["rel_type"]),
                    "reason": r["reason"],
                    "peer_id": t,
                    "peer_kind": peer.get("memory_kind"),
                    "peer_preview": str(peer.get("content") or "")[:160],
                }
            )
        elif t == item_id and s in peers_by_id:
            peer = peers_by_id[s]
            links.append(
                {
                    "direction": "inbound",
                    "rel_type": str(r["rel_type"]),
                    "reason": r["reason"],
                    "peer_id": s,
                    "peer_kind": peer.get("memory_kind"),
                    "peer_preview": str(peer.get("content") or "")[:160],
                }
            )
        if len(links) >= 32:
            break
    return {"ok": True, "item": target, "links": links}


_DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Mories Lite — Local Memory Dashboard</title>
<style>
  :root {
    --bg: #0f172a; --panel: #1e293b; --panel-2: #0b1220; --border: #334155;
    --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8; --ok: #34d399;
    --warn: #fbbf24; --danger: #f87171; --chip: #1e3a5f;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
  header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; padding: 14px 20px; border-bottom: 1px solid var(--border); background: var(--panel-2); }
  header h1 { margin: 0; font-size: 18px; letter-spacing: 0.2px; }
  header .sub { color: var(--muted); font-size: 12px; }
  .controls { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  select, input, button { background: var(--panel); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 7px 10px; font-size: 13px; }
  button { cursor: pointer; background: #0284c7; border-color: #0284c7; font-weight: 600; }
  button:hover { background: #0369a1; }
  button.secondary { background: var(--panel); border-color: var(--border); font-weight: 500; }
  main { max-width: 1240px; margin: 0 auto; padding: 18px 20px 48px; }
  .grid-kpi { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 18px; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px; }
  .kpi-label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.4px; }
  .kpi-val { font-size: 26px; font-weight: 700; margin-top: 4px; }
  .kpi-val.ok { color: var(--ok); }
  .kpi-val.warn { color: var(--warn); }
  .search-bar { display: grid; grid-template-columns: 1fr auto auto auto auto auto; gap: 8px; margin-bottom: 14px; }
  @media (max-width: 900px) { .search-bar { grid-template-columns: 1fr 1fr; } }
  .split { display: grid; grid-template-columns: 2fr 1fr; gap: 16px; }
  @media (max-width: 960px) { .split { grid-template-columns: 1fr; } }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
  .chip { background: var(--chip); color: #bae6fd; border-radius: 999px; padding: 2px 9px; font-size: 11px; cursor: pointer; border: 1px solid #0369a1; }
  .chip.pack { background: #312e81; color: #c7d2fe; border-color: #4f46e5; }
  .item { background: var(--panel-2); border: 1px solid var(--border); border-radius: 8px; padding: 12px; margin-bottom: 10px; }
  .item.selected { border-color: var(--accent); box-shadow: 0 0 0 1px rgba(56, 189, 248, 0.35); }
  .item-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 6px; font-size: 12px; color: var(--muted); margin-bottom: 6px; }
  .item-head-left { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .item-sel { display: inline-flex; align-items: center; gap: 5px; cursor: pointer; color: #bae6fd; font-weight: 600; }
  .item-sel input[type="checkbox"] { width: 15px; height: 15px; margin: 0; accent-color: var(--accent); cursor: pointer; }
  .item-content { white-space: pre-wrap; word-break: break-word; font-size: 13.5px; }
  .prov { margin-top: 8px; padding-top: 6px; border-top: 1px dashed var(--border); font-size: 12px; color: var(--muted); }
  .meta-box { margin-top: 6px; background: #0f172a; border: 1px solid var(--border); border-radius: 6px; padding: 8px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; white-space: pre-wrap; }
  h2 { font-size: 15px; margin: 0 0 10px; color: #f8fafc; }
  .muted { color: var(--muted); font-size: 13px; }
  .warn-text { color: var(--warn); font-size: 12px; }
  .rel-tag { color: var(--accent); font-weight: 600; font-size: 11px; }
  .tabs { display: flex; gap: 8px; margin-bottom: 12px; flex-wrap: wrap; }
  .tab-btn { background: var(--panel-2); border: 1px solid var(--border); color: var(--muted); padding: 6px 12px; border-radius: 6px; cursor: pointer; font-size: 13px; font-weight: 600; }
  .tab-btn.active { background: #0284c7; border-color: #0284c7; color: #fff; }
  .pack-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 8px; margin-bottom: 10px; }
  .pack-field { display: flex; flex-direction: column; gap: 4px; }
  .pack-field label { font-size: 11.5px; color: var(--muted); }
  .check-row { display: flex; flex-wrap: wrap; gap: 14px; margin: 8px 0 10px; font-size: 12.5px; }
  .check-row label { display: inline-flex; align-items: center; gap: 6px; cursor: pointer; }
  .check-row input[type="checkbox"] { width: 15px; height: 15px; margin: 0; accent-color: var(--accent); cursor: pointer; }
  .chip.active-filter { background: #0284c7; color: #fff; border-color: #38bdf8; }
  .cmd-wrap { margin-top: 8px; }
  .cmd-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 4px; }
  .cmd-box { margin: 0; background: #0b1220; border: 1px solid var(--border); border-radius: 6px; padding: 10px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; white-space: pre-wrap; word-break: break-all; color: #e0f2fe; }
  .sel-bar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 10px; padding: 8px 10px; background: var(--panel-2); border: 1px solid var(--border); border-radius: 8px; font-size: 12.5px; }
</style>
</head>
<body>
<header>
  <div>
    <h1>Mories Lite — Local Memory Dashboard</h1>
    <div class="sub">Read-Only · Loopback Only · Zero External CDN · Bilingual BM25 + Bi-Temporal C3</div>
  </div>
  <div class="controls">
    <label class="sub" for="projectSel">Project:</label>
    <select id="projectSel"></select>
    <button class="secondary" id="refreshBtn" type="button">Refresh</button>
  </div>
</header>
<main>
  <section class="grid-kpi" id="kpiGrid"></section>

  <section class="card" style="margin-bottom:16px;">
    <h2>Search Memory &amp; Related Graph</h2>
    <div class="search-bar" id="searchBox">
      <input id="qInput" type="search" placeholder="Search EN/KO, DOI, patent ID, formula, #tag, attribute..." autocomplete="off" />
      <select id="docTypeSel">
        <option value="">All doc_type</option>
        <option value="paper">paper</option>
        <option value="patent">patent</option>
        <option value="report">report</option>
        <option value="decision">decision</option>
        <option value="knowledge">knowledge</option>
        <option value="history">history</option>
        <option value="log">log</option>
      </select>
      <select id="kindSel">
        <option value="">All kind</option>
        <option value="decision">decision</option>
        <option value="fact">fact</option>
        <option value="synthesis">synthesis</option>
        <option value="experience">experience</option>
      </select>
      <select id="c3Sel">
        <option value="prune_and_hydrate" selected>C3: prune_and_hydrate</option>
        <option value="prune">C3: prune</option>
        <option value="off">C3: off (show all)</option>
      </select>
      <select id="hopSel">
        <option value="1" selected>Graph: 1-hop</option>
        <option value="2">Graph: 2-hop</option>
        <option value="0">Graph: off</option>
      </select>
      <button id="searchBtn" type="button">Search</button>
    </div>
    <div class="controls" style="margin-bottom:8px;">
      <span class="sub">Active tag filter:</span>
      <input id="tagInput" type="text" placeholder="e.g. pack:company-rd" style="width:200px;" />
      <button class="secondary" id="clearTagBtn" type="button">Clear</button>
    </div>
    <div id="searchStatus" class="muted"></div>
  </section>

  <section class="card" style="margin-bottom:16px;" id="packComposerSection">
    <h2>Knowledge Pack Share, Import &amp; Vault Migration (Human Selects &rarr; Agent Executes)</h2>
    <div class="sub" style="margin-bottom:10px;">Dashboard stays strictly Read-Only (zero write endpoints). Select items, packs, or local Obsidian / LLM-Wiki / R&amp;D folders here, then copy the verified CLI command or Agent prompt.</div>
    <div class="tabs">
      <button class="tab-btn active" id="tabExportBtn" type="button">Export Pack (pack create)</button>
      <button class="tab-btn" id="tabImportBtn" type="button">Import Pack (pack verify / install)</button>
      <button class="tab-btn" id="tabMigrateBtn" type="button">Migrate Docs / Vault (Obsidian · LLM-Wiki · R&amp;D)</button>
    </div>

    <div id="packExportPane">
      <div class="pack-grid">
        <div class="pack-field">
          <label for="pkName">Pack Name (slug)</label>
          <input id="pkName" type="text" value="shared-knowledge" placeholder="e.g. company-battery-rd" />
        </div>
        <div class="pack-field">
          <label for="pkOut">Output Directory</label>
          <input id="pkOut" type="text" value="./shared-knowledge-pack" placeholder="./my-pack" />
        </div>
        <div class="pack-field">
          <label for="pkFmt">Artifact Format</label>
          <select id="pkFmt">
            <option value="sqlite" selected>sqlite (pack.db, VACUUM single file)</option>
            <option value="json_bundle">json_bundle (pack.bundle.json)</option>
          </select>
        </div>
        <div class="pack-field">
          <label for="pkTitle">Pack Title (optional)</label>
          <input id="pkTitle" type="text" placeholder="e.g. Team Battery R&amp;D Pack" />
        </div>
        <div class="pack-field">
          <label for="pkIncTags">Filter by Item Tags (comma-separated)</label>
          <input id="pkIncTags" type="text" placeholder="e.g. battery,nmc811" />
        </div>
      </div>
      <div class="sub">Filter by doc_type (click to toggle, empty = all):</div>
      <div class="chips" id="pkDocTypeChips"></div>
      <div class="check-row">
        <label><input id="pkIncExp" type="checkbox" /> Include project logs (<code>experience</code>) — excluded by default</label>
        <label><input id="pkIncWs" type="checkbox" /> Include <code>working_state</code> checkpoints — excluded by default</label>
        <label><input id="pkExSup" type="checkbox" /> Exclude superseded history</label>
        <label><input id="pkExExt" type="checkbox" /> Exclude imported external packs</label>
      </div>
      <div id="pkSelInfo" class="muted"></div>
      <div id="pkExportWarn" class="warn-text"></div>
      <div class="cmd-wrap">
        <div class="cmd-head">
          <span class="sub">Generated CLI Command (safe single-quoted)</span>
          <button class="secondary" id="copyExportCmdBtn" type="button">Copy CLI</button>
        </div>
        <pre class="cmd-box" id="pkExportCmd"></pre>
      </div>
      <div class="cmd-wrap">
        <div class="cmd-head">
          <span class="sub">Agent Instruction Prompt (paste to Claude Code / Codex / Cursor)</span>
          <button id="copyExportPromptBtn" type="button">Copy Agent Prompt</button>
        </div>
        <pre class="cmd-box" id="pkExportPrompt"></pre>
      </div>
    </div>

    <div id="packImportPane" style="display:none;">
      <div class="pack-grid">
        <div class="pack-field" style="grid-column: span 2;">
          <label for="pkImpSrc">GitHub Repo / Pack URL (https://) or Local Pack Path</label>
          <input id="pkImpSrc" type="text" placeholder="https://github.com/your-org/company-rd-pack" />
        </div>
        <div class="pack-field">
          <label for="pkImpName">Pack Name Override (optional)</label>
          <input id="pkImpName" type="text" placeholder="auto from manifest.json" />
        </div>
        <div class="pack-field">
          <label for="pkImpSha">SHA-256 Pin (optional; required for raw remote .db)</label>
          <input id="pkImpSha" type="text" placeholder="64-char hex sha256" />
        </div>
      </div>
      <div class="check-row">
        <label><input id="pkImpDry" type="checkbox" checked /> Verify &amp; <code>--dry-run</code> preview before live install (Recommended)</label>
        <label><input id="pkImpNoWs" type="checkbox" /> Skip imported <code>working_state</code> checkpoints (<code>--no-working-states</code>)</label>
      </div>
      <div id="pkImportWarn" class="warn-text"></div>
      <div class="cmd-wrap">
        <div class="cmd-head">
          <span class="sub">Generated Safe Import Commands</span>
          <button class="secondary" id="copyImportCmdBtn" type="button">Copy CLI</button>
        </div>
        <pre class="cmd-box" id="pkImportCmd"></pre>
      </div>
      <div class="cmd-wrap">
        <div class="cmd-head">
          <span class="sub">Agent Instruction Prompt (paste to Claude Code / Codex / Cursor)</span>
          <button id="copyImportPromptBtn" type="button">Copy Agent Prompt</button>
        </div>
        <pre class="cmd-box" id="pkImportPrompt"></pre>
      </div>
    </div>

    <div id="packMigratePane" style="display:none;">
      <div class="pack-grid">
        <div class="pack-field" style="grid-column: span 2;">
          <label for="migSrc">Obsidian Vault / LLM-Wiki / R&amp;D Folder Path (or Neo4j Graph File)</label>
          <div class="controls">
            <input id="migSrc" type="text" style="flex:1; min-width:220px;" placeholder="./my-obsidian-vault or /Users/you/Documents/Vault" />
            <button class="secondary" id="migPickBtn" type="button">Pick Local Folder (Preview)</button>
            <input id="migDirPicker" type="file" webkitdirectory multiple style="display:none;" />
          </div>
        </div>
        <div class="pack-field">
          <label for="migProfile">Source Structure / Profile</label>
          <select id="migProfile">
            <option value="obsidian" selected>obsidian (Obsidian Vault · [[WikiLink]] · YAML)</option>
            <option value="llm-wiki">llm-wiki (LLM-Wiki · index.md · structured notes)</option>
            <option value="rd">rd (R&amp;D / General .md/.txt · tables · LaTeX · citations)</option>
            <option value="claude-md">claude-md (CLAUDE.md / AGENTS.md -> blocked_paths)</option>
            <option value="neo4j-graph">neo4j-graph (Offline Neo4j APOC JSONL / GraphML)</option>
          </select>
        </div>
        <div class="pack-field">
          <label for="migKind">Default memory_kind</label>
          <select id="migKind">
            <option value="fact" selected>fact (default knowledge)</option>
            <option value="decision">decision (canonical specs/rules)</option>
            <option value="experience">experience (logs/history)</option>
          </select>
        </div>
        <div class="pack-field">
          <label for="migWikiOut">Optional Clean Wiki Output Dir (--wiki-out)</label>
          <input id="migWikiOut" type="text" placeholder="e.g. ./clean-memory-wiki" />
        </div>
        <div class="pack-field">
          <label for="migGraphOut">Optional Graph Export File (--graph-out)</label>
          <input id="migGraphOut" type="text" placeholder="e.g. ./knowledge_graph.cypher" />
        </div>
        <div class="pack-field">
          <label for="migGraphFmt">Graph Export Format</label>
          <select id="migGraphFmt">
            <option value="cypher" selected>cypher (.cypher)</option>
            <option value="graphml">graphml (.graphml)</option>
            <option value="jsonld">jsonld (.jsonld)</option>
          </select>
        </div>
      </div>
      <div class="check-row">
        <label><input id="migDry" type="checkbox" checked /> Run <code>--dry-run</code> scan first (Recommended)</label>
        <label><input id="migAutoRel" type="checkbox" checked /> Auto-link <code>RELATED_TO</code> graph edges</label>
        <label><input id="migAutoConflict" type="checkbox" /> Auto-link <code>CONTRADICTS</code> edges on 0-LLM conflicts (<code>--auto-link</code>)</label>
      </div>
      <div id="migPickInfo" class="muted"></div>
      <div id="migWarn" class="warn-text"></div>
      <div class="cmd-wrap">
        <div class="cmd-head">
          <span class="sub">Generated 0-LLM Migration Commands</span>
          <button class="secondary" id="copyMigCmdBtn" type="button">Copy CLI</button>
        </div>
        <pre class="cmd-box" id="migCmd"></pre>
      </div>
      <div class="cmd-wrap">
        <div class="cmd-head">
          <span class="sub">Agent Instruction Prompt (paste to Claude Code / Codex / Cursor)</span>
          <button id="copyMigPromptBtn" type="button">Copy Agent Prompt</button>
        </div>
        <pre class="cmd-box" id="migPrompt"></pre>
      </div>
    </div>
  </section>

  <div class="split">
    <div>
      <section class="card" style="margin-bottom:16px;">
        <h2 id="resultsTitle">Recent Active Memories</h2>
        <div class="sel-bar" id="selBar">
          <span id="selCountText">Selected for Pack: 0 items</span>
          <div class="controls">
            <button class="secondary" id="selVisibleBtn" type="button">Select Visible</button>
            <button class="secondary" id="clearSelBtn" type="button">Clear Selection</button>
          </div>
        </div>
        <div id="resultsList"></div>
      </section>
      <section class="card" id="relatedSection" style="display:none;">
        <h2>Related Knowledge Graph (1–2 Hop Neighbors)</h2>
        <div id="relatedList"></div>
      </section>
    </div>
    <div>
      <section class="card" style="margin-bottom:16px;">
        <h2>Distribution &amp; Shared Packs</h2>
        <div id="distBox" class="muted"></div>
        <div style="margin-top:10px;" class="sub">Shared Packs (click to filter)</div>
        <div class="chips" id="packsBox"></div>
        <div style="margin-top:10px;" class="sub">Top Tags (click to filter)</div>
        <div class="chips" id="tagsBox"></div>
      </section>
      <section class="card" style="margin-bottom:16px;">
        <h2>0-LLM Conflict Audit</h2>
        <div id="conflictsBox" class="muted"></div>
      </section>
      <section class="card">
        <h2>Working State Checkpoints</h2>
        <div id="wsBox" class="muted"></div>
      </section>
    </div>
  </div>
</main>
<script src="/app.js"></script>
</body>
</html>
"""

_DASHBOARD_JS = """(function() {
  "use strict";
  const el = (id) => document.getElementById(id);
  const mk = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  };
  const clear = (node) => { while (node.firstChild) node.removeChild(node.firstChild); };

  let currentProject = "";
  let visibleItems = [];
  const selectedItems = new Map();
  const selectedDocTypes = new Set();
  const ALL_DOC_TYPES = ["paper", "patent", "report", "decision", "knowledge", "history", "log"];

  function stripCtrl(s) {
    return String(s || "").replace(/[\\x00-\\x1f\\x7f\\u2028\\u2029\\u202a-\\u202e\\u2066-\\u2069]/g, "").trim();
  }

  function shQuote(s) {
    const clean = stripCtrl(s);
    return "'" + clean.replace(/'/g, "'\\\\''") + "'";
  }

  function isNamedProject(p) {
    return Boolean(p && p !== "pinned" && p !== "custom" && /^[a-z0-9][a-z0-9_-]{0,63}$/.test(p));
  }

  function cleanSlug(raw, fallback) {
    const c = stripCtrl(raw).toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^[._-]+|[._-]+$/g, "").slice(0, 48);
    return /^[a-z0-9][a-z0-9._-]{0,47}$/.test(c) ? c : fallback;
  }

  function copyTextToClipboard(text, btn) {
    const orig = btn.textContent;
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(text).then(() => {
        btn.textContent = "Copied!";
        setTimeout(() => { btn.textContent = orig; }, 1400);
      }).catch(() => {
        btn.textContent = "Select & Copy";
        setTimeout(() => { btn.textContent = orig; }, 1600);
      });
    } else {
      btn.textContent = "Select & Copy";
      setTimeout(() => { btn.textContent = orig; }, 1600);
    }
  }

  function updateSelectionUI() {
    const count = selectedItems.size;
    el("selCountText").textContent = "Selected for Pack: " + count + " item" + (count === 1 ? "" : "s");
    updatePackExportCommands();
  }

  function updatePackExportCommands() {
    const pname = cleanSlug(el("pkName").value, "shared-knowledge");
    const outDir = stripCtrl(el("pkOut").value) || ("./" + pname + "-pack");
    const fmt = el("pkFmt").value === "json_bundle" ? "json_bundle" : "sqlite";
    const title = stripCtrl(el("pkTitle").value);
    const incTagsRaw = stripCtrl(el("pkIncTags").value);
    const incWs = Boolean(el("pkIncWs").checked);
    const exSup = Boolean(el("pkExSup").checked);
    const exExt = Boolean(el("pkExExt").checked);

    let hasSelectedExp = false;
    const validIds = [];
    selectedItems.forEach((info, id) => {
      if (/^[A-Za-z0-9_.:-]{1,128}$/.test(id)) {
        validIds.push(id);
        if (info.memory_kind === "experience") hasSelectedExp = true;
      }
    });
    const incExp = Boolean(el("pkIncExp").checked) || hasSelectedExp;

    const parts = ["mories-lite", "pack", "create"];
    const pinnedDbMode = Boolean(currentProject && !isNamedProject(currentProject));
    if (isNamedProject(currentProject)) parts.push("--project=" + shQuote(currentProject));
    parts.push("--name=" + shQuote(pname));
    parts.push("--out=" + shQuote(outDir));
    if (fmt !== "sqlite") parts.push("--format=" + shQuote(fmt));
    if (title) parts.push("--title=" + shQuote(title));
    if (selectedDocTypes.size > 0) {
      parts.push("--doc-types=" + shQuote(Array.from(selectedDocTypes).sort().join(",")));
    }
    if (incTagsRaw) {
      const cleanTags = incTagsRaw.split(",").map((t) => stripCtrl(t).replace(/^#+/, "")).filter(Boolean).slice(0, 16);
      if (cleanTags.length) parts.push("--include-tags=" + shQuote(cleanTags.join(",")));
    }
    if (validIds.length > 0) {
      parts.push("--include-ids=" + shQuote(validIds.join(",")));
    }
    if (incExp) parts.push("--include-experience");
    if (incWs) parts.push("--include-working-states");
    if (exSup) parts.push("--exclude-superseded");
    if (exExt) parts.push("--exclude-external-packs");

    const cmd = parts.join(" ");
    el("pkExportCmd").textContent = cmd;

    const scopeNote = validIds.length > 0
      ? ("Cherry-picked " + validIds.length + " selected item(s) (--include-ids). Private items & secrets are always scrubbed.")
      : ("Exporting all matching active shared_local canonical items (personal DB, private items, working_state, and experience logs excluded by default).");
    el("pkSelInfo").textContent = scopeNote;
    const warns = [];
    if (hasSelectedExp && !el("pkIncExp").checked) {
      warns.push("Note: Selected items include an experience log, so --include-experience was automatically added.");
    }
    if (pinnedDbMode) {
      warns.push("Note: Dashboard is viewing a pinned/custom DB path; append --db-path='<your-db-path>' when running the command.");
    }
    el("pkExportWarn").textContent = warns.join(" ");

    const promptLines = [
      "Create a shareable Mories Lite Knowledge Pack using the exact command below (do not include private items or personal.db):",
      "    " + cmd,
      "After running it, report the generated manifest.json path, artifact SHA-256, and exported item/relation counts."
    ];
    el("pkExportPrompt").textContent = promptLines.join("\\n");
  }

  function updatePackImportCommands() {
    const src = stripCtrl(el("pkImpSrc").value);
    const pname = stripCtrl(el("pkImpName").value);
    const sha = stripCtrl(el("pkImpSha").value).toLowerCase();
    const doDry = Boolean(el("pkImpDry").checked);
    const noWs = Boolean(el("pkImpNoWs").checked);
    const pinnedDbMode = Boolean(currentProject && !isNamedProject(currentProject));

    const warns = [];
    if (src && src.includes("://") && !src.toLowerCase().startsWith("https://")) {
      warns.push("Remote URLs must use https:// (plaintext http:// and file:// are rejected fail-closed).");
    }
    if (sha && !/^[0-9a-f]{64}$/.test(sha)) {
      warns.push("SHA-256 pin must be exactly 64 lowercase hex characters.");
    }
    if (pinnedDbMode) {
      warns.push("Dashboard is viewing a pinned/custom DB path; append --db-path='<your-db-path>' before `--`.");
    }
    el("pkImportWarn").textContent = warns.join(" ");

    const effectiveSrc = src || "https://github.com/your-org/company-rd-pack";
    const verifyOpts = ["mories-lite", "pack", "verify"];
    const installOpts = ["mories-lite", "pack", "install"];
    if (isNamedProject(currentProject)) installOpts.push("--project=" + shQuote(currentProject));
    if (pname) installOpts.push("--pack-name=" + shQuote(cleanSlug(pname, "external-pack")));
    if (sha && /^[0-9a-f]{64}$/.test(sha)) {
      verifyOpts.push("--sha256=" + shQuote(sha));
      installOpts.push("--sha256=" + shQuote(sha));
    }
    if (noWs) installOpts.push("--no-working-states");

    const verifyCmd = verifyOpts.concat(["--", shQuote(effectiveSrc)]).join(" ");
    const dryCmd = installOpts.concat(["--dry-run", "--", shQuote(effectiveSrc)]).join(" ");
    const liveCmd = installOpts.concat(["--", shQuote(effectiveSrc)]).join(" ");

    const lines = [];
    if (doDry) {
      lines.push(verifyCmd);
      lines.push(dryCmd);
    }
    lines.push(liveCmd);
    el("pkImportCmd").textContent = lines.join("\\n");

    const targetLabel = isNamedProject(currentProject) ? currentProject : (pinnedDbMode ? "your pinned DB" : "personal");
    const promptLines = [
      "Import the Mories Lite Knowledge Pack from " + shQuote(effectiveSrc) + " into " + targetLabel + ":",
      "1. Verify & dry-run first:",
      "    " + verifyCmd,
      "    " + dryCmd,
      "2. Show me the verified manifest (author, version, SHA-256, planned items) and confirm before running:",
      "    " + liveCmd,
      "3. Report any 0-LLM conflicts detected against my existing local decisions without overwriting them."
    ];
    el("pkImportPrompt").textContent = promptLines.join("\\n");
  }

  function updateMigrateCommands() {
    const src = stripCtrl(el("migSrc").value);
    const prof = el("migProfile").value || "obsidian";
    const kind = el("migKind").value || "fact";
    const wikiOut = stripCtrl(el("migWikiOut").value);
    const graphOut = stripCtrl(el("migGraphOut").value);
    const graphFmt = el("migGraphFmt").value || "cypher";
    const doDry = Boolean(el("migDry").checked);
    const autoRel = Boolean(el("migAutoRel").checked);
    const autoConf = Boolean(el("migAutoConflict").checked);
    const pinnedDbMode = Boolean(currentProject && !isNamedProject(currentProject));

    const warns = [];
    if (src && src.includes("..")) {
      warns.push("Path traversal ('..') is rejected fail-closed by Mories Lite; use a clean absolute or relative path.");
    }
    if (pinnedDbMode) {
      warns.push("Dashboard is viewing a pinned/custom DB path; insert --db-path='<your-db-path>' right after 'mories-lite'.");
    }
    el("migWarn").textContent = warns.join(" ");

    const effectiveSrc = src || (prof === "neo4j-graph" ? "./neo4j_apoc.jsonl" : (prof === "claude-md" ? "./CLAUDE.md" : "./my-obsidian-vault"));
    let baseParts;
    if (prof === "neo4j-graph") {
      baseParts = ["mories-lite", "import-graph", "--in=" + shQuote(effectiveSrc)];
      if (isNamedProject(currentProject)) baseParts.push("--project=" + shQuote(currentProject));
      if (kind !== "fact") baseParts.push("--default-kind=" + shQuote(kind));
      if (autoRel) baseParts.push("--auto-link-related");
      if (autoConf) baseParts.push("--auto-link");
    } else {
      baseParts = ["mories-lite", "pipeline", "--from-wiki=" + shQuote(effectiveSrc), "--profile=" + shQuote(prof)];
      if (isNamedProject(currentProject)) baseParts.push("--project=" + shQuote(currentProject));
      if (kind !== "fact") baseParts.push("--default-kind=" + shQuote(kind));
      if (!autoRel) baseParts.push("--no-auto-link-related");
      if (autoConf) baseParts.push("--auto-link");
      if (wikiOut) baseParts.push("--wiki-out=" + shQuote(wikiOut));
      if (graphOut) {
        baseParts.push("--graph-out=" + shQuote(graphOut));
        if (graphFmt !== "cypher") baseParts.push("--graph-format=" + shQuote(graphFmt));
      }
    }

    const dryCmd = baseParts.concat(["--dry-run"]).join(" ");
    const liveCmd = baseParts.join(" ");
    el("migCmd").textContent = doDry ? (dryCmd + "\\n" + liveCmd) : liveCmd;

    const targetLabel = isNamedProject(currentProject) ? currentProject : (pinnedDbMode ? "your pinned DB" : "personal");
    const promptLines = [
      "Migrate local knowledge from " + shQuote(effectiveSrc) + " (profile: " + prof + ") into Mories Lite project " + targetLabel + " (0-LLM):",
      "1. Run dry-run preview first:",
      "    " + dryCmd,
      "2. Show me the scanned file/item/tag/relation counts, then run the live migration:",
      "    " + liveCmd,
      "3. Report the imported item count, RELATED_TO graph edges created, and any 0-LLM conflicts detected."
    ];
    el("migPrompt").textContent = promptLines.join("\\n");
  }

  function handlePickedFolderFiles(fileList) {
    if (!fileList || !fileList.length) return;
    const MAX_PREVIEW_FILES = 5000;
    const totalFiles = fileList.length;
    const scanLimit = Math.min(totalFiles, MAX_PREVIEW_FILES);
    let folderName = "";
    let firstGraphRel = "";
    let mdCount = 0;
    let txtCount = 0;
    let graphCount = 0;
    let hasObsidian = false;
    let hasLlmWiki = false;
    let hasRdHints = false;
    let hasClaudeMd = false;
    for (let i = 0; i < scanLimit; i++) {
      const f = fileList[i];
      if (!f) continue;
      const rel = stripCtrl(f.webkitRelativePath || f.name || "");
      if (!rel) continue;
      const segs = rel.split("/").filter(Boolean);
      if (segs.some((s) => s === "..")) continue;
      if (!folderName && segs.length >= 1 && segs[0] !== ".") folderName = segs[0];
      const low = rel.toLowerCase();
      if (low.includes("/.obsidian/") || segs.includes(".obsidian")) hasObsidian = true;
      if (low.endsWith("/index.md") || low.includes("/wiki/") || low.includes("/concepts/") || low.includes("/entities/")) hasLlmWiki = true;
      if (low.includes("/papers/") || low.includes("/patents/") || low.includes("/reports/")) hasRdHints = true;
      const base = (segs[segs.length - 1] || "").toLowerCase();
      if (base === "claude.md" || base === "agents.md") hasClaudeMd = true;
      if (base.endsWith(".md") || base.endsWith(".markdown")) mdCount += 1;
      else if (base.endsWith(".txt")) txtCount += 1;
      else if (base.endsWith(".jsonl") || base.endsWith(".graphml")) {
        graphCount += 1;
        if (!firstGraphRel) firstGraphRel = segs.join("/");
      }
    }
    let suggested = "obsidian";
    if (hasObsidian) suggested = "obsidian";
    else if (hasLlmWiki) suggested = "llm-wiki";
    else if (hasRdHints || (txtCount > 0 && mdCount === 0)) suggested = "rd";
    else if (mdCount === 0 && graphCount > 0) suggested = "neo4j-graph";
    else if (hasClaudeMd && mdCount <= 2) suggested = "claude-md";
    else if (txtCount > 0) suggested = "rd";

    el("migProfile").value = suggested;
    if (suggested === "neo4j-graph" && firstGraphRel) {
      el("migSrc").value = "./" + firstGraphRel;
    } else if (folderName && folderName !== "." && folderName !== "..") {
      el("migSrc").value = "./" + folderName;
    }
    const sampleNote = totalFiles > MAX_PREVIEW_FILES
      ? (" (sampled first " + MAX_PREVIEW_FILES + " of " + totalFiles + " files)")
      : "";
    el("migPickInfo").textContent =
      "Previewed local folder '" + (folderName || "selected") + "' (client-side only, 0 bytes uploaded" + sampleNote + "): " +
      mdCount + " Markdown, " + txtCount + " TXT, " + graphCount + " graph files · Suggested profile: " + suggested +
      ". (Browsers hide full OS parent paths — edit the path above if this folder is outside your current working directory.)";
    updateMigrateCommands();
  }

  function initDocTypeChips() {
    const box = el("pkDocTypeChips");
    clear(box);
    ALL_DOC_TYPES.forEach((dt) => {
      const c = mk("span", "chip", dt);
      c.addEventListener("click", () => {
        if (selectedDocTypes.has(dt)) {
          selectedDocTypes.delete(dt);
          c.classList.remove("active-filter");
        } else {
          selectedDocTypes.add(dt);
          c.classList.add("active-filter");
        }
        updatePackExportCommands();
      });
      box.appendChild(c);
    });
  }

  function activeProjParam() {
    return currentProject ? "&project=" + encodeURIComponent(currentProject) : "";
  }

  function renderItemCard(it, isRelated) {
    const iid = String(it.item_id || "");
    const isSelected = Boolean(iid && selectedItems.has(iid));
    const box = mk("div", isSelected ? "item selected" : "item");
    const head = mk("div", "item-head");
    const headLeft = mk("div", "item-head-left");
    if (iid) {
      const selLbl = mk("label", "item-sel");
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = isSelected;
      cb.addEventListener("change", () => {
        if (cb.checked) {
          selectedItems.set(iid, {
            item_id: iid,
            memory_kind: it.memory_kind || "fact",
            doc_type: (it.metadata && it.metadata.doc_type) || it.doc_type || "",
          });
          box.classList.add("selected");
        } else {
          selectedItems.delete(iid);
          box.classList.remove("selected");
        }
        updateSelectionUI();
      });
      selLbl.appendChild(cb);
      selLbl.appendChild(mk("span", "", "Pack"));
      headLeft.appendChild(selLbl);
    }
    const left = mk("span");
    const meta = (it.metadata && typeof it.metadata === "object") ? it.metadata : {};
    const dt = meta.doc_type || it.doc_type || "";
    const badges = [it.memory_kind || "fact"];
    if (dt) badges.push(dt);
    if (meta.source_pack || it.source_pack) badges.push("pack:" + (meta.source_pack || it.source_pack));
    if (isRelated && it.relation_type) badges.push(it.relation_type + " (hop " + (it.relation_hop || 1) + ")");
    if (it.score !== undefined) badges.push("score " + Number(it.score).toFixed(3));
    left.textContent = badges.join(" · ");
    headLeft.appendChild(left);
    const right = mk("span", "", (it.valid_time || "").slice(0, 19) + " · " + iid.slice(0, 12));
    head.appendChild(headLeft);
    head.appendChild(right);
    box.appendChild(head);

    box.appendChild(mk("div", "item-content", it.content || it.preview || ""));

    const provParts = [];
    const sf = meta.source_file || it.source_file;
    if (sf) {
      let loc = sf;
      if (meta.line_start || it.line_start) {
        loc += ":" + (meta.line_start || it.line_start) + "-" + (meta.line_end || it.line_end || meta.line_start || it.line_start);
      }
      if (meta.page || it.page) loc += " (p." + (meta.page || it.page) + ")";
      provParts.push("Source: " + loc);
    }
    if (Array.isArray(meta.identifiers) && meta.identifiers.length) {
      provParts.push("IDs: " + meta.identifiers.join(", "));
    }
    if (isRelated && it.relation_reason) {
      provParts.push("Link reason: " + it.relation_reason);
    }
    if (provParts.length) {
      box.appendChild(mk("div", "prov", provParts.join(" | ")));
    }

    const extraLines = [];
    if (Array.isArray(meta.measurements) && meta.measurements.length) {
      extraLines.push("Measurements: " + meta.measurements.join(", "));
    }
    if (Array.isArray(meta.formulas) && meta.formulas.length) {
      extraLines.push("Formulas: " + meta.formulas.join(" ; "));
    }
    if (Array.isArray(meta.tables) && meta.tables.length) {
      meta.tables.forEach((t) => {
        if (!t || typeof t !== "object") return;
        const hdr = Array.isArray(t.headers) ? t.headers.join(" | ") : "";
        extraLines.push("Table (" + (t.row_count || 0) + " rows): " + (t.caption ? t.caption + " — " : "") + hdr);
      });
    }
    if (Array.isArray(meta.figures) && meta.figures.length) {
      meta.figures.forEach((f) => {
        if (!f || typeof f !== "object") return;
        extraLines.push("Figure: " + (f.caption ? f.caption + " -> " : "") + (f.path || ""));
      });
    }
    if (extraLines.length) {
      box.appendChild(mk("div", "meta-box", extraLines.join("\\n")));
    }

    const tags = Array.isArray(meta.tags) ? meta.tags : (Array.isArray(it.tags) ? it.tags : []);
    if (tags.length) {
      const chips = mk("div", "chips");
      tags.slice(0, 12).forEach((t) => {
        const c = mk("span", String(t).startsWith("pack:") ? "chip pack" : "chip", "#" + t);
        c.addEventListener("click", () => { el("tagInput").value = t; runSearch(); });
        chips.appendChild(c);
      });
      box.appendChild(chips);
    }
    return box;
  }

  async function loadOverview() {
    const res = await fetch("/api/overview?namespace=default" + activeProjParam());
    const data = await res.json();
    if (!data.ok) {
      el("searchStatus").textContent = "Error: " + (data.detail || data.error || "failed");
      return;
    }
    const sel = el("projectSel");
    if (sel.options.length === 0 && Array.isArray(data.projects)) {
      data.projects.forEach((p) => {
        const opt = mk("option", "", p.slug + (p.is_default ? " (default)" : ""));
        opt.value = p.slug;
        if (p.slug === data.active_project) opt.selected = true;
        sel.appendChild(opt);
      });
      currentProject = data.active_project || "";
    }

    const kpi = el("kpiGrid");
    clear(kpi);
    const relTotal = Object.values(data.by_rel_type || {}).reduce((a, b) => a + b, 0);
    const cards = [
      ["Current Active", data.current_active, "ok"],
      ["Superseded (History)", data.superseded_count, ""],
      ["Graph Relations", relTotal, ""],
      ["Shared Packs", (data.source_packs || []).length, ""],
      ["0-LLM Conflicts", data.audit_deferred ? "Run Audit" : data.conflicts_found, data.conflicts_found > 0 ? "warn" : "ok"],
      ["Epoch", data.epoch, ""],
    ];
    cards.forEach(([label, val, cls]) => {
      const c = mk("div", "card");
      c.appendChild(mk("div", "kpi-label", label));
      c.appendChild(mk("div", "kpi-val " + cls, val));
      kpi.appendChild(c);
    });

    const dist = el("distBox");
    clear(dist);
    const kindLine = Object.entries(data.by_memory_kind || {}).map(([k, v]) => k + ":" + v).join(" · ") || "none";
    const dtLine = Object.entries(data.by_doc_type || {}).map(([k, v]) => k + ":" + v).join(" · ") || "none";
    const relLine = Object.entries(data.by_rel_type || {}).map(([k, v]) => k + ":" + v).join(" · ") || "none";
    dist.appendChild(mk("div", "", "Kinds: " + kindLine));
    dist.appendChild(mk("div", "", "Doc Types: " + dtLine));
    dist.appendChild(mk("div", "", "Relations: " + relLine));

    const pbox = el("packsBox");
    clear(pbox);
    if (!(data.source_packs || []).length) {
      pbox.appendChild(mk("span", "muted", "No installed external packs yet (use the Import Pack tab or `mories-lite pack install`)."));
    } else {
      data.source_packs.forEach((p) => {
        const c = mk("span", "chip pack", "pack:" + p.pack + " (" + p.count + ")");
        c.addEventListener("click", () => { el("tagInput").value = "pack:" + p.pack; runSearch(); });
        pbox.appendChild(c);
      });
    }

    const tbox = el("tagsBox");
    clear(tbox);
    (data.top_tags || []).forEach((t) => {
      const c = mk("span", String(t.tag).startsWith("pack:") ? "chip pack" : "chip", "#" + t.tag + " (" + t.count + ")");
      c.addEventListener("click", () => { el("tagInput").value = t.tag; runSearch(); });
      tbox.appendChild(c);
    });

    const cbox = el("conflictsBox");
    clear(cbox);
    if (data.audit_deferred) {
      cbox.textContent = "Large store (>1,000 items): call /api/audit or `mories-lite audit` on demand.";
    } else if (!data.conflicts_found) {
      cbox.textContent = "0 active conflicts detected.";
    } else {
      (data.conflicts || []).forEach((cf) => {
        if (!cf || typeof cf !== "object") return;
        const d = mk("div", "item");
        d.appendChild(mk("div", "rel-tag", "CONFLICT (" + (cf.structural_conflict || cf.reason || "spec_mismatch") + ")"));
        const lhs = cf.older_preview || cf.older_item_id || "";
        const rhs = cf.newer_preview || cf.newer_item_id || "";
        d.appendChild(mk("div", "muted", lhs + "  VS  " + rhs));
        cbox.appendChild(d);
      });
    }

    const wbox = el("wsBox");
    clear(wbox);
    if (!(data.working_states || []).length) {
      wbox.textContent = "No working_state topics recorded.";
    } else {
      data.working_states.forEach((w) => {
        const d = mk("div", "item");
        d.appendChild(mk("div", "rel-tag", w.topic));
        d.appendChild(mk("div", "muted", w.summary_markdown || ""));
        wbox.appendChild(d);
      });
    }

    if (!el("qInput").value.trim()) {
      visibleItems = Array.isArray(data.recent_items) ? data.recent_items : [];
      el("resultsTitle").textContent = "Recent Active Memories (" + visibleItems.length + ")";
      const rlist = el("resultsList");
      clear(rlist);
      visibleItems.forEach((it) => rlist.appendChild(renderItemCard(it, false)));
      el("relatedSection").style.display = "none";
    }
    updatePackExportCommands();
    updatePackImportCommands();
    updateMigrateCommands();
  }

  async function runSearch() {
    const q = el("qInput").value.trim();
    if (!q) {
      await loadOverview();
      el("searchStatus").textContent = "";
      return;
    }
    const params = new URLSearchParams({
      q: q,
      namespace: "default",
      c3_mode: el("c3Sel").value,
      expand_hops: el("hopSel").value,
      limit: "12",
    });
    if (currentProject) params.set("project", currentProject);
    if (el("docTypeSel").value) params.set("doc_type", el("docTypeSel").value);
    if (el("kindSel").value) params.set("memory_kind", el("kindSel").value);
    if (el("tagInput").value.trim()) params.set("tag", el("tagInput").value.trim());

    const t0 = performance.now();
    const res = await fetch("/api/search?" + params.toString());
    const data = await res.json();
    const ms = (performance.now() - t0).toFixed(1);
    if (!data.ok) {
      el("searchStatus").textContent = "Search rejected: " + (data.detail || data.error || "error");
      return;
    }
    const items = data.items || [];
    const rels = data.related_items || [];
    visibleItems = items.concat(rels);
    el("searchStatus").textContent =
      "Found " + items.length + " items + " + rels.length + " related graph neighbors in " + ms + " ms.";
    el("resultsTitle").textContent = "Search Results (" + items.length + ")";
    const rlist = el("resultsList");
    clear(rlist);
    if (!items.length) {
      rlist.appendChild(mk("div", "muted", "No matching memories found."));
    } else {
      items.forEach((it) => rlist.appendChild(renderItemCard(it, false)));
    }
    const rsec = el("relatedSection");
    const rbox = el("relatedList");
    clear(rbox);
    if (rels.length) {
      rsec.style.display = "block";
      rels.forEach((it) => rbox.appendChild(renderItemCard(it, true)));
    } else {
      rsec.style.display = "none";
    }
  }

  el("searchBtn").addEventListener("click", () => runSearch());
  el("qInput").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); runSearch(); } });
  el("projectSel").addEventListener("change", () => {
    currentProject = el("projectSel").value;
    selectedItems.clear();
    updateSelectionUI();
    updatePackImportCommands();
    updateMigrateCommands();
    if (el("qInput").value.trim()) { loadOverview().then(runSearch); } else { loadOverview(); }
  });
  el("refreshBtn").addEventListener("click", () => { loadOverview(); if (el("qInput").value.trim()) runSearch(); });
  el("clearTagBtn").addEventListener("click", () => { el("tagInput").value = ""; if (el("qInput").value.trim()) runSearch(); });

  el("selVisibleBtn").addEventListener("click", () => {
    visibleItems.forEach((it) => {
      const iid = String(it.item_id || "");
      if (iid) {
        selectedItems.set(iid, {
          item_id: iid,
          memory_kind: it.memory_kind || "fact",
          doc_type: (it.metadata && it.metadata.doc_type) || it.doc_type || "",
        });
      }
    });
    updateSelectionUI();
    if (el("qInput").value.trim()) { runSearch(); } else { loadOverview(); }
  });
  el("clearSelBtn").addEventListener("click", () => {
    selectedItems.clear();
    updateSelectionUI();
    if (el("qInput").value.trim()) { runSearch(); } else { loadOverview(); }
  });

  function activateComposerTab(which) {
    const map = [
      ["export", "tabExportBtn", "packExportPane"],
      ["import", "tabImportBtn", "packImportPane"],
      ["migrate", "tabMigrateBtn", "packMigratePane"],
    ];
    map.forEach(([key, btnId, paneId]) => {
      const on = key === which;
      el(btnId).classList.toggle("active", on);
      el(paneId).style.display = on ? "block" : "none";
    });
  }
  el("tabExportBtn").addEventListener("click", () => activateComposerTab("export"));
  el("tabImportBtn").addEventListener("click", () => activateComposerTab("import"));
  el("tabMigrateBtn").addEventListener("click", () => activateComposerTab("migrate"));

  ["pkName", "pkOut", "pkFmt", "pkTitle", "pkIncTags", "pkIncExp", "pkIncWs", "pkExSup", "pkExExt"].forEach((id) => {
    el(id).addEventListener("input", updatePackExportCommands);
    el(id).addEventListener("change", updatePackExportCommands);
  });
  ["pkImpSrc", "pkImpName", "pkImpSha", "pkImpDry", "pkImpNoWs"].forEach((id) => {
    el(id).addEventListener("input", updatePackImportCommands);
    el(id).addEventListener("change", updatePackImportCommands);
  });
  ["migSrc", "migProfile", "migKind", "migWikiOut", "migGraphOut", "migGraphFmt", "migDry", "migAutoRel", "migAutoConflict"].forEach((id) => {
    el(id).addEventListener("input", updateMigrateCommands);
    el(id).addEventListener("change", updateMigrateCommands);
  });
  el("migPickBtn").addEventListener("click", () => el("migDirPicker").click());
  el("migDirPicker").addEventListener("change", (e) => {
    handlePickedFolderFiles(e.target.files);
    e.target.value = "";
  });

  el("copyExportCmdBtn").addEventListener("click", () => copyTextToClipboard(el("pkExportCmd").textContent, el("copyExportCmdBtn")));
  el("copyExportPromptBtn").addEventListener("click", () => copyTextToClipboard(el("pkExportPrompt").textContent, el("copyExportPromptBtn")));
  el("copyImportCmdBtn").addEventListener("click", () => copyTextToClipboard(el("pkImportCmd").textContent, el("copyImportCmdBtn")));
  el("copyImportPromptBtn").addEventListener("click", () => copyTextToClipboard(el("pkImportPrompt").textContent, el("copyImportPromptBtn")));
  el("copyMigCmdBtn").addEventListener("click", () => copyTextToClipboard(el("migCmd").textContent, el("copyMigCmdBtn")));
  el("copyMigPromptBtn").addEventListener("click", () => copyTextToClipboard(el("migPrompt").textContent, el("copyMigPromptBtn")));

  initDocTypeChips();
  updatePackExportCommands();
  updatePackImportCommands();
  updateMigrateCommands();
  loadOverview();
})();
"""


class MoriesLiteUIServer(ThreadingHTTPServer):
    """Loopback-only read-only HTTP server with pooled engines and clean shutdown."""

    allow_reuse_address = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        *,
        home: Optional[Path],
        default_project: Optional[str],
        pinned_db_path: Optional[Path],
        viewer_agent_id: Optional[str],
        allow_plaintext_ui: bool,
    ) -> None:
        self._ui_home = home
        self._ui_default_project = default_project
        self._ui_pinned_db_path = pinned_db_path
        self._ui_viewer = viewer_agent_id
        self._ui_allow_plaintext = bool(allow_plaintext_ui)
        self._ui_lock = threading.Lock()
        self._ui_engines: Dict[str, MoriesPersonalLiteEngine] = {}
        super().__init__(server_address, handler_cls)

    def _allowed_projects_catalog(self) -> List[Dict[str, Any]]:
        if self._ui_pinned_db_path is not None:
            return [{"slug": self._ui_default_project or "pinned", "db_path": str(self._ui_pinned_db_path), "is_default": True}]
        out: List[Dict[str, Any]] = []
        default_slug = self._ui_default_project or "personal"
        pers_path, _, _ = resolve_db_path(project="personal", home=self._ui_home)
        if pers_path.is_file() and not pers_path.is_symlink():
            out.append({"slug": "personal", "db_path": str(pers_path), "is_default": default_slug == "personal"})
        else:
            legacy_pers = resolve_lite_home(self._ui_home) / "mories_lite.db"
            if legacy_pers.is_file() and not legacy_pers.is_symlink():
                out.append({"slug": "personal", "db_path": str(legacy_pers), "is_default": default_slug == "personal"})
        proj_info = list_projects(home=self._ui_home)
        proj_list = proj_info.get("projects") if isinstance(proj_info, Mapping) else proj_info
        for p in (proj_list or ()):
            if not isinstance(p, Mapping):
                continue
            slug = str(p.get("project") or p.get("slug") or "")
            if slug and slug != "personal" and not slug.startswith("legacy:"):
                out.append({"slug": slug, "db_path": str(p.get("db_path") or ""), "is_default": slug == default_slug})
        return out

    def get_store_for_project(self, requested_project: Optional[str]) -> Tuple[str, MoriesPersonalLiteEngine]:
        if self._ui_pinned_db_path is not None:
            slug = self._ui_default_project or "pinned"
            db_path = self._ui_pinned_db_path
        else:
            raw = (requested_project or self._ui_default_project or "personal").strip()
            slug = "personal" if raw == "personal" else validate_project_slug(raw)
            allowed = {p["slug"]: Path(p["db_path"]) for p in self._allowed_projects_catalog()}
            if slug not in allowed:
                raise PersonalLiteValidationError(f"Unknown or uninitialized project {slug!r}")
            db_path = allowed[slug]

        validated_path = _validate_db_path(db_path)
        if not validated_path.is_file():
            raise PersonalLiteValidationError(f"Project database not found for {slug!r}")
        key = str(validated_path.resolve())
        with self._ui_lock:
            eng = self._ui_engines.get(key)
            if eng is not None:
                return slug, eng
            is_crypto = _detect_db_crypto_fail_closed(validated_path)
            if is_crypto and not self._ui_allow_plaintext:
                raise PersonalLiteValidationError(
                    "Refusing to serve crypto_enabled=True DB over local HTTP UI without --allow-plaintext-ui"
                )
            eng = MoriesPersonalLiteEngine(db_path=validated_path, crypto_enabled=is_crypto, local_ml_mode="off")
            self._ui_engines[key] = eng
            return slug, eng

    def server_close(self) -> None:
        with self._ui_lock:
            for eng in list(self._ui_engines.values()):
                try:
                    eng.close()
                except Exception:
                    pass
            self._ui_engines.clear()
        super().server_close()


class _MoriesLiteUIServerIPv6(MoriesLiteUIServer):
    address_family = socket.AF_INET6


class _MoriesLiteUIHandler(BaseHTTPRequestHandler):
    server: MoriesLiteUIServer
    timeout = 10.0

    def log_message(self, format: str, *args: Any) -> None:  # pragma: no cover
        return

    def _send_security_headers(self, content_type: str, content_len: int, *, allow_header: Optional[str] = None) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(content_len))
        if allow_header:
            self.send_header("Allow", allow_header)
        self.send_header("Content-Security-Policy", _CSP_HEADER)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        body: bytes,
        *,
        head_only: bool = False,
        allow_header: Optional[str] = None,
    ) -> None:
        self.send_response(status)
        self._send_security_headers(content_type, len(body), allow_header=allow_header)
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def _send_json(
        self,
        status: int,
        payload: Mapping[str, Any],
        *,
        head_only: bool = False,
        allow_header: Optional[str] = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", body, head_only=head_only, allow_header=allow_header)

    def _check_host_guard(self) -> bool:
        if not _is_loopback_host_headers(self.headers.get_all("Host")):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "forbidden_host", "detail": "Single loopback Host header required"},
            )
            return False
        return True

    def send_error(self, code: int, message: Optional[str] = None, explain: Optional[str] = None) -> None:
        """Override stdlib HTML error reflection with strict JSON + security headers (405 for unsupported verbs)."""
        if code == HTTPStatus.NOT_IMPLEMENTED:
            self._send_json(
                HTTPStatus.METHOD_NOT_ALLOWED,
                {"ok": False, "error": "method_not_allowed", "detail": "Mories Lite UI is strictly read-only (GET/HEAD only)"},
                allow_header="GET, HEAD",
            )
            return
        self._send_json(int(code), {"ok": False, "error": "http_error", "status": int(code)})

    def _method_not_allowed(self) -> None:
        if not self._check_host_guard():
            return
        self._send_json(
            HTTPStatus.METHOD_NOT_ALLOWED,
            {"ok": False, "error": "method_not_allowed", "detail": "Mories Lite UI is strictly read-only (GET/HEAD only)"},
            allow_header="GET, HEAD",
        )

    def do_POST(self) -> None:
        self._method_not_allowed()

    def do_PUT(self) -> None:
        self._method_not_allowed()

    def do_DELETE(self) -> None:
        self._method_not_allowed()

    def do_PATCH(self) -> None:
        self._method_not_allowed()

    def do_OPTIONS(self) -> None:
        self._method_not_allowed()

    def do_TRACE(self) -> None:
        self._method_not_allowed()

    def do_HEAD(self) -> None:
        self._handle_get(head_only=True)

    def do_GET(self) -> None:
        self._handle_get(head_only=False)

    def _handle_get(self, *, head_only: bool) -> None:
        if not self._check_host_guard():
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)

        def _qp(name: str, default: str = "") -> str:
            vals = qs.get(name)
            return vals[0].strip() if vals else default

        try:
            if path in ("/", "/index.html"):
                self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", _DASHBOARD_HTML.encode("utf-8"), head_only=head_only)
                return
            if path == "/app.js":
                self._send_bytes(
                    HTTPStatus.OK,
                    "application/javascript; charset=utf-8",
                    _DASHBOARD_JS.encode("utf-8"),
                    head_only=head_only,
                )
                return
            if path == "/api/overview":
                req_proj = _qp("project") or None
                ns = _qp("namespace", "default")
                slug, eng = self.server.get_store_for_project(req_proj)
                payload = _overview_payload(
                    eng,
                    namespace=ns,
                    viewer_agent_id=self.server._ui_viewer,
                    projects=self.server._allowed_projects_catalog(),
                    active_project=slug,
                )
                self._send_json(HTTPStatus.OK, payload, head_only=head_only)
                return
            if path == "/api/search":
                q = _qp("q")
                if not q:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "missing_query", "detail": "q is required"}, head_only=head_only)
                    return
                req_proj = _qp("project") or None
                ns = _qp("namespace", "default")
                slug, eng = self.server.get_store_for_project(req_proj)
                c3_mode = _qp("c3_mode", "prune_and_hydrate")
                doc_type = _qp("doc_type") or None
                mem_kind = _qp("memory_kind") or None
                tag = _qp("tag") or None
                try:
                    limit = max(1, min(32, int(_qp("limit", "12"))))
                    expand_hops = max(0, min(2, int(_qp("expand_hops", "1"))))
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_int"}, head_only=head_only)
                    return
                if doc_type and doc_type not in ALLOWED_DOC_TYPES:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_doc_type"}, head_only=head_only)
                    return
                if mem_kind and mem_kind not in ALLOWED_MEMORY_KINDS:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_memory_kind"}, head_only=head_only)
                    return
                res = eng.recall(
                    q,
                    limit=limit,
                    namespace=ns,
                    memory_kind=mem_kind,
                    viewer_agent_id=self.server._ui_viewer,
                    c3_mode=c3_mode,
                    expand_hops=expand_hops,
                    tag=tag,
                    doc_type=doc_type,
                )
                res["active_project"] = slug
                self._send_json(HTTPStatus.OK, res, head_only=head_only)
                return
            if path == "/api/audit":
                req_proj = _qp("project") or None
                ns = _qp("namespace", "default")
                slug, eng = self.server.get_store_for_project(req_proj)
                rep = audit_store_conflicts(eng, namespace=ns, viewer_agent_id=self.server._ui_viewer, auto_link_contradicts=False)
                all_c = list(rep.get("conflicts") or [])
                if len(all_c) > MAX_AUDIT_RESPONSE_CONFLICTS:
                    rep["conflicts"] = all_c[:MAX_AUDIT_RESPONSE_CONFLICTS]
                    rep["conflicts_truncated"] = True
                rep["active_project"] = slug
                self._send_json(HTTPStatus.OK, rep, head_only=head_only)
                return
            if path.startswith("/api/item/"):
                item_id = urllib.parse.unquote(path[len("/api/item/") :]).strip()
                req_proj = _qp("project") or None
                ns = _qp("namespace", "default")
                _, eng = self.server.get_store_for_project(req_proj)
                det = _item_detail_with_links(eng, item_id, namespace=ns, viewer_agent_id=self.server._ui_viewer)
                status = HTTPStatus.OK if det.get("ok") else HTTPStatus.NOT_FOUND
                self._send_json(status, det, head_only=head_only)
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"}, head_only=head_only)
        except (PersonalLiteValidationError, ValueError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "validation_error", "detail": str(exc)}, head_only=head_only)
        except Exception as exc:
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"ok": False, "error": type(exc).__name__, "detail": "internal_error"},
                head_only=head_only,
            )


def create_ui_server(
    *,
    host: str = "127.0.0.1",
    port: int = 18480,
    home: Optional[Path] = None,
    project: Optional[str] = None,
    db_path: Optional[Path] = None,
    viewer_agent_id: Optional[str] = None,
    allow_plaintext_ui: bool = False,
) -> MoriesLiteUIServer:
    """Create a loopback-only read-only Mories Lite local dashboard HTTP server."""
    h = str(host or "127.0.0.1").strip().lower()
    if h not in ALLOWED_UI_HOSTS:
        raise PersonalLiteValidationError(
            f"Refusing non-loopback UI bind host {host!r}; allowed hosts: {sorted(ALLOWED_UI_HOSTS)}"
        )
    if isinstance(port, bool) or not isinstance(port, int) or port < 0 or port > 65535:
        raise PersonalLiteValidationError("port must be an integer in [0, 65535]")

    # Validate --db-path WITHOUT pre-resolving symlinks so symlink/ancestor guards stay intact
    pinned = _validate_db_path(db_path) if db_path is not None else None
    eff_project = project
    if pinned is None and not eff_project:
        # Honor bindings.json / MORIES_LITE_PROJECT / MORIES_LITE_DB_PATH when --project is omitted
        resolved_path, resolved_slug, _ = resolve_db_path(project=None, home=home)
        if resolved_slug == "custom":
            pinned = _validate_db_path(resolved_path)
            eff_project = "custom"
        else:
            eff_project = resolved_slug

    server_cls = _MoriesLiteUIServerIPv6 if ":" in h else MoriesLiteUIServer
    srv = server_cls(
        (h, int(port)),
        _MoriesLiteUIHandler,
        home=home,
        default_project=eff_project,
        pinned_db_path=pinned,
        viewer_agent_id=viewer_agent_id,
        allow_plaintext_ui=allow_plaintext_ui,
    )
    # Fail closed immediately on startup if the requested default DB is missing or encrypted without opt-in
    try:
        srv.get_store_for_project(eff_project)
    except Exception:
        srv.server_close()
        raise
    return srv


__all__ = [
    "ALLOWED_UI_HOSTS",
    "MoriesLiteUIServer",
    "create_ui_server",
]
