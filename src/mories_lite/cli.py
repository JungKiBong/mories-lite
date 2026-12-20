#!/usr/bin/env python3
"""Mories Lite CLI (`init | status | doctor | show | project | projects | prime | pre-compact | setup | compact | promote | hook | audit | wiki-export | import-wiki | import-graph | export-graph | pipeline | merge-db | pack | ui | calibrate | export | import | migrate | serve`)."""
from __future__ import annotations

import argparse
import hmac
import http.client
import importlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import sqlite3
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, List, Optional, Sequence, Tuple
import urllib.parse

from .conformal import DEFAULT_CONFORMAL_MODEL, SplitConformalVerifier
from .dream_audit import (
    DEFAULT_MAX_AUDIT_ITEMS,
    DEFAULT_MAX_AUDIT_PAIRS,
    audit_store_conflicts,
)
from .ephemeral import (
    DEFAULT_CAPTURE_MAX_INPUT_BYTES,
    DEFAULT_CAPTURE_MAX_RETURN_BYTES,
    DEFAULT_CAPTURE_TTL_SEC,
    HARD_CAPTURE_MAX_INPUT_BYTES,
    MAX_TRACK_EVENT_STDIN_BYTES,
    assert_ephemeral_allowed,
    capture_output,
    get_ephemeral_telemetry,
    parse_passive_hook_payload,
    record_passive_tool_event,
    search_ephemeral_captures,
)
from .graph_interop import export_graph_to_file
from . import hook_waiter as _hook_waiter
from .hooks import EventHookStore
from .lifecycle import (
    DEFAULT_PRIME_CHARS,
    compact_store,
    detect_dual_mcp_coexistence,
    render_pre_compact,
    render_session_prime,
    render_setup_snippet,
)
from .local_ml import _resolve_hf_local_snapshot
from .mail_pipeline import (
    build_mail_digest,
    ingest_mail_records,
    iter_eml_mail_messages,
    iter_jsonl_mail_messages,
    iter_maildir_mail_messages,
    iter_mbox_mail_messages,
)
from .migration import (
    export_bundle_to_file,
    import_bundle_into_lite,
    merge_lite_db,
    migrate_bundle_to_full,
)
from .pack import (
    DEFAULT_MAX_PACK_BACKUPS,
    PackCryptoError,
    PackSecurityError,
    create_knowledge_pack,
    generate_pack_keyfile,
    get_pack_history,
    install_knowledge_pack,
    list_installed_packs,
    upgrade_knowledge_pack,
    verify_knowledge_pack,
)
from .pipeline import run_migration_pipeline
from .web_ui import (
    ALLOWED_UI_HOSTS,
    _build_viewer_href,
    _detect_db_crypto_fail_closed,
    _item_detail_with_links,
    _safe_anchor_id,
    _validate_item_id_param,
    create_ui_server,
    get_source_document_chunks,
    render_item_html,
)
from .projects import (
    MAX_PROJECTS_LIMIT,
    bind_directory,
    init_project,
    list_projects,
    project_db_path,
    promote_item_to_personal,
    resolve_db_path,
    resolve_lite_home,
    set_project_read_only,
    unbind_directory,
    validate_project_slug,
)
from .store import (
    MoriesPersonalLiteEngine,
    PersonalLiteError,
    PersonalLiteValidationError,
    generate_kek_file,
)
from .sources import (
    SourceSyncError,
    load_sources,
    register_source,
    remove_source,
    sanitize_source_for_ui,
    validate_source_id,
)
from .sync import (
    get_watch_status,
    revoke_source_items,
    run_watcher_loop,
    start_watcher_background,
    stop_watcher,
    sync_all_sources,
    sync_source,
)
from .wiki_export import export_markdown_wiki


def _configure_stdio_utf8() -> None:
    """Best-effort UTF-8 stdio reconfiguration for Windows CP949 and non-UTF-8 consoles."""
    for stream in (sys.stdout, sys.stderr):
        enc = str(getattr(stream, "encoding", "") or "").lower().replace("_", "-")
        if enc and enc != "utf-8" and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _safe_print_text(text: str, *, file: Any = None, flush: bool = False) -> None:
    """Print plain text without crashing on legacy Windows CP949/ASCII console streams."""
    target = sys.stdout if file is None else file
    try:
        print(text, file=target, flush=flush)
    except UnicodeEncodeError:
        enc = getattr(target, "encoding", None) or "utf-8"
        safe = str(text).encode(enc, errors="replace").decode(enc, errors="replace")
        print(safe, file=target, flush=flush)


def _emit_json(obj: Any, *, file: Any = None, indent: Optional[int] = 2) -> None:
    """Print JSON cleanly with lossless `ensure_ascii=True` fallback for CP949/non-UTF-8 streams."""
    target = sys.stdout if file is None else file
    rendered = json.dumps(obj, ensure_ascii=False, indent=indent)
    try:
        print(rendered, file=target)
    except UnicodeEncodeError:
        print(json.dumps(obj, ensure_ascii=True, indent=indent), file=target)


def _detect_existing_crypto_mode(db_path: Path) -> Optional[bool]:
    if not db_path.is_file() or db_path.is_symlink():
        return None
    try:
        quoted = urllib.parse.quote(str(db_path.resolve()), safe="/:")
        con = sqlite3.connect(f"file:{quoted}?mode=ro", uri=True, timeout=2.0)
        try:
            row = con.execute("SELECT v FROM lite_meta WHERE k = 'crypto_enabled'").fetchone()
            if row is not None:
                return str(row[0]) == "1"
        finally:
            con.close()
    except Exception:
        return None
    return None


def _resolve_crypto_flag(db_path: Path, explicit_crypto: bool) -> bool:
    if explicit_crypto:
        return True
    if os.environ.get("MORIES_LITE_CRYPTO", "0").strip().lower() in ("1", "true", "yes"):
        return True
    detected = _detect_existing_crypto_mode(db_path)
    return bool(detected) if detected is not None else False


_OS_SYSTEM_ROOT_SYMLINKS: frozenset[str] = frozenset({"/var", "/tmp", "/etc"})
_WIN_RESERVED_STEMS: frozenset[str] = frozenset(
    {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
)
_ALLOWED_HTML_SUFFIXES: frozenset[str] = frozenset({".html", ".htm"})


def _safe_view_stem(item_id: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9_.-]", "_", str(item_id or ""))[:80].strip("._") or "item"
    if stem.split(".", 1)[0].lower() in _WIN_RESERVED_STEMS:
        stem = f"item_{stem}"
    return stem


def _write_safe_view_html(raw_out: Path, html_text: str) -> Path:
    """Atomically write an offline HTML view (`0o600`), rejecting traversal, symlinks, UNC paths, and non-HTML suffixes."""
    raw_str = str(raw_out or "")
    if not raw_str.strip() or "\x00" in raw_str:
        raise PersonalLiteValidationError("Invalid HTML output path")
    if raw_str.startswith("\\\\") or raw_str.startswith("//"):
        raise PersonalLiteValidationError("Refusing UNC/network HTML output path")
    if ".." in raw_out.parts:
        raise PersonalLiteValidationError("Refusing HTML output path containing '..' traversal")
    expanded = raw_out.expanduser()
    if ".." in expanded.parts:
        raise PersonalLiteValidationError("Refusing HTML output path containing '..' traversal")
    if expanded.suffix.lower() not in _ALLOWED_HTML_SUFFIXES:
        raise PersonalLiteValidationError("HTML output path must end with .html or .htm")
    # Anchor relative paths to CWD without resolving symlinks so symlinked CWD/ancestors are inspected.
    cand = expanded if expanded.is_absolute() else (Path.cwd() / expanded)
    if cand.is_symlink():
        raise PersonalLiteValidationError("Refusing to write HTML view through a symlink target")
    if cand.exists() and cand.is_dir():
        raise PersonalLiteValidationError("HTML output path must be a file, not a directory")
    for anc in (cand.parent, *cand.parent.parents):
        if str(anc) in _OS_SYSTEM_ROOT_SYMLINKS:
            continue
        if anc.is_symlink():
            raise PersonalLiteValidationError(f"Refusing to write HTML view through symlink ancestor: {anc.name}")
    parent = cand.parent
    if not parent.exists():
        parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    elif not parent.is_dir():
        raise PersonalLiteValidationError("HTML output parent path is not a directory")
    tmp_name = ""
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".mories_view_", suffix=".tmp", dir=str(parent))
        if hasattr(os, "fchmod"):
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(html_text)
            fh.flush()
        os.replace(tmp_name, cand)
        tmp_name = ""
    finally:
        if tmp_name:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
    return cand


def _format_show_text(
    detail: dict[str, Any],
    *,
    project: str,
    namespace: str,
    ui_url: str,
    source_ui_url: Optional[str],
    source_doc: Optional[dict[str, Any]],
) -> str:
    item = detail.get("item") if isinstance(detail.get("item"), dict) else {}
    links = detail.get("links") if isinstance(detail.get("links"), list) else []
    meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
    lines: List[str] = [
        f"=== Mories Lite Stored Record ({project} / {namespace}) ===",
        f"Item ID     : {item.get('item_id', '')}",
        f"Kind / Type : {item.get('memory_kind', 'fact')} / {meta.get('doc_type', 'knowledge')}",
        f"Valid Time  : {item.get('valid_time', '')}",
    ]
    sf = str(meta.get("source_file") or "").strip()
    if sf:
        loc = sf
        ls = meta.get("line_start")
        le = meta.get("line_end") or ls
        if ls:
            loc += f":{ls}-{le}"
        if meta.get("page"):
            loc += f" (p.{meta.get('page')})"
        lines.append(f"Source      : {loc}")
    if meta.get("source_pack"):
        lines.append(f"Pack        : pack:{meta.get('source_pack')}")
    lines.append(f"DB View URL : {ui_url}")
    if source_ui_url:
        lines.append(f"Source URL  : {source_ui_url}")
    lines.append("")
    lines.append(str(item.get("content") or ""))
    if links:
        lines.append("")
        lines.append(f"--- Graph Relations ({len(links)}) ---")
        for lk in links:
            arrow = "->" if lk.get("direction") == "outbound" else "<-"
            reason = f" ({lk.get('reason')})" if lk.get("reason") else ""
            lines.append(
                f"  [{lk.get('rel_type')}] {arrow} {lk.get('peer_id')}{reason}: {lk.get('peer_preview', '')}"
            )
    if source_doc and source_doc.get("ok"):
        chunks = source_doc.get("chunks") or []
        lines.append("")
        lines.append(f"=== Reassembled Source Document ({source_doc.get('source_file')}, {source_doc.get('total_chunks')} chunks) ===")
        target_id = str(item.get("item_id") or "")
        for idx, ch in enumerate(chunks, start=1):
            cid = str(ch.get("item_id") or "")
            cmeta = ch.get("metadata") if isinstance(ch.get("metadata"), dict) else {}
            ls = cmeta.get("line_start")
            le = cmeta.get("line_end") or ls
            loc = f"lines {ls}-{le}" if ls else f"chunk #{idx}"
            marker = " <<< CITED" if cid == target_id else ""
            lines.append(f"\n[{loc}] ({cid}){marker}")
            lines.append(str(ch.get("content") or ""))
    return "\n".join(lines)


_MAX_UI_STATE_BYTES = 16 * 1024


def _ui_state_path(home: Optional[Path]) -> Path:
    root = resolve_lite_home(home)
    p = root / "ui.state.json"
    if p.is_symlink():
        raise PersonalLiteValidationError(f"Refusing symlinked UI state file: {p}")
    return p


def _read_ui_state(home: Optional[Path]) -> Optional[dict[str, Any]]:
    p = _ui_state_path(home)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(p), flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise PersonalLiteValidationError(f"Refusing to open UI state file {p}: {exc}") from exc
    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_UI_STATE_BYTES:
            return None
        fd_owned = False
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        return raw if isinstance(raw, dict) else None
    except Exception:
        return None
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass


def _write_ui_state(home: Optional[Path], state: dict[str, Any]) -> Path:
    p = _ui_state_path(home)
    p.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    tmp_name = ""
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".ui_state_", suffix=".tmp", dir=str(p.parent))
        if hasattr(os, "fchmod"):
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(state, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
            fh.flush()
        os.replace(tmp_name, p)
        tmp_name = ""
    finally:
        if tmp_name:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
    return p


def _remove_ui_state_if_token(home: Optional[Path], expected_token: Optional[str] = None) -> bool:
    try:
        p = _ui_state_path(home)
    except PersonalLiteValidationError:
        return False
    if expected_token is not None:
        cur = _read_ui_state(home)
        if cur is None or not hmac.compare_digest(str(cur.get("server_token") or ""), str(expected_token)):
            return False
    try:
        p.unlink()
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return False


def _probe_ui_health(host: str, port: int, *, expected_token: Optional[str] = None, expected_pid: Optional[int] = None) -> Optional[dict[str, Any]]:
    h = str(host or "127.0.0.1").strip().lower()
    if h not in ALLOWED_UI_HOSTS or not isinstance(port, int) or port < 1 or port > 65535:
        return None
    url_host = f"[{h}]" if ":" in h else h
    hdrs = {"Host": f"{url_host}:{port}"}
    if expected_token is not None:
        hdrs["X-Mories-UI-Token"] = str(expected_token)
    conn = http.client.HTTPConnection(h, port, timeout=1.5)
    try:
        conn.request("GET", "/api/health", headers=hdrs)
        resp = conn.getresponse()
        body = resp.read(8192)
        if resp.status != 200:
            return None
        data = json.loads(body.decode("utf-8"))
        if not isinstance(data, dict) or not data.get("ok"):
            return None
        if expected_token is not None and data.get("token_match") is not True:
            return None
        if expected_pid is not None and int(data.get("pid") or -1) != int(expected_pid):
            return None
        return data
    except Exception:
        return None
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _load_calibration_negatives_jsonl(
    path: Path, *, premise_hypothesis_order: bool
) -> List[Tuple[str, str]]:
    from .conformal import _validate_calibration_path

    target = _validate_calibration_path(path)
    if not target.is_file():
        raise ValueError(f"Invalid negatives JSONL file: {target}")
    max_bytes = 20 * 1024 * 1024
    if target.stat().st_size > max_bytes:
        raise ValueError(f"Negatives JSONL file exceeds {max_bytes} bytes: {target}")
    pairs: List[Tuple[str, str]] = []
    for lineno, raw in enumerate(target.read_text(encoding="utf-8-sig").splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        obj = json.loads(line)
        if not isinstance(obj, dict):
            raise ValueError(f"Line {lineno} in {path} must be a JSON object")
        ev = str(obj.get("premise") or obj.get("evidence") or "").strip()
        cl = str(obj.get("hypothesis") or obj.get("claim") or "").strip()
        q = str(obj.get("question") or "").strip()
        if not ev or not cl:
            raise ValueError(f"Line {lineno} requires ('premise','hypothesis') or ('evidence','claim')")
        claim_text = f"{q}\nClaim: {cl}" if q else cl
        pairs.append((ev, claim_text) if premise_hypothesis_order else (claim_text, ev))
    if not pairs:
        raise ValueError(f"No calibration pairs found in {path}")
    return pairs


def _hooks_db_path(explicit_hooks_db: str, *, home: Optional[Path]) -> Path:
    if explicit_hooks_db.strip():
        return Path(explicit_hooks_db.strip()).expanduser()
    env_hooks = os.environ.get("MORIES_EVENT_HOOKS_DB", "").strip()
    if env_hooks:
        return Path(env_hooks).expanduser()
    return resolve_lite_home(home) / "mories_event_hooks.sqlite3"


def main(argv: Optional[Sequence[str]] = None) -> int:
    _configure_stdio_utf8()
    ap = argparse.ArgumentParser(prog="mories-lite", description="Zero-Docker Certified Agent Memory CLI")
    ap.add_argument("--db-path", default="", help="Explicit SQLite WAL database path (overrides --project)")
    ap.add_argument("--project", default="", help="Named project store slug (e.g. 'personal' or 'my-app')")
    ap.add_argument("--home", default="", help="Mories Lite home directory (default: MORIES_LITE_HOME or ~/.mories/lite)")
    ap.add_argument("--crypto", action="store_true", help="Enable AES-256-GCM DEK crypto-shredding mode")
    ap.add_argument("--kek-file", default="", help="0600 AES-256 KEK file for wrapping DEKs (or MORIES_LITE_KEK_FILE)")
    ap.add_argument("--require-kek", action="store_true", help="Fail closed if crypto_enabled=True lacks an external KEK")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_kek = sub.add_parser("kek-init", help="Generate a 0600 32-byte AES-256 KEK file for encrypted local vaults")
    p_kek.add_argument("--out", required=True, help="Destination path for the 0600 KEK file (store outside DB/repo)")
    p_kek.add_argument("--overwrite", action="store_true", help="Overwrite existing KEK file")

    p_cap = sub.add_parser("capture", help="Offload bulky piped stdout into disposable TTL SQLite sidecar and return compact intent snippets")
    p_cap.add_argument("--project", dest="cmd_project", default="", help="Project slug override")
    p_cap.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_cap.add_argument("--intent", default="", help="Search intent to prioritize matching snippets")
    p_cap.add_argument("--title", default="", help="Short label for this captured output")
    p_cap.add_argument("--ttl", type=int, default=DEFAULT_CAPTURE_TTL_SEC, help=f"Retention TTL in seconds (60..86400, default: {DEFAULT_CAPTURE_TTL_SEC})")
    p_cap.add_argument("--max-bytes", type=int, default=DEFAULT_CAPTURE_MAX_RETURN_BYTES, help=f"Max returned snippet bytes (default: {DEFAULT_CAPTURE_MAX_RETURN_BYTES})")
    p_cap.add_argument("--max-input-bytes", type=int, default=DEFAULT_CAPTURE_MAX_INPUT_BYTES, help=f"Max stdin bytes to index (default: {DEFAULT_CAPTURE_MAX_INPUT_BYTES})")
    p_cap.add_argument("--session-id", default="", help="Optional session_id scope (defaults to MORIES_LITE_SESSION_ID)")
    p_cap.add_argument("--agent-id", default="", help="Optional agent_id scope (defaults to MORIES_LITE_AGENT_ID or 'default')")
    p_cap.add_argument("--allow-plaintext-ephemeral", action="store_true", help="Explicitly permit plaintext ephemeral capture on a crypto_enabled=True DB")
    p_cap.add_argument("--json", dest="as_json", action="store_true", help="Emit structured JSON instead of compact snippet text")

    p_te = sub.add_parser("track-event", help="Non-blocking metadata-only PostToolUse session activity hook (reads JSON from stdin; always exits 0)")
    p_te.add_argument("--project", dest="cmd_project", default="", help="Project slug override (auto-resolved from payload cwd if omitted)")
    p_te.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_te.add_argument("--agent-id", default="", help="Optional agent_id scope (defaults to MORIES_LITE_AGENT_ID or 'default')")
    p_te.add_argument("--allow-plaintext-ephemeral", action="store_true", help="Explicitly permit plaintext metadata tracking on a crypto_enabled=True DB")
    p_te.add_argument("--verbose", action="store_true", help="Emit JSON result to stdout (default: silent for host hooks)")

    p_srch = sub.add_parser("search", help="Search canonical memories or re-query disposable ephemeral captures from CLI")
    p_srch.add_argument("query", help="Positive-intent search query")
    p_srch.add_argument("--project", dest="cmd_project", default="", help="Project slug override")
    p_srch.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_srch.add_argument("--lane", choices=("auto", "memory", "corpus", "ephemeral"), default="auto", help="Retrieval lane (default: auto)")
    p_srch.add_argument("--capture-id", default="", help="Optional ephemeral capture_id (`cap_...`; routes to ephemeral lane)")
    p_srch.add_argument("--c3-mode", choices=("prune", "prune_and_hydrate", "off"), default="prune", help="Track-3 C3 pruning mode (default: prune)")
    p_srch.add_argument("--fuzzy", action="store_true", help="Enable opt-in bounded ASCII 3-gram typo fallback")
    p_srch.add_argument("--limit", type=int, default=8, help="Max returned results (1..50, default: 8)")
    p_srch.add_argument("--agent-id", default="", help="Optional viewer agent_id scope (defaults to MORIES_LITE_AGENT_ID)")
    p_srch.add_argument("--session-id", default="", help="Optional session_id filter (defaults to MORIES_LITE_SESSION_ID)")
    p_srch.add_argument("--allow-plaintext-stdout", action="store_true", help="Explicitly permit decrypted stdout from a crypto_enabled=True DB")
    p_srch.add_argument("--allow-plaintext-ephemeral", action="store_true", help="Explicitly permit querying plaintext ephemeral sidecar on a crypto_enabled=True DB")
    p_srch.add_argument("--json", dest="as_json", action="store_true", help="Emit full structured JSON (default: JSON)")

    p_init = sub.add_parser("init", help="Initialize a local Mories Lite SQLite WAL database")
    p_init.add_argument("--project", dest="cmd_project", default="", help="Project slug override")
    p_st = sub.add_parser("status", help="Show local memory database status")
    p_st.add_argument("--project", dest="cmd_project", default="", help="Project slug override")
    p_st.add_argument("--check-ml", action="store_true", help="Also validate configured MORIES_LITE_LOCAL_ML / calibration")
    p_doc = sub.add_parser("doctor", help="Check runtime & optional dependencies")
    p_doc.add_argument("--project", dest="cmd_project", default="", help="Project slug override")

    # Serverless DB original-content viewer (`mories-lite show <item_id>`)
    p_show = sub.add_parser(
        "show",
        help="Show a stored SQLite memory record (and optional full reassembled source document) without needing the UI server",
    )
    p_show.add_argument("item_id", help="Stored item_id to inspect from SQLite DB")
    p_show.add_argument("--project", dest="cmd_project", default="", help="Project slug override")
    p_show.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_show.add_argument("--text", action="store_true", help="Render human-readable text to stdout instead of JSON")
    p_show.add_argument("--full-source", action="store_true", help="Also reassemble all stored chunks sharing metadata.source_file")
    p_show.add_argument("--html-out", default="", help="Write standalone zero-JS offline HTML view to this file path")
    p_show.add_argument("--open-html", action="store_true", help="Generate offline HTML view (0o600) and open it in the default browser")
    p_show.add_argument("--ui-port", type=int, default=18480, help="Local UI port for deep-link URLs (default: 18480)")
    p_show.add_argument(
        "--allow-plaintext-stdout",
        action="store_true",
        help="Explicitly permit decrypted JSON/--text stdout from a crypto_enabled=True DB",
    )
    p_show.add_argument(
        "--allow-plaintext-export",
        action="store_true",
        help="Explicitly permit decrypted offline HTML export from a crypto_enabled=True DB",
    )

    # Project management (zero catalog.db)
    p_proj = sub.add_parser("project", help="Manage isolated per-project SQLite databases and 0600 directory bindings")
    proj_sub = p_proj.add_subparsers(dest="proj_cmd", required=True)
    p_pinit = proj_sub.add_parser("init", help="Create an isolated projects/<slug>.db store")
    p_pinit.add_argument("slug", help="Lowercase project slug (^[a-z0-9][a-z0-9_-]{0,63}$ or 'personal')")
    p_pinit.add_argument("--bind-cwd", action="store_true", help="Bind current working directory to this project in bindings.json")
    p_pbind = proj_sub.add_parser("bind", help="Bind a directory to a project slug in user-owned 0600 bindings.json")
    p_pbind.add_argument("slug", help="Target project slug")
    p_pbind.add_argument("--dir", dest="bind_dir", default=".", help="Directory to bind (default: current directory)")
    p_punbind = proj_sub.add_parser("unbind", help="Remove a directory binding from bindings.json")
    p_punbind.add_argument("--dir", dest="bind_dir", default=".", help="Directory to unbind (default: current directory)")
    p_plock = proj_sub.add_parser("lock", help="Mark a named project DB read-only (blocks agent/CLI writes)")
    p_plock.add_argument("slug", help="Target project slug (cannot lock 'personal')")
    p_punlock = proj_sub.add_parser("unlock", help="Make a read-only project DB writable again (local owner control)")
    p_punlock.add_argument("slug", help="Target project slug")
    sub.add_parser("projects", help="List personal and per-project SQLite stores via directory scan")

    # 0-LLM Agent Lifecycle Helpers
    p_prime = sub.add_parser("prime", help="Render untrusted-framed Turn-0 context for SessionStart hooks (0 LLM tokens)")
    p_prime.add_argument("--project", dest="cmd_project", default="", help="Project slug override")
    p_prime.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_prime.add_argument("--agent-id", default="", help="Optional viewer agent_id scope (defaults to MORIES_LITE_AGENT_ID)")
    p_prime.add_argument("--max-chars", type=int, default=DEFAULT_PRIME_CHARS, help="Max output chars (cap 4096)")
    p_prime.add_argument("--sync", action="store_true", help="Run fast incremental sync for enabled sources targeting this project before priming")
    p_prime.add_argument("--sync-timeout", type=float, default=5.0, help="Wall-clock timeout in seconds for --sync (default: 5.0)")
    p_prime.add_argument("--allow-plaintext-stdout", action="store_true", help="Permit decrypted stdout from crypto DB")
    p_prime.add_argument("--json", dest="as_json", action="store_true", help="Output structured JSON instead of raw prompt block")

    # Multi-Wiki Source Registry, Incremental Sync & Managed Watcher
    p_src = sub.add_parser("source", help="Manage multi-wiki sync sources (local, github://, s3://; zero secrets persisted)")
    src_sub = p_src.add_subparsers(dest="source_cmd", required=True)
    p_sadd = src_sub.add_parser("add", help="Register a local, GitHub, or S3 wiki source in ~/.mories/lite/sources.json")
    p_sadd.add_argument("source_id", help="Lowercase source slug (e.g. rd-wiki, eng-docs)")
    p_sadd.add_argument("uri", help="Local path, github://<owner>/<repo>[@<ref>][/<subpath>], or s3://<bucket>[/<prefix>]")
    p_sadd.add_argument("--project", dest="cmd_project", default="", help="Target project slug (default: personal or bound project)")
    p_sadd.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_sadd.add_argument("--profile", choices=("obsidian", "llm-wiki", "rd", "claude-md"), default="obsidian")
    p_sadd.add_argument("--default-kind", choices=("fact", "decision", "experience"), default="fact")
    p_sadd.add_argument("--interval", type=int, default=300, help="Polling interval in seconds for watch mode (default: 300)")
    p_sadd.add_argument("--endpoint", default="", help="Custom HTTPS endpoint (GHES, MinIO, Cloudflare R2, NCP, etc.)")
    p_sadd.add_argument("--region", default="", help="S3 region (default: us-east-1; e.g. auto for R2, kr-standard for NCP)")
    p_sadd.add_argument("--path-style", action="store_true", help="Force S3 path-style addressing (auto-enabled for custom --endpoint)")
    p_sadd.add_argument("--ca-bundle", default="", help="Custom PEM CA bundle for corporate TLS endpoints")
    p_sadd.add_argument("--allow-private-endpoint", action="store_true", help="Permit RFC1918/ULA/loopback endpoint (IMDS still permanently blocked)")
    p_sadd.add_argument("--auth-env", default="", help="Environment variable name holding Read-Only GitHub PAT (e.g. GITHUB_TOKEN)")
    p_sadd.add_argument("--token-file", default="", help="Path to 0600 file holding Read-Only GitHub PAT")
    p_sadd.add_argument("--env-prefix", default="", help="Env var prefix for S3 keys (default: AWS_; e.g. TEAM_S3_)")
    p_sadd.add_argument("--creds-file", default="", help="Path to 0600 INI or KEY=VALUE file holding Read-Only S3 keys")
    p_sadd.add_argument("--creds-profile", default="", help="INI section name inside --creds-file (default: default)")
    p_sadd.add_argument("--auto-audit", action="store_true", help="Run 0-LLM conflict audit automatically after syncing changes")
    p_sadd.add_argument("--overwrite", action="store_true", help="Overwrite an existing source registration with the same source_id")

    p_slist = src_sub.add_parser("list", help="List registered wiki sync sources (sanitized, zero secrets)")
    p_slist.add_argument("--project", dest="cmd_project", default="", help="Optional project slug filter")
    p_sshow = src_sub.add_parser("show", help="Show configuration and last sync status for one wiki source")
    p_sshow.add_argument("source_id", help="Registered source slug")
    p_srm = src_sub.add_parser("remove", help="Remove a wiki source from sources.json (non-destructive by default)")
    p_srm.add_argument("source_id", help="Registered source slug")
    p_srm.add_argument("--revoke-items", action="store_true", help="Also revoke all active DB items synced from this source")

    p_sync = sub.add_parser("sync", help="Run 0-LLM incremental wiki sync (add/modify->SUPERSEDES/delete->revoke)")
    p_sync.add_argument("source_id", nargs="?", default="", help="Source slug to sync (or omit with --all)")
    p_sync.add_argument("--all", dest="sync_all", action="store_true", help="Sync all enabled sources")
    p_sync.add_argument("--project", dest="cmd_project", default="", help="Filter --all to a specific project slug")
    p_sync.add_argument("--dry-run", action="store_true", help="Preview additions/modifications/renames/deletions without writing")
    p_sync.add_argument("--force-rehash", action="store_true", help="Re-fetch and re-hash files even if ETag/mtime matches")
    p_sync.add_argument("--audit", action="store_true", help="Run 0-LLM conflict audit after syncing changes")

    p_watch = sub.add_parser("watch", help="Zombie-free zero-write background wiki sync watcher (run|start|status|stop)")
    p_watch.add_argument("watch_action", nargs="?", choices=("run", "start", "status", "stop"), default="run")
    p_watch.add_argument("--source", dest="watch_sources", action="append", default=[], help="Restrict watcher to specific source_id(s)")
    p_watch.add_argument("--interval", type=int, default=30, help="Base polling interval in seconds (default: 30)")
    p_watch.add_argument("--debounce", type=float, default=5.0, help="Local file stability debounce in seconds (default: 5.0)")
    p_watch.add_argument("--once", action="store_true", help="Run exactly one watch poll cycle and exit (for run mode)")

    p_pre = sub.add_parser("pre-compact", help="Emit deterministic PreCompact checkpoint reminder & 0-LLM conflict count")
    p_pre.add_argument("--project", dest="cmd_project", default="", help="Project slug override")
    p_pre.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_pre.add_argument("--agent-id", default="", help="Optional viewer agent_id scope (defaults to MORIES_LITE_AGENT_ID)")
    p_pre.add_argument("--json", dest="as_json", action="store_true", help="Output structured JSON")

    p_setup = sub.add_parser("setup", help="Print copy-pasteable MCP + lifecycle hook config (never clobbers user files)")
    p_setup.add_argument("client", choices=("claude-code", "cursor", "codex", "hermes"), help="Target agent client")
    p_setup.add_argument("--project", dest="cmd_project", default="", help="Optional project slug to pin in config")

    # In-DB Maintenance & Single-User Promotion
    p_comp = sub.add_parser("compact", help="Run In-DB SQLite WAL truncate, VACUUM, and FTS5 optimize (preserves all lineage)")
    p_comp.add_argument("--project", dest="cmd_project", default="", help="Project slug override")
    p_comp.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_comp.add_argument("--prune-acked-inbox", action="store_true", help="Delete already-acked rows from lite_agent_inbox")
    p_comp.add_argument("--prune-closed-sessions", action="store_true", help="Delete already-closed rows from lite_sessions")
    p_comp.add_argument("--purge-ephemeral", action="store_true", help="Purge all live ephemeral captures and passive tool events in the sidecar DB")

    p_prom = sub.add_parser("promote", help="Idempotently copy one active fact/decision from a project DB to personal.db")
    p_prom.add_argument("item_id", help="Active item_id in the source project DB")
    p_prom.add_argument("--from-project", required=True, help="Source project slug")
    p_prom.add_argument("--namespace", default="default", help="Source namespace (default: default)")
    p_prom.add_argument("--allow-private", action="store_true", help="Explicitly permit promoting non-shared visibility items")

    # 0-Token Pull Hooks CLI (separate SQLite bus: mories_event_hooks.sqlite3)
    p_hook = sub.add_parser("hook", help="Manage 0-token HMAC-verified pull hooks on separate mories_event_hooks.sqlite3")
    p_hook.add_argument("--hooks-db", default="", help="Explicit hooks SQLite path")
    hook_sub = p_hook.add_subparsers(dest="hook_cmd", required=True)
    p_hreg = hook_sub.add_parser("register", help="Register a pull-only 0-token watch hook")
    p_hreg.add_argument("--owner", default="local-user", help="Owner scope (default: local-user)")
    p_hreg.add_argument("--project", dest="hook_project", default="personal", help="Project scope (default: personal)")
    p_hreg.add_argument("--name", required=True, help="Hook name")
    p_hreg.add_argument("--event-types", default="agent_handoff", help="Comma-separated event types")
    p_hreg.add_argument("--target-agent", default="", help="Optional target agent filter")

    p_hlist = hook_sub.add_parser("list", help="List registered 0-token hooks")
    p_hlist.add_argument("--owner", default="local-user")
    p_hlist.add_argument("--project", dest="hook_project", default="personal")

    p_hdel = hook_sub.add_parser("delete", help="Delete a registered hook")
    p_hdel.add_argument("hook_id")
    p_hdel.add_argument("--owner", default="local-user")
    p_hdel.add_argument("--project", dest="hook_project", default="personal")

    p_hemit = hook_sub.add_parser("emit", help="Emit a 0-PII signed event onto the pull hook bus")
    p_hemit.add_argument("--owner", default="local-user")
    p_hemit.add_argument("--project", dest="hook_project", default="personal")
    p_hemit.add_argument("--event-type", default="agent_handoff")
    p_hemit.add_argument("--from-agent", required=True)
    p_hemit.add_argument("--to-agent", required=True)
    p_hemit.add_argument("--topic", default="handoff")
    p_hemit.add_argument("--item-ids", default="", help="Comma-separated item IDs")

    p_hpoll = hook_sub.add_parser("poll", help="Poll verified events with SQL consumer filter pushdown")
    p_hpoll.add_argument("hook_id")
    p_hpoll.add_argument("--owner", default="local-user")
    p_hpoll.add_argument("--project", dest="hook_project", default="personal")
    p_hpoll.add_argument("--after-seq", type=int, default=0)
    p_hpoll.add_argument("--to-agent", default="")
    p_hpoll.add_argument("--from-agent", default="")
    p_hpoll.add_argument("--limit", type=int, default=20)

    p_hwait = hook_sub.add_parser("wait", help="Run 0-token blocking waiter until a matching event arrives")
    p_hwait.add_argument("waiter_args", nargs=argparse.REMAINDER, help="Arguments forwarded to mories-hook-waiter")

    p_hack = hook_sub.add_parser("ack", help="Atomically acknowledge cursor seq via flock-guarded manual-ack")
    p_hack.add_argument("--cursor-file", required=True)
    p_hack.add_argument("--seq", type=int, required=True)

    # Audit, Wiki, Calibrate, Backup/Migrate, Serve
    p_audit = sub.add_parser("audit", help="Run 0-LLM deterministic (or opt-in --nli) conflict audit")
    p_audit.add_argument("--project", dest="cmd_project", default="", help="Project slug override")
    p_audit.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_audit.add_argument("--auto-link", action="store_true", help="Non-destructively add CONTRADICTS edges for detected conflicts")
    p_audit.add_argument("--include-experience", action="store_true", help="Also scan chronological experience logs")
    p_audit.add_argument("--nli", action="store_true", help="Opt-in local offline 3-class NLI semantic contradiction check")
    p_audit.add_argument("--nli-model", default="MoritzLaurer/DeBERTa-v3-base-mnli-fever-anli", help="Local HF NLI model")
    p_audit.add_argument(
        "--max-items",
        type=int,
        default=DEFAULT_MAX_AUDIT_ITEMS,
        help=f"Max active items to scan (default: {DEFAULT_MAX_AUDIT_ITEMS}; 0 = unlimited)",
    )
    p_audit.add_argument(
        "--max-pairs",
        type=int,
        default=DEFAULT_MAX_AUDIT_PAIRS,
        help=f"Max candidate pairs to evaluate (default: {DEFAULT_MAX_AUDIT_PAIRS}; 0 = unlimited)",
    )

    p_wiki = sub.add_parser("wiki-export", help="Render SQLite WAL memory into a Markdown Wiki View folder")
    p_wiki.add_argument("--project", dest="cmd_project", default="", help="Project slug override")
    p_wiki.add_argument("--out", required=True, help="Output directory for generated Markdown wiki files")
    p_wiki.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_wiki.add_argument("--include-superseded", action="store_true", help="Also emit SUPERSEDED_HISTORY.md")
    p_wiki.add_argument("--allow-plaintext-export", action="store_true", help="Permit decrypted export from crypto DB")

    p_cal = sub.add_parser("calibrate", help="Calibrate Split-Conformal thresholds from domain negative pairs JSONL")
    p_cal.add_argument("--negatives", required=True, help="JSONL file with {evidence, claim} or {premise, hypothesis} negative pairs")
    p_cal.add_argument("--out", required=True, help="Output calibration JSON path (load via MORIES_LITE_CALIBRATION_FILE)")
    p_cal.add_argument("--model", default=DEFAULT_CONFORMAL_MODEL, help="Local HF verifier/NLI model name")
    p_cal.add_argument("--alphas", default="0.01,0.05", help="Comma-separated risk levels (default: 0.01,0.05)")
    p_cal.add_argument("--pair-order", choices=("auto", "premise_hypothesis", "query_passage"), default="auto")

    p_exp = sub.add_parser("export", help="Export namespace to a SHA-256-sealed JSON bundle")
    p_exp.add_argument("--project", dest="cmd_project", default="", help="Project slug override")
    p_exp.add_argument("--out", required=True, help="Output bundle JSON file path")
    p_exp.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_exp.add_argument("--include-revoked", action="store_true", help="Include revoked items in export bundle")
    p_exp.add_argument("--allow-plaintext-export", action="store_true", help="Permit decrypted export from crypto DB")

    p_imp = sub.add_parser("import", help="Idempotently import a SHA-256-sealed JSON bundle (knowledge pack) into Mories Lite")
    p_imp.add_argument("--project", dest="cmd_project", default="", help="Project slug override")
    p_imp.add_argument("--in", dest="in_path", required=True, help="Input bundle JSON file path")
    p_imp.add_argument("--namespace", default="", help="Optional target namespace override")
    p_imp.add_argument("--source-pack", default="", help="Optional provenance pack tag (e.g. company-rd, alice-battery)")
    p_imp.add_argument("--audit", action="store_true", help="Run post-import 0-LLM conflict audit against local knowledge")
    p_imp.add_argument("--dry-run", action="store_true", help="Verify bundle and print import plan without writing")

    p_mdb = sub.add_parser("merge-db", help="Safely merge another Mories Lite `.db` file (read-only) as a tagged knowledge pack")
    p_mdb.add_argument("--from", dest="source_db", required=True, help="Source Mories Lite `.db` file path (opened strictly read-only)")
    p_mdb.add_argument("--project", dest="cmd_project", default="", help="Target project slug override")
    p_mdb.add_argument("--source-namespace", default="default", help="Source namespace (default: default)")
    p_mdb.add_argument("--namespace", default="", help="Target namespace override (default: same as source)")
    p_mdb.add_argument("--source-pack", default="", help="Pack provenance tag (defaults to source filename stem)")
    p_mdb.add_argument("--no-working-states", action="store_true", help="Skip importing working_state checkpoints")
    p_mdb.add_argument("--no-audit", action="store_true", help="Skip post-merge 0-LLM conflict audit")
    p_mdb.add_argument("--dry-run", action="store_true", help="Plan merge without writing")

    # Shareable Knowledge Pack Standard (`mories.knowledge_pack.v1`)
    p_pack = sub.add_parser("pack", help="Create, verify, install, or list shareable Mories Lite Knowledge Packs (GitHub/HTTPS or local)")
    pack_sub = p_pack.add_subparsers(dest="pack_cmd", required=True)

    p_pk_create = pack_sub.add_parser("create", help="Build a clean shareable knowledge pack folder (manifest.json + pack.db or pack.bundle.json)")
    p_pk_create.add_argument("--out", required=True, help="Output directory for the knowledge pack")
    p_pk_create.add_argument("--name", dest="pack_name", required=True, help="Pack slug (lowercase [a-z0-9][a-z0-9._-]{0,47})")
    p_pk_create.add_argument("--project", dest="cmd_project", default="", help="Source project slug override")
    p_pk_create.add_argument("--db-path", dest="cmd_db_path", default="", help="Explicit SQLite DB path override")
    p_pk_create.add_argument("--home", dest="cmd_home", default="", help="Mories Lite home directory override")
    p_pk_create.add_argument("--namespace", default="default", help="Source namespace (default: default)")
    p_pk_create.add_argument("--format", dest="pack_format", choices=("sqlite", "json_bundle"), default="sqlite", help="Pack artifact format (default: sqlite)")
    p_pk_create.add_argument("--version", dest="pack_version", default="1.0.0", help="Pack version (default: 1.0.0)")
    p_pk_create.add_argument("--title", default="", help="Human-readable pack title")
    p_pk_create.add_argument("--description", default="", help="Short pack description")
    p_pk_create.add_argument("--author", default="", help="Pack author or team")
    p_pk_create.add_argument("--license", dest="pack_license", default="Apache-2.0", help="SPDX license identifier")
    p_pk_create.add_argument("--homepage", default="", help="Optional https:// homepage or repo URL")
    p_pk_create.add_argument("--tags", default="", help="Comma-separated pack tags")
    p_pk_create.add_argument("--include-experience", action="store_true", help="Opt-in: include project experience/run logs (excluded by default)")
    p_pk_create.add_argument("--include-working-states", action="store_true", help="Opt-in: include working_state checkpoints (excluded by default)")
    p_pk_create.add_argument("--exclude-superseded", action="store_true", help="Exclude superseded legacy versions (export latest active truth only)")
    p_pk_create.add_argument("--exclude-external-packs", action="store_true", help="Exclude previously imported external packs (export original knowledge only)")
    p_pk_create.add_argument("--doc-types", default="", help="Optional comma-separated doc_type filter (e.g. paper,patent,decision)")
    p_pk_create.add_argument("--include-tags", default="", help="Optional comma-separated item tag filter (export matching items only)")
    p_pk_create.add_argument("--include-ids", default="", help="Optional comma-separated item_ids to cherry-pick (e.g. selected from dashboard UI)")
    p_pk_create.add_argument("--access-mode", choices=("read_only", "read_write"), default="read_write", help="Provider access policy for installed standalone pack DBs (default: read_write)")
    p_pk_create.add_argument("--read-only", action="store_true", help="Shorthand for --access-mode read_only (recommended for reference/SOP packs)")
    p_pk_create.add_argument("--encrypt", action="store_true", help="Encrypt pack artifact (`pack.db.enc`) via AES-256-GCM (requires `mories-lite[crypto]`)")
    p_pk_create.add_argument("--key-file", default="", help="Path to 0600 access keyfile (generated by `pack keygen`) or passphrase file")
    p_pk_create.add_argument("--force", action="store_true", help="Allow re-exporting from a read-only shared pack DB")
    p_pk_create.add_argument("--no-readme", action="store_true", help="Skip generating default README.md stub")
    p_pk_create.add_argument("--allow-plaintext-export", action="store_true", help="Permit decrypted export from crypto DB")

    p_pk_keygen = pack_sub.add_parser("keygen", help="Generate a 256-bit random access keyfile (0600) for encrypted Knowledge Packs")
    p_pk_keygen.add_argument("--out", required=True, help="Output keyfile path (store OUTSIDE the shareable pack folder)")
    p_pk_keygen.add_argument("--overwrite", action="store_true", help="Overwrite an existing keyfile")

    p_pk_verify = pack_sub.add_parser("verify", help="Verify manifest.json + SHA-256 + schema of a local or HTTPS/GitHub pack (read-only)")
    p_pk_verify.add_argument("source", help="Local pack dir/manifest/.db/.json OR https:// GitHub/pack URL")
    p_pk_verify.add_argument("--home", dest="cmd_home", default="", help="Optional Mories Lite home directory")
    p_pk_verify.add_argument("--sha256", dest="expected_sha256", default="", help="Optional (or required for raw remote .db) 64-hex SHA-256 pin")
    p_pk_verify.add_argument("--key-file", default="", help="Optional access keyfile to also verify decrypted inner DB schema")
    p_pk_verify.add_argument("--allow-raw-db", action="store_true", help="Permit verifying a bare local/remote .db without manifest.json or pack_kind='knowledge_pack'")
    p_pk_verify.add_argument("--ca-bundle", default="", help="Optional PEM CA bundle for enterprise HTTPS")

    p_pk_install = pack_sub.add_parser("install", help="Verify and install a local or HTTPS/GitHub knowledge pack into Mories Lite")
    p_pk_install.add_argument("source", help="Local pack dir/manifest/.db/.json OR https:// GitHub/pack URL")
    p_pk_install.add_argument("--project", dest="cmd_project", default="", help="Target project slug override")
    p_pk_install.add_argument(
        "--as-project",
        dest="as_project",
        default="",
        help="Verify and dynamically install into a dedicated new isolated project DB (`projects/<slug>.db`)",
    )
    p_pk_install.add_argument("--db-path", dest="cmd_db_path", default="", help="Explicit SQLite DB path override")
    p_pk_install.add_argument("--home", dest="cmd_home", default="", help="Mories Lite home directory override")
    p_pk_install.add_argument("--namespace", default="", help="Optional target namespace override")
    p_pk_install.add_argument("--pack-name", default="", help="Optional override for pack provenance tag")
    p_pk_install.add_argument("--sha256", dest="expected_sha256", default="", help="Optional (or required for raw remote .db) 64-hex SHA-256 pin")
    p_pk_install.add_argument("--key-file", default="", help="Access keyfile for encrypted Knowledge Packs (`pack.db.enc`)")
    p_pk_install.add_argument("--allow-raw-db", action="store_true", help="Permit installing a bare .db without manifest.json or pack_kind='knowledge_pack'")
    p_pk_install.add_argument("--allow-merge", action="store_true", help="Permit merging a read_only pack into an existing writable DB")
    p_pk_install.add_argument(
        "--upgrade",
        action="store_true",
        help="Bi-temporally upgrade an existing pack DB in place (unchanged=keep, changed=SUPERSEDES, removed=revoke + auto rollback backup)",
    )
    p_pk_install.add_argument("--force", action="store_true", help="Force --upgrade even when artifact SHA-256 matches the latest installed revision")
    p_pk_install.add_argument(
        "--max-backups",
        type=int,
        default=DEFAULT_MAX_PACK_BACKUPS,
        help=f"Max pre-upgrade SQLite rollback backups to keep per project under backups/ (default: {DEFAULT_MAX_PACK_BACKUPS})",
    )
    p_pk_install.add_argument("--no-working-states", action="store_true", help="Skip importing working_state checkpoints")
    p_pk_install.add_argument("--no-audit", action="store_true", help="Skip post-install 0-LLM conflict audit")
    p_pk_install.add_argument("--dry-run", action="store_true", help="Verify and preview install plan without writing")
    p_pk_install.add_argument("--ca-bundle", default="", help="Optional PEM CA bundle for enterprise HTTPS")

    p_pk_list = pack_sub.add_parser("list", help="List installed external knowledge packs in this Mories Lite database")
    p_pk_list.add_argument("--project", dest="cmd_project", default="", help="Target project slug override")
    p_pk_list.add_argument("--db-path", dest="cmd_db_path", default="", help="Explicit SQLite DB path override")
    p_pk_list.add_argument("--home", dest="cmd_home", default="", help="Mories Lite home directory override")
    p_pk_list.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_pk_list.add_argument("--allow-plaintext-list", action="store_true", help="Permit listing decrypted pack names from crypto DB")

    p_pk_hist = pack_sub.add_parser("history", help="Show pack install/upgrade revision history and rollback backups for a project DB")
    p_pk_hist.add_argument("--project", dest="cmd_project", default="", help="Target project slug override")
    p_pk_hist.add_argument("--db-path", dest="cmd_db_path", default="", help="Explicit SQLite DB path override")
    p_pk_hist.add_argument("--home", dest="cmd_home", default="", help="Mories Lite home directory override")
    p_pk_hist.add_argument("--pack-name", default="", help="Optional pack slug filter")

    p_ui = sub.add_parser("ui", help="Launch or manage loopback-only read-only local memory dashboard (`ui [run|start|status|stop]`)")
    p_ui.add_argument("ui_action", nargs="?", choices=("run", "start", "status", "stop"), default="run", help="Lifecycle action (default: run foreground)")
    p_ui.add_argument("--project", dest="cmd_project", default="", help="Initial project slug (default: personal/bound)")
    p_ui.add_argument("--host", default="127.0.0.1", help="Loopback host only (127.0.0.1, localhost, ::1)")
    p_ui.add_argument("--port", type=int, default=18480, help="Local TCP port (default: 18480; 0 = ephemeral)")
    p_ui.add_argument("--open", dest="open_browser", action="store_true", help="Open the local dashboard URL in default browser")
    p_ui.add_argument("--allow-plaintext-ui", action="store_true", help="Explicitly permit viewing an encrypted DB locally")
    p_ui.add_argument("--idle-timeout", type=float, default=0.0, help="Optional auto-shutdown idle timeout in seconds (0 = disabled)")
    p_ui.add_argument("--write-state", action="store_true", help=argparse.SUPPRESS)

    # 0-LLM Migration Pipeline & Offline Graph Interop (v0.7.0)
    p_mi = sub.add_parser("mail-ingest", help="0-LLM privacy-first email graph ingest (JSONL stdin pipe, .eml, .mbox, or Maildir)")
    p_mi.add_argument("--project", dest="cmd_project", default="", help="Target project slug (recommend dedicated --crypto DB)")
    p_mi.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_mi_src = p_mi.add_mutually_exclusive_group(required=True)
    p_mi_src.add_argument("--from-jsonl", default="", help="mories.mail_message.v1 JSONL path or '-' for stdin pipe (0 temp files)")
    p_mi_src.add_argument("--from-eml", default="", help="Single .eml file or directory of .eml files")
    p_mi_src.add_argument("--from-mbox", default="", help="Standard .mbox archive file")
    p_mi_src.add_argument("--from-maildir", default="", help="Local Maildir directory")
    p_mi.add_argument("--me", default="", help="Comma-separated user email addresses (for To/Cc/Bcc relevance)")
    p_mi.add_argument("--internal-domain", default="", help="Comma-separated internal/work email domains (for Scope & trust_tier)")
    p_mi.add_argument("--personal-email", default="", help="Comma-separated personal email addresses")
    p_mi.add_argument("--min-relevance", type=float, default=0.25, help="Minimum relevance score R in [0,1] (default: 0.25)")
    p_mi.add_argument("--include-promos", action="store_true", help="Include promo/newsletter emails (quarantined by default)")
    p_mi.add_argument("--trusted-authserv-id", default="", help="Optional trusted local MTA authserv-id for RFC 822 Authentication-Results verification")
    p_mi.add_argument("--allow-plaintext-mail", action="store_true", help="Explicitly permit ingesting emails into a non-encrypted SQLite DB")
    p_mi.add_argument("--dry-run", action="store_true", help="Classify, thread, and preview graph without writing")

    p_md = sub.add_parser("mail-digest", help="0-LLM local digest of ingested emails (requests, notices, invites, references)")
    p_md.add_argument("--project", dest="cmd_project", default="", help="Target project slug")
    p_md.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_md.add_argument("--scope", choices=("work_internal", "work_external", "personal"), default=None)
    p_md.add_argument("--intent", choices=("notice", "request", "reference", "promo", "invite"), default=None)
    p_md.add_argument("--min-relevance", type=float, default=0.0)
    p_md.add_argument("--limit", type=int, default=25)
    p_md.add_argument("--allow-plaintext-stdout", action="store_true", help="Explicitly permit decrypted digest stdout from crypto DB")

    p_iw = sub.add_parser("import-wiki", help="Idempotently migrate an Obsidian / LLM-Wiki / CLAUDE.md folder or file into Mories Lite (0-LLM)")
    p_iw.add_argument("--dir", dest="source_path", required=True, help="Source Markdown directory or single file")
    p_iw.add_argument("--project", dest="cmd_project", default="", help="Project slug override")
    p_iw.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_iw.add_argument("--profile", choices=("obsidian", "llm-wiki", "rd", "claude-md"), default="obsidian")
    p_iw.add_argument("--default-kind", choices=("fact", "decision", "experience"), default="fact")
    p_iw.add_argument("--dry-run", action="store_true", help="Scan & plan migration without writing to SQLite")
    p_iw.add_argument(
        "--dedup-mode",
        choices=("content", "warn", "path"),
        default="content",
        help="Duplicate handling across roots: content (skip identical content, default), warn, or path",
    )
    p_iw.add_argument("--no-audit", action="store_true", help="Skip post-import 0-LLM conflict audit")
    p_iw.add_argument("--max-items", type=int, default=DEFAULT_MAX_AUDIT_ITEMS, help="Audit max items (0 = unlimited)")
    p_iw.add_argument("--max-pairs", type=int, default=DEFAULT_MAX_AUDIT_PAIRS, help="Audit max pairs (0 = unlimited)")
    p_iw.add_argument("--no-auto-link-related", action="store_true", help="Disable 0-LLM auto RELATED_TO linking by shared identifiers/rare tags")
    p_iw.add_argument("--auto-link", action="store_true", help="Link CONTRADICTS edges for conflicts detected during post-import audit")
    p_iw.add_argument("--nli", action="store_true", help="Opt-in local offline DeBERTa-v3 semantic conflict audit")

    p_ig = sub.add_parser("import-graph", help="Idempotently import an offline Neo4j/Graphiti JSON or GraphML dump (zero runtime drivers)")
    p_ig.add_argument("--in", dest="in_path", required=True, help="Input JSON, APOC JSONL, or GraphML file")
    p_ig.add_argument("--project", dest="cmd_project", default="", help="Project slug override")
    p_ig.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_ig.add_argument("--default-kind", choices=("fact", "decision", "experience"), default="fact")
    p_ig.add_argument("--dry-run", action="store_true", help="Parse & plan import without writing")
    p_ig.add_argument("--no-audit", action="store_true", help="Skip post-import 0-LLM conflict audit")
    p_ig.add_argument("--auto-link", action="store_true", help="Link CONTRADICTS edges for detected conflicts")
    p_ig.add_argument("--auto-link-related", action="store_true", help="Opt-in auto RELATED_TO linking on graph imports")

    p_eg = sub.add_parser("export-graph", help="Export bi-temporal graph offline to Cypher (.cypher), GraphML, or JSON-LD (zero drivers)")
    p_eg.add_argument("--project", dest="cmd_project", default="", help="Project slug override")
    p_eg.add_argument("--format", dest="graph_format", choices=("cypher", "graphml", "jsonld"), default="cypher")
    p_eg.add_argument("--out", required=True, help="Output file path")
    p_eg.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_eg.add_argument("--active-only", action="store_true", help="Exclude superseded nodes from exported graph")
    p_eg.add_argument("--allow-plaintext-export", action="store_true", help="Permit decrypted export from crypto DB")

    p_pipe = sub.add_parser("pipeline", help="One-stop 0-LLM migration pipeline (import -> 0-LLM audit -> optional wiki & graph export)")
    p_pipe.add_argument("--from-wiki", default="", help="Source Obsidian / LLM-Wiki / CLAUDE.md path")
    p_pipe.add_argument("--profile", choices=("obsidian", "llm-wiki", "rd", "claude-md"), default="obsidian")
    p_pipe.add_argument("--from-graph", default="", help="Source offline Neo4j/GraphML dump file")
    p_pipe.add_argument("--project", dest="cmd_project", default="", help="Project slug override")
    p_pipe.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_pipe.add_argument("--default-kind", choices=("fact", "decision", "experience"), default="fact")
    p_pipe.add_argument("--dry-run", action="store_true", help="Plan pipeline without writing")
    p_pipe.add_argument(
        "--dedup-mode",
        choices=("content", "warn", "path"),
        default="content",
        help="Duplicate handling across roots: content (skip identical content, default), warn, or path",
    )
    p_pipe.add_argument("--auto-link", action="store_true", help="Link CONTRADICTS edges on detected conflicts")
    p_pipe.add_argument("--no-auto-link-related", action="store_true", help="Disable 0-LLM auto RELATED_TO linking by shared identifiers/rare tags")
    p_pipe.add_argument("--no-audit", action="store_true", help="Skip post-import 0-LLM conflict audit")
    p_pipe.add_argument("--max-items", type=int, default=DEFAULT_MAX_AUDIT_ITEMS, help="Audit max items (0 = unlimited)")
    p_pipe.add_argument("--max-pairs", type=int, default=DEFAULT_MAX_AUDIT_PAIRS, help="Audit max pairs (0 = unlimited)")
    p_pipe.add_argument("--wiki-out", default="", help="Optional clean Markdown Wiki View output directory")
    p_pipe.add_argument("--graph-out", default="", help="Optional offline graph output file (.cypher/.graphml/.jsonld)")
    p_pipe.add_argument("--graph-format", choices=("cypher", "graphml", "jsonld"), default="cypher")
    p_pipe.add_argument("--allow-plaintext-export", action="store_true", help="Permit decrypted outbound exports from crypto DB")

    p_mig = sub.add_parser("migrate", help="Idempotently migrate a Lite JSON bundle or project DB to a Mories Full server")
    p_mig.add_argument("--in", dest="in_path", default="", help="Input bundle JSON file path")
    p_mig.add_argument("--from-project", default="", help="Directly export & migrate a local project DB slug (1-command)")
    p_mig.add_argument("--namespace", default="default", help="Source namespace when using --from-project")
    p_mig.add_argument("--allow-plaintext-export", action="store_true", help="Permit decrypted export from encrypted project DB")
    p_mig.add_argument("--to-full", required=True, help="Target Mories Full base URL (HTTPS required for non-loopback)")
    p_mig.add_argument("--project", dest="full_project", default="personal", help="Target Mories Full project (default: personal)")
    p_mig.add_argument("--dry-run", action="store_true", help="Verify bundle and print migration plan without network writes")
    p_mig.add_argument("--allow-insecure-http", action="store_true", help="Explicitly allow HTTP for non-loopback host")
    p_mig.add_argument("--ca-bundle", default="", help="Optional PEM CA bundle path for enterprise HTTPS")

    p_srv = sub.add_parser("serve", help="Run the 7-tool stdio FastMCP server (requires `pip install mories-lite[mcp]`)")
    p_srv.add_argument("--project", dest="cmd_project", default="", help="Optional project slug to pin")
    p_srv.add_argument("--with-ui", action="store_true", help="Also run embedded read-only loopback Web UI in a daemon thread (zero zombies)")
    p_srv.add_argument("--ui-host", default="127.0.0.1", help="Embedded UI loopback host (default: 127.0.0.1)")
    p_srv.add_argument("--ui-port", type=int, default=18480, help="Embedded UI starting TCP port (default: 18480, auto-fallback)")
    p_srv.add_argument("--allow-plaintext-ui", action="store_true", help="Explicitly permit viewing encrypted DB over embedded local UI")

    args = ap.parse_args(argv)
    eff_home = (getattr(args, "cmd_home", "") or args.home or "").strip()
    home_arg = Path(eff_home).expanduser() if eff_home else None
    eff_db_path = (getattr(args, "cmd_db_path", "") or args.db_path or "").strip()
    eff_project = (getattr(args, "cmd_project", "") or args.project or "").strip() or None

    # Commands that don't require opening a memory store directly
    if args.cmd == "projects":
        _emit_json(list_projects(home=home_arg))
        return 0

    if args.cmd == "ui":
        ui_act = str(args.ui_action or "run").strip().lower()
        if ui_act == "status":
            st_obj = _read_ui_state(home_arg)
            if not st_obj:
                _emit_json({"ok": True, "running": False})
                return 0
            h_val = str(st_obj.get("host") or "127.0.0.1")
            p_val = int(st_obj.get("port") or 0)
            pid_val = int(st_obj.get("pid") or -1)
            tok_val = str(st_obj.get("server_token") or "")
            health = _probe_ui_health(h_val, p_val, expected_token=tok_val, expected_pid=pid_val)
            if health is None:
                _remove_ui_state_if_token(home_arg, expected_token=tok_val)
                _emit_json({"ok": True, "running": False, "stale_cleaned": True})
                return 0
            url_h = f"[{h_val}]" if ":" in h_val else h_val
            _emit_json(
                {
                    "ok": True,
                    "running": True,
                    "pid": pid_val,
                    "host": h_val,
                    "port": p_val,
                    "url": f"http://{url_h}:{p_val}/",
                    "active_project": health.get("active_project"),
                    "uptime_sec": health.get("uptime_sec"),
                }
            )
            return 0
        if ui_act == "stop":
            st_obj = _read_ui_state(home_arg)
            if not st_obj:
                _emit_json({"ok": True, "stopped": False, "running": False})
                return 0
            h_val = str(st_obj.get("host") or "127.0.0.1")
            p_val = int(st_obj.get("port") or 0)
            pid_val = int(st_obj.get("pid") or -1)
            tok_val = str(st_obj.get("server_token") or "")
            health = _probe_ui_health(h_val, p_val, expected_token=tok_val, expected_pid=pid_val)
            if health is None:
                _remove_ui_state_if_token(home_arg, expected_token=tok_val)
                _emit_json({"ok": True, "stopped": False, "running": False, "stale_cleaned": True})
                return 0
            try:
                os.kill(pid_val, signal.SIGTERM)
            except ProcessLookupError:
                pass
            except PermissionError as exc:
                _emit_json({"ok": False, "stopped": False, "error": "permission_denied", "detail": str(exc)}, file=sys.stderr, indent=None)
                return 2
            stopped = False
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                if _probe_ui_health(h_val, p_val, expected_token=tok_val, expected_pid=pid_val) is None:
                    stopped = True
                    break
                time.sleep(0.05)
            if not stopped:
                _emit_json(
                    {"ok": False, "stopped": False, "error": "stop_timeout", "pid": pid_val, "port": p_val},
                    file=sys.stderr,
                    indent=None,
                )
                return 2
            _remove_ui_state_if_token(home_arg, expected_token=tok_val)
            _emit_json({"ok": True, "stopped": True, "pid": pid_val, "port": p_val})
            return 0
        if ui_act == "start":
            # Check if an already-verified daemon is alive (avoid duplicate servers)
            st_obj = _read_ui_state(home_arg)
            if st_obj:
                h_val = str(st_obj.get("host") or "127.0.0.1")
                p_val = int(st_obj.get("port") or 0)
                pid_val = int(st_obj.get("pid") or -1)
                tok_val = str(st_obj.get("server_token") or "")
                health = _probe_ui_health(h_val, p_val, expected_token=tok_val, expected_pid=pid_val)
                if health is not None:
                    url_h = f"[{h_val}]" if ":" in h_val else h_val
                    url = f"http://{url_h}:{p_val}/"
                    if args.open_browser:
                        import webbrowser

                        webbrowser.open(url)
                    _emit_json({"ok": True, "running": True, "already_running": True, "pid": pid_val, "port": p_val, "url": url})
                    return 0
                _remove_ui_state_if_token(home_arg, expected_token=tok_val)
            if str(args.host).strip().lower() not in ALLOWED_UI_HOSTS:
                _emit_json({"ok": False, "error": "invalid_host", "detail": "Non-loopback host refused"}, file=sys.stderr, indent=None)
                return 2
            # Fail-closed pre-check before spawning background process
            pinned_db = Path(args.db_path).expanduser() if args.db_path else None
            tok = secrets.token_hex(16)
            child_cmd = [sys.executable, "-m", "mories_lite.cli"]
            if home_arg is not None:
                child_cmd.extend(["--home", str(home_arg)])
            if pinned_db is not None:
                child_cmd.extend(["--db-path", str(pinned_db)])
            child_cmd.extend(["ui", "run", "--write-state", "--host", str(args.host), "--port", str(int(args.port))])
            if eff_project:
                child_cmd.extend(["--project", eff_project])
            if args.allow_plaintext_ui:
                child_cmd.append("--allow-plaintext-ui")
            if float(args.idle_timeout or 0.0) > 0.0:
                child_cmd.extend(["--idle-timeout", str(float(args.idle_timeout))])
            child_env = dict(os.environ)
            child_env["MORIES_LITE_UI_SERVER_TOKEN"] = tok
            popen_kwargs: dict[str, Any] = {
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
                "close_fds": True,
                "env": child_env,
            }
            if os.name == "nt":
                popen_kwargs["creationflags"] = (
                    getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                    | getattr(subprocess, "DETACHED_PROCESS", 0)
                )
            else:
                popen_kwargs["start_new_session"] = True
            proc = subprocess.Popen(child_cmd, **popen_kwargs)
            deadline = time.monotonic() + 5.0
            started_state: Optional[dict[str, Any]] = None
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                cur = _read_ui_state(home_arg)
                if cur and hmac.compare_digest(str(cur.get("server_token") or ""), tok) and int(cur.get("pid") or -1) == proc.pid:
                    h_live = str(cur.get("host") or args.host)
                    p_live = int(cur.get("port") or 0)
                    if _probe_ui_health(h_live, p_live, expected_token=tok, expected_pid=proc.pid) is not None:
                        started_state = cur
                        break
                time.sleep(0.05)
            if started_state is None:
                # Reap failed child cleanly (escalate to SIGKILL on timeout so zero zombies remain)
                if proc.poll() is None:
                    try:
                        proc.terminate()
                        proc.wait(timeout=1.5)
                    except subprocess.TimeoutExpired:
                        try:
                            proc.kill()
                            proc.wait(timeout=1.0)
                        except Exception:
                            pass
                    except Exception:
                        pass
                else:
                    try:
                        proc.wait(timeout=0.5)
                    except Exception:
                        pass
                _remove_ui_state_if_token(home_arg, expected_token=tok)
                _emit_json(
                    {"ok": False, "error": "ui_start_failed", "detail": "Background UI failed to start (check DB exists, port available, or --allow-plaintext-ui)"},
                    file=sys.stderr,
                    indent=None,
                )
                return 2
            h_live = str(started_state.get("host") or args.host)
            p_live = int(started_state.get("port") or 0)
            url_h = f"[{h_live}]" if ":" in h_live else h_live
            url = f"http://{url_h}:{p_live}/"
            if args.open_browser:
                import webbrowser

                webbrowser.open(url)
            _emit_json({"ok": True, "running": True, "already_running": False, "pid": proc.pid, "host": h_live, "port": p_live, "url": url})
            return 0

        # Foreground (`ui` or `ui run`)
        pinned_db = Path(args.db_path).expanduser() if args.db_path else None
        env_tok = os.environ.get("MORIES_LITE_UI_SERVER_TOKEN", "").strip() or None
        idle_sec = max(0.0, float(args.idle_timeout or 0.0))
        srv = create_ui_server(
            host=args.host,
            port=int(args.port),
            home=home_arg,
            project=eff_project,
            db_path=pinned_db,
            allow_plaintext_ui=bool(args.allow_plaintext_ui),
            server_token=env_tok,
            idle_timeout_seconds=idle_sec,
        )
        host_bound, port_bound = srv.server_address[:2]
        url_host = f"[{host_bound}]" if ":" in str(host_bound) else str(host_bound)
        url = f"http://{url_host}:{port_bound}/"
        write_state = bool(args.write_state or env_tok)
        stop_event = threading.Event()
        prev_term = None
        try:
            if write_state:
                _write_ui_state(
                    home_arg,
                    {
                        "schema_version": "mories.lite.ui_state.v1",
                        "pid": os.getpid(),
                        "host": str(host_bound),
                        "port": int(port_bound),
                        "server_token": srv._ui_token,
                    },
                )

            def _handle_signal(_signum: int, _frame: Any) -> None:
                if not stop_event.is_set():
                    stop_event.set()
                    threading.Thread(target=srv.shutdown, daemon=True).start()

            if threading.current_thread() is threading.main_thread():
                try:
                    prev_term = signal.signal(signal.SIGTERM, _handle_signal)
                except Exception:
                    prev_term = None

            if idle_sec > 0.0:
                def _idle_watchdog() -> None:
                    while not stop_event.wait(timeout=min(1.0, max(0.05, idle_sec / 4.0))):
                        if (time.monotonic() - srv._ui_last_activity) >= idle_sec:
                            stop_event.set()
                            srv.shutdown()
                            return

                threading.Thread(target=_idle_watchdog, name="mories-lite-ui-idle", daemon=True).start()

            _safe_print_text(f"Mories Lite Local Dashboard (read-only) listening at {url} (Ctrl-C to stop)", flush=True)
            if args.open_browser:
                import webbrowser

                webbrowser.open(url)
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            stop_event.set()
            srv.server_close()
            if write_state:
                _remove_ui_state_if_token(home_arg, expected_token=srv._ui_token)
            if prev_term is not None:
                try:
                    signal.signal(signal.SIGTERM, prev_term)
                except Exception:
                    pass
        return 0

    if args.cmd == "kek-init":
        try:
            res = generate_kek_file(args.out, overwrite=bool(args.overwrite))
            _emit_json(res)
            return 0
        except (PersonalLiteError, PersonalLiteValidationError, ValueError) as exc:
            _emit_json({"ok": False, "error": "kek_init_failed", "detail": str(exc)}, file=sys.stderr, indent=None)
            return 2

    if args.cmd == "project":
        if args.proj_cmd == "init":
            bind_dir = Path.cwd() if args.bind_cwd else None
            res = init_project(
                args.slug,
                home=home_arg,
                bind_dir=bind_dir,
                crypto_enabled=bool(args.crypto),
                kek_file=(args.kek_file or None),
                require_kek=bool(args.require_kek),
            )
            _emit_json(res)
            return 0
        if args.proj_cmd == "bind":
            res = bind_directory(args.bind_dir, args.slug, home=home_arg)
            _emit_json(res)
            return 0
        if args.proj_cmd == "unbind":
            res = unbind_directory(args.bind_dir, home=home_arg)
            _emit_json(res)
            return 0
        if args.proj_cmd in ("lock", "unlock"):
            try:
                res = set_project_read_only(args.slug, args.proj_cmd == "lock", home=home_arg)
                _emit_json(res)
                return 0
            except (PersonalLiteError, ValueError) as exc:
                _emit_json({"ok": False, "error": str(exc)}, file=sys.stderr, indent=None)
                return 2

    if args.cmd == "setup":
        res = render_setup_snippet(args.client, project=eff_project)
        _emit_json(res)
        return 0

    if args.cmd == "pack" and args.pack_cmd == "keygen":
        try:
            res = generate_pack_keyfile(args.out, overwrite=bool(args.overwrite))
            _emit_json(res)
            return 0
        except (PackCryptoError, PackSecurityError, PersonalLiteValidationError, ValueError, OSError) as exc:
            _emit_json({"ok": False, "error": str(exc)}, file=sys.stderr, indent=None)
            return 2

    if args.cmd == "pack" and args.pack_cmd == "verify":
        try:
            res = verify_knowledge_pack(
                args.source,
                expected_sha256=args.expected_sha256,
                ca_bundle=args.ca_bundle,
                key_file=(args.key_file or None),
                allow_raw_db=bool(args.allow_raw_db),
            )
            _emit_json(res)
            return 0
        except (PackCryptoError, PackSecurityError, PersonalLiteValidationError, ValueError, FileNotFoundError, ssl.SSLError, OSError) as exc:
            _emit_json({"ok": False, "error": str(exc)}, file=sys.stderr, indent=None)
            return 2

    if args.cmd == "source":
        try:
            if args.source_cmd == "add":
                if eff_project:
                    target_proj = validate_project_slug(eff_project, allow_personal=True)
                    target_db = project_db_path(target_proj, home=home_arg)
                else:
                    target_db, target_proj, _res_src = resolve_db_path(project=None, home=home_arg)
                    if target_proj == "custom":
                        raise PersonalLiteValidationError(
                            "Cannot bind a wiki source to an unnamed MORIES_LITE_DB_PATH; pass --project <slug>"
                        )
                from .sync import _peek_db_sync_state_readonly
                pk_ro = _peek_db_sync_state_readonly(target_db, source_id="__check__")
                if pk_ro.get("read_only"):
                    raise PersonalLiteValidationError(
                        f"Target project {target_proj!r} is read-only; unlock it or choose a writable --project"
                    )
                res = register_source(
                    args.source_id,
                    args.uri,
                    project=target_proj,
                    namespace=args.namespace,
                    profile=args.profile,
                    default_kind=args.default_kind,
                    interval_sec=args.interval,
                    auto_audit=bool(args.auto_audit),
                    endpoint=args.endpoint,
                    region=args.region,
                    path_style=bool(args.path_style),
                    ca_bundle=args.ca_bundle,
                    allow_private_endpoint=bool(args.allow_private_endpoint),
                    auth_env=args.auth_env,
                    token_file=args.token_file,
                    env_prefix=args.env_prefix,
                    creds_file=args.creds_file,
                    creds_profile=args.creds_profile,
                    overwrite=bool(args.overwrite),
                    home=home_arg,
                )
                _emit_json(res)
                return 0
            if args.source_cmd == "list":
                proj_filter = eff_project or None
                srcs = load_sources(home=home_arg, project=proj_filter)
                items_out: List[dict[str, Any]] = []
                for sid, cfg in sorted(srcs.items()):
                    entry = sanitize_source_for_ui(cfg)
                    entry["has_auth"] = any(bool(v) for v in (cfg.get("auth") or {}).values())
                    items_out.append(entry)
                _emit_json({"ok": True, "count": len(items_out), "sources": items_out})
                return 0
            if args.source_cmd == "show":
                sid = validate_source_id(args.source_id)
                srcs = load_sources(home=home_arg)
                if sid not in srcs:
                    _emit_json({"ok": False, "error": "not_found", "source_id": sid}, file=sys.stderr, indent=None)
                    return 2
                cfg = dict(srcs[sid])
                # Show non-secret auth ref names (never resolved secret values)
                out_show: dict[str, Any] = {"ok": True, "source": cfg}
                p_db = project_db_path(str(cfg.get("project") or "personal"), home=home_arg)
                if p_db.is_file():
                    from .sync import _peek_db_sync_state_readonly
                    pk = _peek_db_sync_state_readonly(p_db, source_id=sid, namespace=str(cfg.get("namespace") or "default"))
                    out_show["last_sync"] = pk.get("last_meta") or {}
                    out_show["tracked_files"] = len(pk.get("files") or {})
                _emit_json(out_show)
                return 0
            if args.source_cmd == "remove":
                sid = validate_source_id(args.source_id)
                srcs = load_sources(home=home_arg)
                if sid not in srcs:
                    _emit_json({"ok": False, "error": "not_found", "source_id": sid}, file=sys.stderr, indent=None)
                    return 2
                cfg = srcs[sid]
                revoked_items = 0
                if bool(args.revoke_items):
                    rev = revoke_source_items(
                        sid,
                        project=str(cfg.get("project") or "personal"),
                        namespace=str(cfg.get("namespace") or "default"),
                        home=home_arg,
                    )
                    revoked_items = int(rev.get("revoked_items", 0))
                res = remove_source(sid, home=home_arg)
                res["revoked_items"] = revoked_items
                _emit_json(res)
                return 0
        except (SourceSyncError, PackSecurityError, PersonalLiteError, ValueError, OSError) as exc:
            _emit_json({"ok": False, "error": str(exc)}, file=sys.stderr, indent=None)
            return 2

    if args.cmd == "sync":
        try:
            if bool(args.sync_all):
                res = sync_all_sources(
                    home=home_arg,
                    project=(eff_project or None),
                    dry_run=bool(args.dry_run),
                    force_rehash=bool(args.force_rehash),
                    run_audit=(True if args.audit else None),
                )
                _emit_json(res)
                return 0 if res.get("ok") else 2
            if not str(args.source_id or "").strip():
                _emit_json(
                    {"ok": False, "error": "Specify a <source_id> or pass --all"},
                    file=sys.stderr,
                    indent=None,
                )
                return 2
            res = sync_source(
                args.source_id,
                home=home_arg,
                dry_run=bool(args.dry_run),
                force_rehash=bool(args.force_rehash),
                run_audit=(True if args.audit else None),
            )
            _emit_json(res)
            return 0
        except (SourceSyncError, PackSecurityError, PersonalLiteError, ValueError, OSError) as exc:
            _emit_json({"ok": False, "error": str(exc)}, file=sys.stderr, indent=None)
            return 2

    if args.cmd == "watch":
        try:
            act = str(args.watch_action or "run")
            if act == "status":
                _emit_json(get_watch_status(home=home_arg, clean_stale=True))
                return 0
            if act == "stop":
                res = stop_watcher(home=home_arg)
                _emit_json(res)
                return 0 if res.get("ok") else 2
            if act == "start":
                res = start_watcher_background(
                    home=home_arg,
                    sources_filter=list(args.watch_sources or []),
                    interval_sec=args.interval,
                    debounce_sec=args.debounce,
                )
                _emit_json(res)
                return 0
            res = run_watcher_loop(
                home=home_arg,
                sources_filter=list(args.watch_sources or []),
                interval_sec=args.interval,
                debounce_sec=args.debounce,
                once=bool(args.once),
            )
            _emit_json(res)
            return 0
        except (SourceSyncError, PackSecurityError, PersonalLiteError, ValueError, OSError) as exc:
            _emit_json({"ok": False, "error": str(exc)}, file=sys.stderr, indent=None)
            return 2

    if args.cmd == "hook":
        hdb = _hooks_db_path(args.hooks_db, home=home_arg)
        if args.hook_cmd == "ack":
            return _hook_waiter.main(["--cursor-file", args.cursor_file, "--ack-seq", str(args.seq)])
        if args.hook_cmd == "wait":
            forwarded = list(args.waiter_args or [])
            if forwarded and forwarded[0] == "--":
                forwarded = forwarded[1:]
            if "--mode" not in forwarded:
                forwarded = ["--mode", "sqlite", "--db-path", str(hdb), *forwarded]
            return _hook_waiter.main(forwarded)
        hstore = EventHookStore(hdb)
        if args.hook_cmd == "register":
            ev_types = [t.strip() for t in str(args.event_types).split(",") if t.strip()]
            res = hstore.register_hook(
                owner=args.owner,
                project=args.hook_project,
                name=args.name,
                event_types=ev_types,
                target_agent=(args.target_agent.strip() or None),
            )
            _emit_json(res)
            return 0
        if args.hook_cmd == "list":
            res = hstore.list_hooks(owner=args.owner, project=args.hook_project)
            _emit_json(res)
            return 0
        if args.hook_cmd == "delete":
            res = hstore.delete_hook(owner=args.owner, project=args.hook_project, hook_id=args.hook_id)
            _emit_json(res)
            return 0
        if args.hook_cmd == "emit":
            ids = [x.strip() for x in str(args.item_ids).split(",") if x.strip()]
            res = hstore.emit_event(
                owner=args.owner,
                project=args.hook_project,
                event_type=args.event_type,
                from_agent=args.from_agent,
                to_agent=args.to_agent,
                topic=args.topic,
                item_ids=ids,
            )
            _emit_json(res)
            return 0
        if args.hook_cmd == "poll":
            res = hstore.poll_events(
                owner=args.owner,
                project=args.hook_project,
                hook_id=args.hook_id,
                after_seq=args.after_seq,
                to_agent=(args.to_agent.strip() or None),
                from_agent=(args.from_agent.strip() or None),
                limit=args.limit,
            )
            _emit_json(res)
            return 0

    if args.cmd == "calibrate":
        alphas = [float(a.strip()) for a in str(args.alphas).split(",") if a.strip()]
        snap = _resolve_hf_local_snapshot(args.model)
        if snap is None:
            _emit_json({"ok": False, "error": f"Local offline HF snapshot not found for {args.model!r}"}, file=sys.stderr, indent=None)
            return 2
        verifier = SplitConformalVerifier(
            model_name=args.model,
            model_path=snap,
            local_files_only=True,
            pair_order=args.pair_order,
        )
        pairs = _load_calibration_negatives_jsonl(
            Path(args.negatives).expanduser(),
            premise_hypothesis_order=verifier.uses_premise_hypothesis_order(),
        )
        verifier.calibrate_from_pairs(pairs, alphas=alphas)
        saved = verifier.save_calibration(args.out)
        _emit_json({"ok": True, "out_path": str(Path(args.out).expanduser()), "calibration": saved})
        return 0

    if args.cmd == "migrate":
        if bool(args.in_path) == bool(args.from_project):
            _emit_json({"ok": False, "error": "Specify exactly one of --in <bundle.json> or --from-project <slug>"}, file=sys.stderr, indent=None)
            return 2
        if args.from_project:
            src_slug = validate_project_slug(args.from_project, allow_personal=True)
            src_db = project_db_path(src_slug, home=home_arg)
            if not src_db.is_file():
                _emit_json({"ok": False, "error": f"Project DB not found: {src_db}"}, file=sys.stderr, indent=None)
                return 2
            src_crypto = _resolve_crypto_flag(src_db, bool(args.crypto))
            with tempfile.TemporaryDirectory(prefix="mories_mig_") as td:
                tmp_bundle = Path(td) / f"{src_slug}.bundle.json"
                eng = MoriesPersonalLiteEngine(
                    db_path=src_db,
                    crypto_enabled=src_crypto,
                    kek_file=(args.kek_file or None),
                    require_kek=bool(args.require_kek),
                    local_ml_mode="off",
                )
                try:
                    export_bundle_to_file(
                        eng,
                        tmp_bundle,
                        namespace=args.namespace,
                        allow_plaintext_export=bool(args.allow_plaintext_export),
                    )
                finally:
                    eng.close()
                res = migrate_bundle_to_full(
                    tmp_bundle,
                    full_base_url=args.to_full,
                    project=args.full_project,
                    dry_run=bool(args.dry_run),
                    allow_insecure_http=bool(args.allow_insecure_http),
                    ca_bundle=args.ca_bundle,
                )
            res["source_project"] = src_slug
            _emit_json(res)
            return 0
        res = migrate_bundle_to_full(
            args.in_path,
            full_base_url=args.to_full,
            project=args.full_project,
            dry_run=bool(args.dry_run),
            allow_insecure_http=bool(args.allow_insecure_http),
            ca_bundle=args.ca_bundle,
        )
        _emit_json(res)
        return 0

    if args.cmd == "promote":
        src_slug = validate_project_slug(args.from_project, allow_personal=False)
        src_db = project_db_path(src_slug, home=home_arg)
        if not src_db.is_file():
            raise PersonalLiteValidationError(f"Source project DB not found: {src_db}")
        pers_db = project_db_path("personal", home=home_arg)
        src_eng = MoriesPersonalLiteEngine(
            db_path=src_db,
            crypto_enabled=_resolve_crypto_flag(src_db, bool(args.crypto)),
            kek_file=(args.kek_file or None),
            require_kek=bool(args.require_kek),
            local_ml_mode="off",
        )
        pers_eng = MoriesPersonalLiteEngine(
            db_path=pers_db,
            crypto_enabled=_resolve_crypto_flag(pers_db, bool(args.crypto)),
            kek_file=(args.kek_file or None),
            require_kek=bool(args.require_kek),
            local_ml_mode="off",
        )
        try:
            res = promote_item_to_personal(
                src_eng,
                pers_eng,
                item_id=args.item_id,
                from_project=src_slug,
                namespace=args.namespace,
                allow_private=bool(args.allow_private),
            )
        finally:
            src_eng.close()
            pers_eng.close()
        _emit_json(res)
        return 0

    # Handle `pack install --as-project <slug>` AND auto-isolated `--as-project` for `read_only` packs
    as_project_slug: Optional[str] = None
    as_project_pre_verified: Optional[dict[str, Any]] = None
    as_project_pinned_sha256: Optional[str] = None
    if args.cmd == "pack" and args.pack_cmd == "install" and str(getattr(args, "as_project", "") or "").strip():
        if eff_db_path or eff_project:
            _emit_json(
                {"ok": False, "error": "Cannot combine --as-project with --project or --db-path"},
                file=sys.stderr,
                indent=None,
            )
            return 2
        try:
            as_project_slug = validate_project_slug(args.as_project, allow_personal=False)
            eff_project = as_project_slug
        except (PersonalLiteValidationError, ValueError) as exc:
            _emit_json({"ok": False, "error": str(exc)}, file=sys.stderr, indent=None)
            return 2
    elif (
        args.cmd == "pack"
        and args.pack_cmd == "install"
        and not eff_db_path
        and not eff_project
        and not os.environ.get("MORIES_LITE_DB_PATH", "").strip()
        and not os.environ.get("MORIES_LITE_PROJECT", "").strip()
        and not bool(getattr(args, "allow_merge", False))
    ):
        # Auto-route `access_mode="read_only"` packs into an isolated read-only project DB when no explicit target was given
        try:
            v_peek = verify_knowledge_pack(
                args.source,
                expected_sha256=args.expected_sha256,
                ca_bundle=args.ca_bundle,
                key_file=(args.key_file or None),
                allow_raw_db=bool(args.allow_raw_db),
            )
            # Always pin peeked artifact SHA-256 against TOCTOU swap (even for read_write packs!)
            as_project_pinned_sha256 = args.expected_sha256 or str(v_peek["artifact_sha256"])
            raw_slug = str(args.pack_name or v_peek["pack_name"] or "").strip().lower().replace(".", "-")
            derived_slug: Optional[str] = None
            try:
                derived_slug = validate_project_slug(raw_slug, allow_personal=False)
            except PersonalLiteValidationError:
                prefixed = f"pack-{raw_slug}"[:64]
                try:
                    derived_slug = validate_project_slug(prefixed, allow_personal=False)
                except PersonalLiteValidationError:
                    derived_slug = None
            if v_peek.get("access_mode") == "read_only":
                if derived_slug is None:
                    raise PersonalLiteValidationError(
                        f"Cannot auto-derive project slug from pack name {raw_slug!r}; pass `--as-project <slug>` explicitly"
                    )
                as_project_slug = derived_slug
                eff_project = as_project_slug
                as_project_pre_verified = v_peek
            elif bool(getattr(args, "upgrade", False)) and derived_slug is not None:
                # For read_write packs with --upgrade, only auto-route to projects/<slug>.db if it already exists;
                # otherwise fall through to active/bound/personal DB where the user originally installed it!
                if project_db_path(derived_slug, home=home_arg).exists():
                    as_project_slug = derived_slug
                    eff_project = as_project_slug
                    as_project_pre_verified = v_peek
        except (PackCryptoError, PackSecurityError, PersonalLiteValidationError, ValueError, FileNotFoundError, ssl.SSLError, OSError) as exc:
            _emit_json({"ok": False, "error": str(exc)}, file=sys.stderr, indent=None)
            return 2

    # Fast zero-SQLite path for passive PostToolUse `track-event` BEFORE resolve_db_path / crypto probing
    if args.cmd == "track-event":
        try:
            stdin_buf = getattr(sys.stdin, "buffer", None)
            if stdin_buf is not None:
                raw_hook = stdin_buf.read(MAX_TRACK_EVENT_STDIN_BYTES + 1).decode("utf-8", errors="replace")
            else:
                raw_hook = sys.stdin.read(MAX_TRACK_EVENT_STDIN_BYTES + 1)
            parsed_ev = parse_passive_hook_payload(raw_hook)
            if parsed_ev is None:
                if args.verbose:
                    _emit_json({"ok": True, "recorded": False, "skipped_reason": "filtered_noisy_or_empty"})
                return 0
            hook_cwd = str(parsed_ev.get("cwd") or "").strip() or None
            eff_db, eff_proj, _ = resolve_db_path(
                db_path=(eff_db_path or None),
                project=(eff_project or None),
                cwd=(hook_cwd if (not eff_project and not eff_db_path) else None),
                home=home_arg,
            )
            eff_crypto = _resolve_crypto_flag(eff_db, bool(args.crypto))
            eff_agent = str(args.agent_id or os.environ.get("MORIES_LITE_AGENT_ID", "") or "default").strip() or "default"
            res = record_passive_tool_event(
                raw_hook,
                project=eff_proj,
                home=home_arg,
                main_db_path=eff_db,
                crypto_enabled=eff_crypto,
                custom_db_path=(eff_db if eff_proj in ("custom", "pinned") else None),
                namespace=args.namespace,
                agent_id=eff_agent,
                allow_plaintext_ephemeral=bool(args.allow_plaintext_ephemeral),
                parsed_event=parsed_ev,
            )
            if args.verbose:
                _emit_json(res)
        except Exception as exc:
            if args.verbose:
                _emit_json({"ok": False, "recorded": False, "error": str(exc)})
        return 0

    db_path, proj_label, res_source = resolve_db_path(
        db_path=(eff_db_path or None),
        project=eff_project,
        home=home_arg,
    )
    crypto_enabled = _resolve_crypto_flag(db_path, bool(args.crypto))

    # Zero-Mutation pre-open guards for `pack` when DB does not exist yet
    created_as_project_db = False
    use_pack_upgrade = False
    upgrade_target_is_isolated = False
    if args.cmd == "pack":
        from .migration import _normalize_source_pack
        from .store import _validate_namespace

        if args.pack_cmd == "install" and bool(getattr(args, "upgrade", False)) and db_path.exists():
            # Existing target DB + `--upgrade`: upgrade in-place with automatic rollback backup instead of rejecting
            use_pack_upgrade = True
            upgrade_target_is_isolated = bool(as_project_slug)
            as_project_slug = None

        if args.pack_cmd == "install" and as_project_slug:
            if db_path.exists():
                _emit_json(
                    {
                        "ok": False,
                        "error": (
                            f"Project {as_project_slug!r} already exists; pass `--upgrade` for in-place bi-temporal "
                            f"upgrade (with automatic backup), use `--project {as_project_slug}` to merge, "
                            "or choose a new slug for `--as-project`"
                        ),
                    },
                    file=sys.stderr,
                    indent=None,
                )
                return 2
            proj_dir = resolve_lite_home(home_arg) / "projects"
            if proj_dir.is_dir():
                existing_cnt = sum(1 for p in proj_dir.glob("*.db") if not p.is_symlink())
                if existing_cnt >= MAX_PROJECTS_LIMIT:
                    _emit_json(
                        {"ok": False, "error": f"Project limit reached ({MAX_PROJECTS_LIMIT}); refuse creating unbounded DB files"},
                        file=sys.stderr,
                        indent=None,
                    )
                    return 2

        if args.pack_cmd == "install" and as_project_slug and not bool(args.dry_run):
            # Verify pack integrity & validate args FIRST, pin artifact SHA-256 against TOCTOU swap
            try:
                v_pre = as_project_pre_verified or verify_knowledge_pack(
                    args.source,
                    expected_sha256=args.expected_sha256,
                    ca_bundle=args.ca_bundle,
                    key_file=(args.key_file or None),
                    allow_raw_db=bool(args.allow_raw_db),
                )
                # Fail fast BEFORE creating projects/<slug>.db if encrypted pack has no key in non-TTY shell
                if v_pre.get("encrypted") and not v_pre.get("decrypted_verified"):
                    has_key_src = bool(
                        str(args.key_file or "").strip()
                        or os.environ.get("MORIES_LITE_PACK_KEY", "").strip()
                        or (sys.stdin is not None and hasattr(sys.stdin, "isatty") and sys.stdin.isatty())
                    )
                    if not has_key_src:
                        raise PackCryptoError(
                            "pack_key_required: Encrypted knowledge pack requires --key-file <path>, "
                            "MORIES_LITE_PACK_KEY env var, or an interactive terminal. "
                            "Never paste passphrases into AI agent chat."
                        )
                _normalize_source_pack(args.pack_name or None, fallback=v_pre["pack_name"])
                _validate_namespace(args.namespace or v_pre["source_namespace"])
                as_project_pinned_sha256 = args.expected_sha256 or str(v_pre["artifact_sha256"])
                init_project(as_project_slug, home=home_arg, crypto_enabled=bool(args.crypto))
                created_as_project_db = True
                crypto_enabled = _resolve_crypto_flag(db_path, bool(args.crypto))
            except (PackCryptoError, PackSecurityError, PersonalLiteValidationError, ValueError, FileNotFoundError, ssl.SSLError, OSError) as exc:
                _emit_json({"ok": False, "error": str(exc)}, file=sys.stderr, indent=None)
                return 2

        if args.pack_cmd == "install" and bool(args.dry_run) and not db_path.exists():
            try:
                v = as_project_pre_verified or verify_knowledge_pack(
                    args.source,
                    expected_sha256=args.expected_sha256,
                    ca_bundle=args.ca_bundle,
                    key_file=(args.key_file or None),
                    allow_raw_db=bool(args.allow_raw_db),
                )
                eff_pack = _normalize_source_pack(args.pack_name or None, fallback=v["pack_name"])
                tgt_ns = _validate_namespace(args.namespace or v["source_namespace"])
                dry_out = {
                    "ok": True,
                    "dry_run": True,
                    "target_db_exists": False,
                    "as_project": as_project_slug,
                    "will_create_project": bool(as_project_slug),
                    "encrypted": bool(v.get("encrypted", False)),
                    "decrypted_verified": bool(v.get("decrypted_verified", True)),
                    "access_mode": v.get("access_mode", "read_write"),
                    "source_pack": eff_pack,
                    "source_namespace": v["source_namespace"],
                    "target_namespace": tgt_ns,
                    "planned_items": v["planned_items"],
                    "planned_relations": v["planned_relations"],
                    "planned_working_states": v["planned_working_states"],
                    "pack_source_mode": v["source_mode"],
                    "pack_source_url": v.get("source_url"),
                    "artifact_format": v["artifact_format"],
                    "artifact_sha256": v["artifact_sha256"],
                    "artifact_size_bytes": v["artifact_size_bytes"],
                    "manifest": v["manifest"],
                }
                _emit_json(dry_out)
                return 0
            except (PackCryptoError, PackSecurityError, PersonalLiteValidationError, ValueError, FileNotFoundError, ssl.SSLError, OSError) as exc:
                _emit_json({"ok": False, "error": str(exc)}, file=sys.stderr, indent=None)
                return 2
        if args.pack_cmd == "history" and not db_path.exists():
            _emit_json({"ok": True, "packs": {}, "backups": [], "target_db_exists": False})
            return 0
        if args.pack_cmd == "list" and not db_path.exists():
            try:
                ns = _validate_namespace(args.namespace)
            except (PersonalLiteValidationError, ValueError) as exc:
                _emit_json({"ok": False, "error": str(exc)}, file=sys.stderr, indent=None)
                return 2
            _emit_json(
                {
                    "ok": True,
                    "namespace": ns,
                    "packs_count": 0,
                    "packs": [],
                    "target_db_exists": False,
                }
            )
            return 0

    if args.cmd == "show":
        if not db_path.is_file() or db_path.is_symlink():
            _emit_json({"ok": False, "error": "db_not_found", "detail": f"Mories Lite DB not found: {db_path}"}, file=sys.stderr, indent=None)
            return 2
        if int(args.ui_port) < 1 or int(args.ui_port) > 65535:
            _emit_json({"ok": False, "error": "invalid_ui_port", "detail": "ui_port must be in [1, 65535]"}, file=sys.stderr, indent=None)
            return 2
        try:
            detected_crypto = _detect_db_crypto_fail_closed(db_path)
        except PersonalLiteValidationError as exc:
            _emit_json({"ok": False, "error": "invalid_db", "detail": str(exc)}, file=sys.stderr, indent=None)
            return 2
        if detected_crypto:
            crypto_enabled = True
        wants_html = bool(args.html_out or args.open_html)
        if crypto_enabled and wants_html and not bool(args.allow_plaintext_export):
            _emit_json(
                {
                    "ok": False,
                    "error": "plaintext_export_refused",
                    "detail": "Refusing to write decrypted HTML from crypto_enabled=True DB without --allow-plaintext-export",
                },
                file=sys.stderr,
                indent=None,
            )
            return 2
        if crypto_enabled and not wants_html and not bool(args.allow_plaintext_stdout):
            _emit_json(
                {
                    "ok": False,
                    "error": "plaintext_stdout_refused",
                    "detail": "Refusing to emit decrypted stdout from crypto_enabled=True DB without --allow-plaintext-stdout",
                },
                file=sys.stderr,
                indent=None,
            )
            return 2

    if args.cmd == "doctor":
        deps = {}
        for mod in ("sqlite3", "fastmcp", "cryptography", "numpy", "torch", "transformers", "onnxruntime"):
            try:
                m = importlib.import_module(mod)
                deps[mod] = getattr(m, "__version__", "installed")
            except Exception:
                deps[mod] = None
        _emit_json(
            {
                "ok": True,
                "python": sys.version.split()[0],
                "project": proj_label,
                "resolution_source": res_source,
                "db_path": str(db_path),
                "deps": deps,
                "dual_mcp_coexistence": detect_dual_mcp_coexistence(),
            }
        )
        return 0

    if args.cmd == "serve":
        if home_arg is not None:
            os.environ["MORIES_LITE_HOME"] = str(home_arg)
        if args.db_path:
            os.environ["MORIES_LITE_DB_PATH"] = str(db_path)
        elif eff_project:
            os.environ["MORIES_LITE_PROJECT"] = eff_project
        if args.crypto:
            os.environ["MORIES_LITE_CRYPTO"] = "1"
        if args.kek_file:
            os.environ["MORIES_LITE_KEK_FILE"] = str(args.kek_file)
        if args.require_kek:
            os.environ["MORIES_LITE_REQUIRE_KEK"] = "1"
        if getattr(args, "with_ui", False):
            os.environ["MORIES_LITE_AUTO_UI"] = "1"
            os.environ["MORIES_LITE_UI_HOST"] = str(args.ui_host)
            os.environ["MORIES_LITE_UI_PORT"] = str(int(args.ui_port))
            if getattr(args, "allow_plaintext_ui", False):
                os.environ["MORIES_LITE_ALLOW_PLAINTEXT_UI"] = "1"
        try:
            from . import mcp_server
        except ImportError as exc:
            _emit_json(
                {"ok": False, "error": "Install optional MCP extra: pip install 'mories-lite[mcp]'", "detail": str(exc)},
                file=sys.stderr,
                indent=None,
            )
            return 2
        mcp_server.main()
        return 0

    if args.cmd == "capture":
        try:
            clamped_max_in = max(1024, min(HARD_CAPTURE_MAX_INPUT_BYTES, int(args.max_input_bytes)))
            stdin_buf = getattr(sys.stdin, "buffer", None)
            if stdin_buf is not None:
                raw_stdin = stdin_buf.read(clamped_max_in + 1).decode("utf-8", errors="replace")
            else:
                raw_stdin = sys.stdin.read(clamped_max_in + 1)
            eff_agent = str(args.agent_id or os.environ.get("MORIES_LITE_AGENT_ID", "") or "default").strip() or "default"
            eff_sess = str(args.session_id or os.environ.get("MORIES_LITE_SESSION_ID", "")).strip()
            res = capture_output(
                raw_stdin,
                project=proj_label,
                home=home_arg,
                main_db_path=db_path,
                crypto_enabled=crypto_enabled,
                custom_db_path=(db_path if proj_label in ("custom", "pinned") else None),
                namespace=args.namespace,
                agent_id=eff_agent,
                session_id=eff_sess,
                intent=args.intent,
                title=args.title,
                ttl_seconds=int(args.ttl),
                max_return_bytes=int(args.max_bytes),
                max_input_bytes=clamped_max_in,
                allow_plaintext_ephemeral=bool(args.allow_plaintext_ephemeral),
            )
            if args.as_json:
                _emit_json(res)
            else:
                _safe_print_text(res["rendered"])
            return 0
        except (PersonalLiteError, PersonalLiteValidationError, ValueError) as exc:
            _emit_json({"ok": False, "error": "capture_failed", "detail": str(exc)}, file=sys.stderr, indent=None)
            return 2

    if args.cmd == "search":
        try:
            eff_lane = str(args.lane or "auto").strip().lower()
            cap_id_arg = str(args.capture_id or "").strip() or None
            eff_agent = str(args.agent_id or os.environ.get("MORIES_LITE_AGENT_ID", "")).strip() or None
            eff_sess = str(args.session_id or os.environ.get("MORIES_LITE_SESSION_ID", "")).strip() or None
            eff_limit = max(1, min(50, int(args.limit)))
            if cap_id_arg or eff_lane == "ephemeral":
                assert_ephemeral_allowed(
                    db_path,
                    crypto_enabled=crypto_enabled,
                    allow_plaintext_ephemeral=bool(args.allow_plaintext_ephemeral),
                )
                res = search_ephemeral_captures(
                    args.query,
                    project=proj_label,
                    home=home_arg,
                    custom_db_path=(db_path if proj_label in ("custom", "pinned") else None),
                    namespace=args.namespace,
                    viewer_agent_id=eff_agent,
                    session_id=eff_sess,
                    capture_id=cap_id_arg,
                    limit=eff_limit,
                    fuzzy=True,
                )
                _emit_json(res)
                return 0
            if crypto_enabled and not bool(args.allow_plaintext_stdout):
                _emit_json(
                    {
                        "ok": False,
                        "error": "plaintext_stdout_blocked",
                        "detail": "Refusing to emit decrypted search results to stdout on a crypto_enabled=True DB; pass --allow-plaintext-stdout explicitly.",
                    },
                    file=sys.stderr,
                    indent=None,
                )
                return 2
            srch_eng = MoriesPersonalLiteEngine(
                db_path=db_path,
                crypto_enabled=crypto_enabled,
                kek_file=(args.kek_file or None),
                require_kek=bool(args.require_kek),
                local_ml_mode="off",
            )
            try:
                res = srch_eng.recall(
                    query=args.query,
                    namespace=args.namespace,
                    limit=eff_limit,
                    retrieval_lane=eff_lane,
                    c3_mode=args.c3_mode,
                    viewer_agent_id=eff_agent,
                    session_id=eff_sess,
                    fuzzy=bool(args.fuzzy),
                )
            finally:
                srch_eng.close()
            _emit_json(res)
            return 0
        except (PersonalLiteError, PersonalLiteValidationError, ValueError) as exc:
            _emit_json({"ok": False, "error": "search_failed", "detail": str(exc)}, file=sys.stderr, indent=None)
            return 2

    if args.cmd == "prime":
        sync_report: Optional[dict[str, Any]] = None
        if bool(getattr(args, "sync", False)):
            try:
                sync_report = sync_all_sources(
                    home=home_arg,
                    project=proj_label,
                    timeout_sec=max(0.5, float(getattr(args, "sync_timeout", 5.0))),
                )
            except Exception as exc:
                sync_report = {"ok": False, "error": str(exc)}
        proj_eng = MoriesPersonalLiteEngine(
            db_path=db_path,
            crypto_enabled=crypto_enabled,
            kek_file=(args.kek_file or None),
            require_kek=bool(args.require_kek),
            local_ml_mode="off",
        )
        pers_eng: Optional[MoriesPersonalLiteEngine] = None
        try:
            pers_db = project_db_path("personal", home=home_arg)
            if pers_db != db_path and pers_db.is_file():
                pers_eng = MoriesPersonalLiteEngine(
                    db_path=pers_db,
                    crypto_enabled=_resolve_crypto_flag(pers_db, False),
                    local_ml_mode="off",
                )
            prime_viewer = str(getattr(args, "agent_id", "") or os.environ.get("MORIES_LITE_AGENT_ID", "")).strip() or None
            res = render_session_prime(
                proj_eng,
                project_label=proj_label,
                personal_engine=pers_eng,
                namespace=args.namespace,
                viewer_agent_id=prime_viewer,
                max_chars=args.max_chars,
                allow_plaintext_stdout=bool(args.allow_plaintext_stdout),
                home=home_arg,
            )
            if sync_report is not None:
                res["sync_summary"] = {
                    "ok": bool(sync_report.get("ok")),
                    "sources_processed": int(sync_report.get("sources_processed", 0)),
                    "errors": int(sync_report.get("errors", 0)),
                    "timed_out": bool(sync_report.get("timed_out", False)),
                }
        finally:
            proj_eng.close()
            if pers_eng is not None:
                pers_eng.close()
        if args.as_json:
            _emit_json(res)
        else:
            _safe_print_text(res["rendered_context"])
        return 0

    local_ml_for_cmd = "off"
    if args.cmd == "status" and getattr(args, "check_ml", False):
        local_ml_for_cmd = os.environ.get("MORIES_LITE_LOCAL_ML", "off").strip().lower() or "off"

    store = MoriesPersonalLiteEngine(
        db_path=db_path,
        crypto_enabled=crypto_enabled,
        kek_file=(args.kek_file or None),
        require_kek=bool(args.require_kek),
        local_ml_mode=local_ml_for_cmd,
    )
    try:
        if args.cmd == "show":
            try:
                iid = _validate_item_id_param(args.item_id)
                det = _item_detail_with_links(store, iid, namespace=args.namespace, viewer_agent_id=None)
            except (PersonalLiteError, ValueError) as exc:
                _emit_json({"ok": False, "error": "show_failed", "detail": str(exc)}, file=sys.stderr, indent=None)
                return 2
            if not det.get("ok"):
                _emit_json(det, file=sys.stderr, indent=None)
                return 2
            item_obj = det["item"]
            meta = item_obj.get("metadata") if isinstance(item_obj.get("metadata"), dict) else {}
            sf = str(meta.get("source_file") or "").strip()
            ui_base = f"http://127.0.0.1:{int(args.ui_port)}"
            ui_url = _build_viewer_href(
                f"/item/{urllib.parse.quote(iid, safe='')}",
                dashboard_base=ui_base,
                project=proj_label,
                namespace=args.namespace,
            )
            source_ui_url: Optional[str] = None
            if sf:
                source_ui_url = _build_viewer_href(
                    "/source",
                    dashboard_base=ui_base,
                    project=proj_label,
                    namespace=args.namespace,
                    extra={"file": sf, "highlight": iid},
                    fragment=_safe_anchor_id(iid),
                )
            source_doc: Optional[dict[str, Any]] = None
            if bool(args.full_source) and sf:
                try:
                    source_doc = get_source_document_chunks(store, sf, namespace=args.namespace, viewer_agent_id=None)
                except (PersonalLiteError, ValueError) as exc:
                    _emit_json({"ok": False, "error": "show_failed", "detail": str(exc)}, file=sys.stderr, indent=None)
                    return 2
            wants_html = bool(args.html_out or args.open_html)
            if wants_html:
                try:
                    html_doc = render_item_html(
                        det,
                        project=proj_label,
                        namespace=args.namespace,
                        source_chunks=source_doc,
                        dashboard_base=ui_base,
                        offline_csp_meta=True,
                    )
                    if args.html_out:
                        out_target = Path(args.html_out)
                    else:
                        views_dir = resolve_lite_home(home_arg) / "views"
                        if views_dir.is_symlink():
                            raise PersonalLiteValidationError("Refusing to use symlinked views directory")
                        if not views_dir.exists():
                            views_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
                        elif not views_dir.is_dir():
                            raise PersonalLiteValidationError("views path is not a directory")
                        try:
                            os.chmod(views_dir, 0o700)
                        except OSError:
                            pass
                        safe_stem = _safe_view_stem(iid)
                        suffix = "_full.html" if bool(args.full_source) else ".html"
                        out_target = views_dir / f"{safe_stem}{suffix}"
                    written = _write_safe_view_html(out_target, html_doc)
                except (PersonalLiteError, ValueError, OSError) as exc:
                    _emit_json({"ok": False, "error": "html_export_failed", "detail": str(exc)}, file=sys.stderr, indent=None)
                    return 2
                opened = False
                if bool(args.open_html):
                    import webbrowser

                    opened = bool(webbrowser.open(written.as_uri()))
                _emit_json(
                    {
                        "ok": True,
                        "item_id": iid,
                        "project": proj_label,
                        "namespace": args.namespace,
                        "html_path": str(written),
                        "opened": opened,
                        "full_source_included": bool(source_doc and source_doc.get("ok")),
                        "ui_url": ui_url,
                        "source_ui_url": source_ui_url,
                    }
                )
                return 0
            if bool(args.text):
                _safe_print_text(
                    _format_show_text(
                        det,
                        project=proj_label,
                        namespace=args.namespace,
                        ui_url=ui_url,
                        source_ui_url=source_ui_url,
                        source_doc=source_doc,
                    )
                )
                return 0
            out_payload: dict[str, Any] = {
                "ok": True,
                "project": proj_label,
                "namespace": args.namespace,
                "item": item_obj,
                "links": det.get("links") or [],
                "ui_url": ui_url,
                "source_ui_url": source_ui_url,
            }
            if source_doc is not None:
                out_payload["source_document"] = source_doc
            _emit_json(out_payload)
            return 0
        if args.cmd == "init":
            st = store.status()
            _emit_json(
                {
                    "ok": True,
                    "initialized": True,
                    "project": proj_label,
                    "resolution_source": res_source,
                    "db_path": str(db_path),
                    "status": st,
                }
            )
            return 0
        if args.cmd == "status":
            st = store.status()
            st["project"] = proj_label
            st["resolution_source"] = res_source
            st["ephemeral_telemetry"] = get_ephemeral_telemetry(
                project=proj_label,
                home=home_arg,
                custom_db_path=(db_path if proj_label in ("custom", "pinned") else None),
            )
            _emit_json(st)
            return 0
        if args.cmd == "pre-compact":
            pre_viewer = str(getattr(args, "agent_id", "") or os.environ.get("MORIES_LITE_AGENT_ID", "")).strip() or None
            res = render_pre_compact(
                store,
                project_label=proj_label,
                namespace=args.namespace,
                viewer_agent_id=pre_viewer,
                home=home_arg,
            )
            if args.as_json:
                _emit_json(res)
            else:
                _safe_print_text(res["reminder_text"])
            return 0
        if args.cmd == "compact":
            res = compact_store(
                store,
                namespace=args.namespace,
                prune_acked_inbox=bool(args.prune_acked_inbox),
                prune_closed_sessions=bool(args.prune_closed_sessions),
                project_label=proj_label,
                home=home_arg,
                purge_ephemeral=bool(getattr(args, "purge_ephemeral", False)),
            )
            _emit_json(res)
            return 0
        if args.cmd == "audit":
            res = audit_store_conflicts(
                store,
                namespace=args.namespace,
                include_experience=bool(args.include_experience),
                auto_link_contradicts=bool(args.auto_link),
                use_nli=bool(args.nli),
                nli_model=args.nli_model,
                max_items=int(args.max_items),
                max_pairs=int(args.max_pairs),
            )
            _emit_json(res)
            return 0
        if args.cmd == "wiki-export":
            res = export_markdown_wiki(
                store,
                args.out,
                namespace=args.namespace,
                include_superseded=bool(args.include_superseded),
                allow_plaintext_export=bool(args.allow_plaintext_export),
            )
            _emit_json(res)
            return 0
        if args.cmd == "export":
            res = export_bundle_to_file(
                store,
                args.out,
                namespace=args.namespace,
                include_revoked=bool(args.include_revoked),
                allow_plaintext_export=bool(args.allow_plaintext_export),
            )
            _emit_json(res)
            return 0
        if args.cmd == "import":
            res = import_bundle_into_lite(
                store,
                args.in_path,
                namespace=(args.namespace or None),
                source_pack=(args.source_pack or None),
                run_audit=bool(args.audit),
                dry_run=bool(args.dry_run),
            )
            _emit_json(res)
            return 0
        if args.cmd == "merge-db":
            res = merge_lite_db(
                store,
                args.source_db,
                source_namespace=args.source_namespace,
                target_namespace=(args.namespace or None),
                source_pack=(args.source_pack or None),
                include_working_states=not bool(args.no_working_states),
                run_audit=not bool(args.no_audit),
                dry_run=bool(args.dry_run),
            )
            _emit_json(res)
            return 0
        if args.cmd == "pack":
            try:
                if args.pack_cmd == "create":
                    tag_list = [t.strip() for t in str(args.tags).split(",") if t.strip()]
                    dt_list = [d.strip() for d in str(args.doc_types).split(",") if d.strip()]
                    inc_tags = [t.strip() for t in str(args.include_tags).split(",") if t.strip()]
                    inc_ids = [i.strip() for i in str(args.include_ids).split(",") if i.strip()]
                    eff_access = "read_only" if bool(args.read_only) else str(args.access_mode or "read_write")
                    res = create_knowledge_pack(
                        store,
                        args.out,
                        pack_name=args.pack_name,
                        version=args.pack_version,
                        title=args.title,
                        description=args.description,
                        author=args.author,
                        license_spdx=args.pack_license,
                        homepage=args.homepage,
                        tags=tag_list,
                        namespace=args.namespace,
                        artifact_format=args.pack_format,
                        access_mode=eff_access,
                        encrypt=bool(args.encrypt),
                        key_file=(args.key_file or None),
                        allow_prompt=True,
                        force_reexport=bool(args.force),
                        allow_plaintext_export=bool(args.allow_plaintext_export),
                        with_readme=not bool(args.no_readme),
                        include_experience=bool(args.include_experience),
                        include_working_states=bool(args.include_working_states),
                        exclude_superseded=bool(args.exclude_superseded),
                        exclude_external_packs=bool(args.exclude_external_packs),
                        doc_types=dt_list or None,
                        include_tags=inc_tags or None,
                        include_item_ids=inc_ids or None,
                    )
                    _emit_json(res)
                    return 0
                if args.pack_cmd == "install":
                    eff_sha = as_project_pinned_sha256 or args.expected_sha256
                    if use_pack_upgrade:
                        bak_dir = resolve_lite_home(home_arg) / "backups" / proj_label
                        res = upgrade_knowledge_pack(
                            store,
                            args.source,
                            pack_name=(args.pack_name or None),
                            target_namespace=(args.namespace or None),
                            expected_sha256=eff_sha,
                            include_working_states=not bool(args.no_working_states),
                            run_audit=not bool(args.no_audit),
                            dry_run=bool(args.dry_run),
                            force=bool(getattr(args, "force", False)),
                            ca_bundle=args.ca_bundle,
                            key_file=(args.key_file or None),
                            allow_prompt=True,
                            allow_raw_db=bool(args.allow_raw_db),
                            allow_merge_read_only=bool(args.allow_merge),
                            target_is_isolated_pack_project=bool(upgrade_target_is_isolated),
                            target_is_personal=(proj_label == "personal"),
                            backup_dir=bak_dir,
                            max_backups=int(getattr(args, "max_backups", DEFAULT_MAX_PACK_BACKUPS)),
                        )
                        res["project"] = proj_label
                        _emit_json(res)
                        return 0
                    res = install_knowledge_pack(
                        store,
                        args.source,
                        pack_name=(args.pack_name or None),
                        target_namespace=(args.namespace or None),
                        expected_sha256=eff_sha,
                        include_working_states=not bool(args.no_working_states),
                        run_audit=not bool(args.no_audit),
                        dry_run=bool(args.dry_run),
                        ca_bundle=args.ca_bundle,
                        key_file=(args.key_file or None),
                        allow_prompt=True,
                        allow_raw_db=bool(args.allow_raw_db),
                        allow_merge_read_only=bool(args.allow_merge),
                        target_is_isolated_pack_project=bool(as_project_slug),
                    )
                    if as_project_slug:
                        res["installed_as_project"] = as_project_slug
                    _emit_json(res)
                    return 0
                if args.pack_cmd == "list":
                    res = list_installed_packs(
                        store,
                        namespace=args.namespace,
                        allow_plaintext_list=bool(args.allow_plaintext_list),
                    )
                    _emit_json(res)
                    return 0
                if args.pack_cmd == "history":
                    bak_dir = resolve_lite_home(home_arg) / "backups" / proj_label
                    res = get_pack_history(
                        store,
                        pack_name=(args.pack_name or None),
                        backup_dir=bak_dir,
                    )
                    res["project"] = proj_label
                    _emit_json(res)
                    return 0
            except (PackCryptoError, PackSecurityError, PersonalLiteValidationError, ValueError, FileNotFoundError, ssl.SSLError, OSError) as exc:
                if created_as_project_db:
                    # Clean up newly created project DB family so failed install leaves zero orphan DBs
                    try:
                        store.close()
                    except Exception:
                        pass
                    for suffix in ("", "-wal", "-shm"):
                        cand_p = Path(f"{db_path}{suffix}")
                        try:
                            if cand_p.exists() and not cand_p.is_symlink():
                                cand_p.unlink()
                        except OSError:
                            pass
                _emit_json({"ok": False, "error": str(exc)}, file=sys.stderr, indent=None)
                return 2
        if args.cmd == "import-wiki":
            res = run_migration_pipeline(
                store,
                from_wiki=args.source_path,
                wiki_profile=args.profile,
                default_kind=args.default_kind,
                namespace=args.namespace,
                dry_run=bool(args.dry_run),
                dedup_mode=args.dedup_mode,
                run_audit=not bool(args.no_audit),
                auto_link_contradicts=bool(args.auto_link),
                auto_link_related=not bool(args.no_auto_link_related),
                audit_max_items=int(args.max_items),
                audit_max_pairs=int(args.max_pairs),
                use_nli=bool(args.nli),
            )
            _emit_json(res)
            return 0
        if args.cmd == "import-graph":
            res = run_migration_pipeline(
                store,
                from_graph=args.in_path,
                default_kind=args.default_kind,
                namespace=args.namespace,
                dry_run=bool(args.dry_run),
                run_audit=not bool(args.no_audit),
                auto_link_contradicts=bool(args.auto_link),
                auto_link_related=bool(args.auto_link_related),
            )
            _emit_json(res)
            return 0
        if args.cmd == "export-graph":
            res = export_graph_to_file(
                store,
                args.out,
                fmt=args.graph_format,
                namespace=args.namespace,
                include_superseded=not bool(args.active_only),
                allow_plaintext_export=bool(args.allow_plaintext_export),
            )
            _emit_json(res)
            return 0
        if args.cmd == "mail-ingest":
            if not store.crypto_enabled and not bool(args.allow_plaintext_mail):
                _emit_json(
                    {
                        "ok": False,
                        "error": "plaintext_mail_blocked",
                        "detail": "Refusing to ingest emails into a plaintext DB; initialize with `--crypto --kek-file <path> --require-kek` (or pass --allow-plaintext-mail to override)",
                    },
                    file=sys.stderr,
                    indent=None,
                )
                return 2
            me_list = [x.strip() for x in str(args.me).split(",") if x.strip()]
            dom_list = [x.strip() for x in str(args.internal_domain).split(",") if x.strip()]
            pers_list = [x.strip() for x in str(args.personal_email).split(",") if x.strip()]
            trusted_authserv = str(args.trusted_authserv_id or "").strip() or None
            if args.from_jsonl:
                stream = iter_jsonl_mail_messages(args.from_jsonl)
            elif args.from_eml:
                stream = iter_eml_mail_messages(
                    args.from_eml,
                    trusted_authserv_id=trusted_authserv,
                    internal_domains=dom_list or None,
                )
            elif args.from_mbox:
                stream = iter_mbox_mail_messages(
                    args.from_mbox,
                    trusted_authserv_id=trusted_authserv,
                    internal_domains=dom_list or None,
                )
            else:
                stream = iter_maildir_mail_messages(
                    args.from_maildir,
                    trusted_authserv_id=trusted_authserv,
                    internal_domains=dom_list or None,
                )
            res = ingest_mail_records(
                store,
                stream,
                namespace=args.namespace,
                my_emails=me_list or None,
                internal_domains=dom_list or None,
                personal_emails=pers_list or None,
                min_relevance=float(args.min_relevance),
                include_promos=bool(args.include_promos),
                dry_run=bool(args.dry_run),
            )
            _emit_json(res)
            return 0
        if args.cmd == "mail-digest":
            if store.crypto_enabled and not bool(args.allow_plaintext_stdout):
                _emit_json(
                    {
                        "ok": False,
                        "error": "plaintext_stdout_blocked",
                        "detail": "Refusing decrypted mail-digest stdout from crypto_enabled=True DB without --allow-plaintext-stdout",
                    },
                    file=sys.stderr,
                    indent=None,
                )
                return 2
            res = build_mail_digest(
                store,
                namespace=args.namespace,
                scope=args.scope,
                intent=args.intent,
                min_relevance=float(args.min_relevance),
                limit=int(args.limit),
            )
            _emit_json(res)
            return 0
        if args.cmd == "pipeline":
            res = run_migration_pipeline(
                store,
                from_wiki=(args.from_wiki or None),
                wiki_profile=args.profile,
                from_graph=(args.from_graph or None),
                default_kind=args.default_kind,
                namespace=args.namespace,
                dry_run=bool(args.dry_run),
                dedup_mode=args.dedup_mode,
                run_audit=not bool(args.no_audit),
                auto_link_contradicts=bool(args.auto_link),
                auto_link_related=not bool(args.no_auto_link_related),
                audit_max_items=int(args.max_items),
                audit_max_pairs=int(args.max_pairs),
                wiki_out=(args.wiki_out or None),
                graph_out=(args.graph_out or None),
                graph_format=args.graph_format,
                allow_plaintext_export=bool(args.allow_plaintext_export),
            )
            _emit_json(res)
            return 0
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
