#!/usr/bin/env python3
"""Mories Lite CLI (`init | status | doctor | project | projects | prime | pre-compact | setup | compact | promote | hook | audit | wiki-export | import-wiki | import-graph | export-graph | pipeline | merge-db | pack | ui | calibrate | export | import | migrate | serve`)."""
from __future__ import annotations

import argparse
import importlib
import json
import os
from pathlib import Path
import sqlite3
import ssl
import sys
import tempfile
from typing import Any, List, Optional, Sequence, Tuple
import urllib.parse

from .conformal import DEFAULT_CONFORMAL_MODEL, SplitConformalVerifier
from .dream_audit import (
    DEFAULT_MAX_AUDIT_ITEMS,
    DEFAULT_MAX_AUDIT_PAIRS,
    audit_store_conflicts,
)
from .graph_interop import export_graph_to_file
from . import hook_waiter as _hook_waiter
from .hooks import EventHookStore
from .lifecycle import (
    DEFAULT_PRIME_CHARS,
    compact_store,
    render_pre_compact,
    render_session_prime,
    render_setup_snippet,
)
from .local_ml import _resolve_hf_local_snapshot
from .migration import (
    export_bundle_to_file,
    import_bundle_into_lite,
    merge_lite_db,
    migrate_bundle_to_full,
)
from .pack import (
    PackSecurityError,
    create_knowledge_pack,
    install_knowledge_pack,
    list_installed_packs,
    verify_knowledge_pack,
)
from .pipeline import run_migration_pipeline
from .web_ui import create_ui_server
from .projects import (
    bind_directory,
    init_project,
    list_projects,
    project_db_path,
    promote_item_to_personal,
    resolve_db_path,
    resolve_lite_home,
    unbind_directory,
    validate_project_slug,
)
from .store import MoriesPersonalLiteEngine, PersonalLiteValidationError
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
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Initialize a local Mories Lite SQLite WAL database")
    p_init.add_argument("--project", dest="cmd_project", default="", help="Project slug override")
    p_st = sub.add_parser("status", help="Show local memory database status")
    p_st.add_argument("--project", dest="cmd_project", default="", help="Project slug override")
    p_st.add_argument("--check-ml", action="store_true", help="Also validate configured MORIES_LITE_LOCAL_ML / calibration")
    p_doc = sub.add_parser("doctor", help="Check runtime & optional dependencies")
    p_doc.add_argument("--project", dest="cmd_project", default="", help="Project slug override")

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
    sub.add_parser("projects", help="List personal and per-project SQLite stores via directory scan")

    # 0-LLM Agent Lifecycle Helpers
    p_prime = sub.add_parser("prime", help="Render untrusted-framed Turn-0 context for SessionStart hooks (0 LLM tokens)")
    p_prime.add_argument("--project", dest="cmd_project", default="", help="Project slug override")
    p_prime.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_prime.add_argument("--max-chars", type=int, default=DEFAULT_PRIME_CHARS, help="Max output chars (cap 4096)")
    p_prime.add_argument("--allow-plaintext-stdout", action="store_true", help="Permit decrypted stdout from crypto DB")
    p_prime.add_argument("--json", dest="as_json", action="store_true", help="Output structured JSON instead of raw prompt block")

    p_pre = sub.add_parser("pre-compact", help="Emit deterministic PreCompact checkpoint reminder & 0-LLM conflict count")
    p_pre.add_argument("--project", dest="cmd_project", default="", help="Project slug override")
    p_pre.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_pre.add_argument("--json", dest="as_json", action="store_true", help="Output structured JSON")

    p_setup = sub.add_parser("setup", help="Print copy-pasteable MCP + lifecycle hook config (never clobbers user files)")
    p_setup.add_argument("client", choices=("claude-code", "cursor", "codex"), help="Target agent client")
    p_setup.add_argument("--project", dest="cmd_project", default="", help="Optional project slug to pin in config")

    # In-DB Maintenance & Single-User Promotion
    p_comp = sub.add_parser("compact", help="Run In-DB SQLite WAL truncate, VACUUM, and FTS5 optimize (preserves all lineage)")
    p_comp.add_argument("--project", dest="cmd_project", default="", help="Project slug override")
    p_comp.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_comp.add_argument("--prune-acked-inbox", action="store_true", help="Delete already-acked rows from lite_agent_inbox")
    p_comp.add_argument("--prune-closed-sessions", action="store_true", help="Delete already-closed rows from lite_sessions")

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
    p_pk_create.add_argument("--no-readme", action="store_true", help="Skip generating default README.md stub")
    p_pk_create.add_argument("--allow-plaintext-export", action="store_true", help="Permit decrypted export from crypto DB")

    p_pk_verify = pack_sub.add_parser("verify", help="Verify manifest.json + SHA-256 + schema of a local or HTTPS/GitHub pack (read-only)")
    p_pk_verify.add_argument("source", help="Local pack dir/manifest/.db/.json OR https:// GitHub/pack URL")
    p_pk_verify.add_argument("--home", dest="cmd_home", default="", help="Optional Mories Lite home directory")
    p_pk_verify.add_argument("--sha256", dest="expected_sha256", default="", help="Optional (or required for raw remote .db) 64-hex SHA-256 pin")
    p_pk_verify.add_argument("--ca-bundle", default="", help="Optional PEM CA bundle for enterprise HTTPS")

    p_pk_install = pack_sub.add_parser("install", help="Verify and install a local or HTTPS/GitHub knowledge pack into Mories Lite")
    p_pk_install.add_argument("source", help="Local pack dir/manifest/.db/.json OR https:// GitHub/pack URL")
    p_pk_install.add_argument("--project", dest="cmd_project", default="", help="Target project slug override")
    p_pk_install.add_argument("--db-path", dest="cmd_db_path", default="", help="Explicit SQLite DB path override")
    p_pk_install.add_argument("--home", dest="cmd_home", default="", help="Mories Lite home directory override")
    p_pk_install.add_argument("--namespace", default="", help="Optional target namespace override")
    p_pk_install.add_argument("--pack-name", default="", help="Optional override for pack provenance tag")
    p_pk_install.add_argument("--sha256", dest="expected_sha256", default="", help="Optional (or required for raw remote .db) 64-hex SHA-256 pin")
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

    p_ui = sub.add_parser("ui", help="Launch loopback-only read-only local memory dashboard & search UI (zero external deps)")
    p_ui.add_argument("--project", dest="cmd_project", default="", help="Initial project slug (default: personal/bound)")
    p_ui.add_argument("--host", default="127.0.0.1", help="Loopback host only (127.0.0.1, localhost, ::1)")
    p_ui.add_argument("--port", type=int, default=18480, help="Local TCP port (default: 18480)")
    p_ui.add_argument("--open", dest="open_browser", action="store_true", help="Open the local dashboard URL in default browser")
    p_ui.add_argument("--allow-plaintext-ui", action="store_true", help="Explicitly permit viewing an encrypted DB locally")

    # 0-LLM Migration Pipeline & Offline Graph Interop (v0.7.0)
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
        pinned_db = Path(args.db_path).expanduser() if args.db_path else None
        srv = create_ui_server(
            host=args.host,
            port=int(args.port),
            home=home_arg,
            project=eff_project,
            db_path=pinned_db,
            allow_plaintext_ui=bool(args.allow_plaintext_ui),
        )
        host_bound, port_bound = srv.server_address[:2]
        url_host = f"[{host_bound}]" if ":" in str(host_bound) else str(host_bound)
        url = f"http://{url_host}:{port_bound}/"
        _safe_print_text(f"Mories Lite Local Dashboard (read-only) listening at {url} (Ctrl-C to stop)", flush=True)
        if args.open_browser:
            import webbrowser

            webbrowser.open(url)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
        return 0

    if args.cmd == "project":
        if args.proj_cmd == "init":
            bind_dir = Path.cwd() if args.bind_cwd else None
            res = init_project(
                args.slug,
                home=home_arg,
                bind_dir=bind_dir,
                crypto_enabled=bool(args.crypto),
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

    if args.cmd == "setup":
        res = render_setup_snippet(args.client, project=eff_project)
        _emit_json(res)
        return 0

    if args.cmd == "pack" and args.pack_cmd == "verify":
        try:
            res = verify_knowledge_pack(
                args.source,
                expected_sha256=args.expected_sha256,
                ca_bundle=args.ca_bundle,
            )
            _emit_json(res)
            return 0
        except (PackSecurityError, PersonalLiteValidationError, ValueError, FileNotFoundError, ssl.SSLError, OSError) as exc:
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
                eng = MoriesPersonalLiteEngine(db_path=src_db, crypto_enabled=src_crypto, local_ml_mode="off")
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
            db_path=src_db, crypto_enabled=_resolve_crypto_flag(src_db, bool(args.crypto)), local_ml_mode="off"
        )
        pers_eng = MoriesPersonalLiteEngine(
            db_path=pers_db, crypto_enabled=_resolve_crypto_flag(pers_db, bool(args.crypto)), local_ml_mode="off"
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

    db_path, proj_label, res_source = resolve_db_path(
        db_path=(eff_db_path or None),
        project=eff_project,
        home=home_arg,
    )
    crypto_enabled = _resolve_crypto_flag(db_path, bool(args.crypto))

    # Zero-Mutation pre-open guards for `pack` when DB does not exist yet
    if args.cmd == "pack":
        from .migration import _normalize_source_pack
        from .store import _validate_namespace

        if args.pack_cmd == "install" and bool(args.dry_run) and not db_path.exists():
            try:
                v = verify_knowledge_pack(
                    args.source,
                    expected_sha256=args.expected_sha256,
                    ca_bundle=args.ca_bundle,
                )
                eff_pack = _normalize_source_pack(args.pack_name or None, fallback=v["pack_name"])
                tgt_ns = _validate_namespace(args.namespace or v["source_namespace"])
                dry_out = {
                    "ok": True,
                    "dry_run": True,
                    "target_db_exists": False,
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
            except (PackSecurityError, PersonalLiteValidationError, ValueError, FileNotFoundError, ssl.SSLError, OSError) as exc:
                _emit_json({"ok": False, "error": str(exc)}, file=sys.stderr, indent=None)
                return 2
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

    if args.cmd == "prime":
        proj_eng = MoriesPersonalLiteEngine(db_path=db_path, crypto_enabled=crypto_enabled, local_ml_mode="off")
        pers_eng: Optional[MoriesPersonalLiteEngine] = None
        try:
            pers_db = project_db_path("personal", home=home_arg)
            if pers_db != db_path and pers_db.is_file():
                pers_eng = MoriesPersonalLiteEngine(
                    db_path=pers_db,
                    crypto_enabled=_resolve_crypto_flag(pers_db, False),
                    local_ml_mode="off",
                )
            res = render_session_prime(
                proj_eng,
                project_label=proj_label,
                personal_engine=pers_eng,
                namespace=args.namespace,
                max_chars=args.max_chars,
                allow_plaintext_stdout=bool(args.allow_plaintext_stdout),
            )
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

    store = MoriesPersonalLiteEngine(db_path=db_path, crypto_enabled=crypto_enabled, local_ml_mode=local_ml_for_cmd)
    try:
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
            _emit_json(st)
            return 0
        if args.cmd == "pre-compact":
            res = render_pre_compact(store, project_label=proj_label, namespace=args.namespace)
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
                    res = install_knowledge_pack(
                        store,
                        args.source,
                        pack_name=(args.pack_name or None),
                        target_namespace=(args.namespace or None),
                        expected_sha256=args.expected_sha256,
                        include_working_states=not bool(args.no_working_states),
                        run_audit=not bool(args.no_audit),
                        dry_run=bool(args.dry_run),
                        ca_bundle=args.ca_bundle,
                    )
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
            except (PackSecurityError, PersonalLiteValidationError, ValueError, FileNotFoundError, ssl.SSLError, OSError) as exc:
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
