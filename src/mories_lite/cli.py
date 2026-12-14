#!/usr/bin/env python3
"""Mories Lite CLI (`init | status | doctor | audit | wiki-export | calibrate | export | import | migrate | serve`)."""
from __future__ import annotations

import argparse
import importlib
import json
import os
from pathlib import Path
import sqlite3
import sys
from typing import List, Optional, Sequence, Tuple
import urllib.parse

from .conformal import DEFAULT_CONFORMAL_MODEL, SplitConformalVerifier
from .dream_audit import audit_store_conflicts
from .local_ml import _resolve_hf_local_snapshot
from .migration import (
    export_bundle_to_file,
    import_bundle_into_lite,
    migrate_bundle_to_full,
)
from .store import MoriesPersonalLiteEngine
from .wiki_export import export_markdown_wiki


def _default_db_path() -> Path:
    raw = os.environ.get("MORIES_LITE_DB_PATH", "").strip()
    if raw:
        return Path(raw).expanduser()
    return Path.home() / ".mories" / "lite" / "mories_lite.db"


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


def _load_calibration_negatives_jsonl(
    path: Path, *, premise_hypothesis_order: bool
) -> List[Tuple[str, str]]:
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"Invalid negatives JSONL file: {path}")
    pairs: List[Tuple[str, str]] = []
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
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


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="mories-lite", description="Zero-Docker Certified Agent Memory CLI")
    ap.add_argument("--db-path", default="", help="SQLite WAL database path")
    ap.add_argument("--crypto", action="store_true", help="Enable AES-256-GCM DEK crypto-shredding mode")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init", help="Initialize a local Mories Lite SQLite WAL database")
    sub.add_parser("status", help="Show local memory database status")
    sub.add_parser("doctor", help="Check runtime & optional dependencies")

    p_audit = sub.add_parser("audit", help="Run 0-LLM deterministic (or opt-in --nli) conflict audit")
    p_audit.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_audit.add_argument(
        "--auto-link",
        action="store_true",
        help="Non-destructively add CONTRADICTS edges for detected conflicts",
    )
    p_audit.add_argument(
        "--include-experience",
        action="store_true",
        help="Also scan chronological experience logs (excluded by default)",
    )
    p_audit.add_argument(
        "--nli",
        action="store_true",
        help="Opt-in local offline 3-class NLI semantic contradiction check (requires local-ml extra)",
    )
    p_audit.add_argument(
        "--nli-model",
        default="MoritzLaurer/DeBERTa-v3-base-mnli-fever-anli",
        help="Local HuggingFace NLI model for --nli",
    )

    p_wiki = sub.add_parser("wiki-export", help="Render SQLite WAL memory into a Markdown Wiki View folder")
    p_wiki.add_argument("--out", required=True, help="Output directory for generated Markdown wiki files")
    p_wiki.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_wiki.add_argument(
        "--include-superseded",
        action="store_true",
        help="Also emit SUPERSEDED_HISTORY.md alongside active views",
    )
    p_wiki.add_argument(
        "--allow-plaintext-export",
        action="store_true",
        help="Explicitly permit exporting decrypted Markdown from a crypto_enabled=True database",
    )

    p_cal = sub.add_parser("calibrate", help="Calibrate Split-Conformal thresholds from domain negative pairs JSONL")
    p_cal.add_argument("--negatives", required=True, help="JSONL file with {evidence, claim} or {premise, hypothesis} negative pairs")
    p_cal.add_argument("--out", required=True, help="Output calibration JSON path (load via MORIES_LITE_CALIBRATION_FILE)")
    p_cal.add_argument("--model", default=DEFAULT_CONFORMAL_MODEL, help="Local HF verifier/NLI model name")
    p_cal.add_argument("--alphas", default="0.01,0.05", help="Comma-separated risk levels (default: 0.01,0.05)")
    p_cal.add_argument("--pair-order", choices=("auto", "premise_hypothesis", "query_passage"), default="auto")

    p_exp = sub.add_parser("export", help="Export namespace to a SHA-256-sealed JSON bundle")
    p_exp.add_argument("--out", required=True, help="Output bundle JSON file path")
    p_exp.add_argument("--namespace", default="default", help="Target namespace (default: default)")
    p_exp.add_argument("--include-revoked", action="store_true", help="Include revoked items in export bundle")
    p_exp.add_argument("--allow-plaintext-export", action="store_true", help="Permit decrypted export from crypto DB")

    p_imp = sub.add_parser("import", help="Idempotently import a SHA-256-sealed JSON bundle into Mories Lite")
    p_imp.add_argument("--in", dest="in_path", required=True, help="Input bundle JSON file path")
    p_imp.add_argument("--namespace", default="", help="Optional target namespace override")
    p_imp.add_argument("--dry-run", action="store_true", help="Verify bundle and print import plan without writing")

    p_mig = sub.add_parser("migrate", help="Idempotently migrate a Lite JSON bundle to a Mories Full server")
    p_mig.add_argument("--in", dest="in_path", required=True, help="Input bundle JSON file path")
    p_mig.add_argument("--to-full", required=True, help="Target Mories Full base URL (HTTPS required for non-loopback)")
    p_mig.add_argument("--project", default="personal", help="Target Mories Full project (default: personal)")
    p_mig.add_argument("--dry-run", action="store_true", help="Verify bundle and print migration plan without network writes")
    p_mig.add_argument("--allow-insecure-http", action="store_true", help="Explicitly allow HTTP for non-loopback host")
    p_mig.add_argument("--ca-bundle", default="", help="Optional PEM CA bundle path for enterprise HTTPS")

    sub.add_parser("serve", help="Run the 7-tool stdio FastMCP server (requires `pip install mories-lite[mcp]`)")
    args = ap.parse_args(argv)

    db_path = Path(args.db_path).expanduser() if args.db_path else _default_db_path()
    env_crypto = os.environ.get("MORIES_LITE_CRYPTO", "0").strip().lower() in ("1", "true", "yes")
    detected_crypto = _detect_existing_crypto_mode(db_path)
    if args.crypto:
        crypto_enabled = True
    elif env_crypto:
        crypto_enabled = True
    elif detected_crypto is not None:
        crypto_enabled = detected_crypto
    else:
        crypto_enabled = False

    if args.cmd == "doctor":
        deps = {}
        for mod in ("sqlite3", "fastmcp", "cryptography", "numpy", "torch", "transformers", "onnxruntime"):
            try:
                m = importlib.import_module(mod)
                deps[mod] = getattr(m, "__version__", "installed")
            except Exception:
                deps[mod] = None
        print(json.dumps({"ok": True, "python": sys.version.split()[0], "db_path": str(db_path), "deps": deps}, indent=2))
        return 0

    if args.cmd == "calibrate":
        alphas = [float(a.strip()) for a in str(args.alphas).split(",") if a.strip()]
        snap = _resolve_hf_local_snapshot(args.model)
        if snap is None:
            print(
                json.dumps({"ok": False, "error": f"Local offline HF snapshot not found for {args.model!r}"}),
                file=sys.stderr,
            )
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
        print(json.dumps({"ok": True, "out_path": str(Path(args.out).expanduser()), "calibration": saved}, indent=2))
        return 0

    if args.cmd == "migrate":
        res = migrate_bundle_to_full(
            args.in_path,
            full_base_url=args.to_full,
            project=args.project,
            dry_run=bool(args.dry_run),
            allow_insecure_http=bool(args.allow_insecure_http),
            ca_bundle=args.ca_bundle,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "serve":
        if args.db_path:
            os.environ["MORIES_LITE_DB_PATH"] = str(db_path)
        else:
            os.environ.setdefault("MORIES_LITE_DB_PATH", str(db_path))
        if crypto_enabled:
            os.environ["MORIES_LITE_CRYPTO"] = "1"
        try:
            from . import mcp_server
        except ImportError as exc:
            print(json.dumps({"ok": False, "error": "Install optional MCP extra: pip install 'mories-lite[mcp]'", "detail": str(exc)}), file=sys.stderr)
            return 2
        mcp_server.main()
        return 0

    store = MoriesPersonalLiteEngine(db_path=db_path, crypto_enabled=crypto_enabled, local_ml_mode="off")
    try:
        if args.cmd == "init":
            st = store.status()
            print(json.dumps({"ok": True, "initialized": True, "db_path": str(db_path), "status": st}, indent=2))
            return 0
        if args.cmd == "status":
            print(json.dumps(store.status(), indent=2))
            return 0
        if args.cmd == "audit":
            res = audit_store_conflicts(
                store,
                namespace=args.namespace,
                include_experience=bool(args.include_experience),
                auto_link_contradicts=bool(args.auto_link),
                use_nli=bool(args.nli),
                nli_model=args.nli_model,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
        if args.cmd == "wiki-export":
            res = export_markdown_wiki(
                store,
                args.out,
                namespace=args.namespace,
                include_superseded=bool(args.include_superseded),
                allow_plaintext_export=bool(args.allow_plaintext_export),
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
        if args.cmd == "export":
            res = export_bundle_to_file(
                store,
                args.out,
                namespace=args.namespace,
                include_revoked=bool(args.include_revoked),
                allow_plaintext_export=bool(args.allow_plaintext_export),
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
        if args.cmd == "import":
            res = import_bundle_into_lite(
                store,
                args.in_path,
                namespace=(args.namespace or None),
                dry_run=bool(args.dry_run),
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
