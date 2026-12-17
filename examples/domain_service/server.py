#!/usr/bin/env python3
"""Runnable Read-Mostly Domain-Sharded Multi-Agent Service Sample (Pure Python Stdlib + Mories Lite).

Demonstrates how to serve multi-user Q&A traffic with Mories Lite by sharding knowledge into
isolated read-only domain SQLite DBs (`hr-policy`, `security-policy`, `approval-flow`):
  - Zero central DB bottleneck (replicate read-only `.db` packs onto each app server's local SSD)
  - DB-level role-based access control (`employee` vs `manager` / `security_admin`)
  - Automatic EN/KO domain routing or explicit `?domain=...` selection
  - Bi-temporal C3 pruning (0% stale leakage) + `as_of` historical policy lookup
  - Exact provenance citations (`source_file:line_start-line_end`, `item_id`)

Quick test (no server needed):
  python examples/domain_service/server.py --demo

Run local HTTP API (loopback 127.0.0.1:8088):
  python examples/domain_service/server.py --port 8088
  curl "http://127.0.0.1:8088/api/ask?q=숙박비+상한&role=employee"
  curl "http://127.0.0.1:8088/api/ask?q=API+key+rotation&role=security_admin"
"""
from __future__ import annotations

import argparse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import shutil
import sys
import tempfile
import urllib.parse
from typing import Any, Dict, List, Mapping, Optional, Sequence

try:
    from mories_lite import MoriesLiteStore
except ModuleNotFoundError:  # Allow running directly from a fresh git clone without pip install
    _repo_src = Path(__file__).resolve().parents[2] / "src"
    if _repo_src.is_dir():
        sys.path.insert(0, str(_repo_src))
    from mories_lite import MoriesLiteStore

# Role -> permitted domain DB slugs (DB-level RBAC enforced in application router)
ROLE_ALLOWED_DOMAINS: Dict[str, tuple[str, ...]] = {
    "employee": ("hr-policy", "approval-flow"),
    "manager": ("hr-policy", "security-policy", "approval-flow"),
    "security_admin": ("hr-policy", "security-policy", "approval-flow"),
}

# Lightweight deterministic EN/KO domain routing keywords
DOMAIN_ROUTING_KEYWORDS: Dict[str, tuple[str, ...]] = {
    "hr-policy": ("hr", "lodging", "travel", "leave", "pto", "working", "hours", "인사", "숙박", "출장", "연차", "근무", "반차"),
    "security-policy": ("security", "laptop", "api", "key", "rotation", "encryption", "ai", "llm", "dlp", "보안", "노트북", "반출", "키", "암호화"),
    "approval-flow": ("approval", "expense", "authority", "sign-off", "signoff", "incident", "p0", "결재", "전결", "경비", "승인", "장애", "선조치"),
}


class DomainAgentRouter:
    """Thread-safe router over isolated read-only Mories Lite domain SQLite DBs.

    Copies pack `.db` files into a private runtime temp directory before opening so source
    `examples/domain_service/packs/*/pack.db` artifacts remain byte-identical (SHA-256 intact).
    """

    def __init__(self, packs_dir: Path) -> None:
        self._packs_dir = Path(packs_dir).resolve()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="mories_domain_svc_")
        self._stores: Dict[str, MoriesLiteStore] = {}
        self._manifests: Dict[str, Dict[str, Any]] = {}

        for slug in ("hr-policy", "security-policy", "approval-flow"):
            pack_db = self._packs_dir / slug / "pack.db"
            manifest_p = self._packs_dir / slug / "manifest.json"
            if not pack_db.is_file():
                raise FileNotFoundError(
                    f"Sample pack missing: {pack_db}. Run `python examples/domain_service/build_sample_packs.py` first."
                )
            runtime_db = Path(self._tmpdir.name) / f"{slug}.db"
            shutil.copy2(pack_db, runtime_db)
            store = MoriesLiteStore(db_path=runtime_db, local_ml_mode="off")
            store.set_read_only(True)
            self._stores[slug] = store
            if manifest_p.is_file():
                self._manifests[slug] = json.loads(manifest_p.read_text(encoding="utf-8"))

    def close(self) -> None:
        for st in self._stores.values():
            try:
                st.close()
            except Exception:
                pass
        self._stores.clear()
        self._tmpdir.cleanup()

    def allowed_domains(self, role: str) -> List[str]:
        clean_role = str(role or "employee").strip().lower()
        return [d for d in ROLE_ALLOWED_DOMAINS.get(clean_role, ()) if d in self._stores]

    def list_domains(self, role: str = "employee") -> Dict[str, Any]:
        clean_role = str(role or "employee").strip().lower()
        allowed = self.allowed_domains(clean_role)
        out: List[Dict[str, Any]] = []
        for slug in allowed:
            m = self._manifests.get(slug) or {}
            st = self._stores[slug].status()
            out.append({
                "domain": slug,
                "title": str(m.get("title") or slug),
                "version": str(m.get("version") or "unknown"),
                "read_only": bool(st.get("read_only", True)),
                "active_items": int(st.get("active_items") or 0),
            })
        return {"ok": True, "role": clean_role, "domains": out}

    def route_domains(self, query: str, *, requested_domain: str, allowed: Sequence[str]) -> List[str]:
        req = str(requested_domain or "auto").strip().lower()
        if req != "auto":
            if req not in self._stores:
                raise ValueError(f"Unknown domain {req!r}; expected one of {sorted(self._stores.keys())} or 'auto'")
            if req not in allowed:
                raise PermissionError(f"Access denied to domain {req!r} for current role")
            return [req]

        q_low = str(query or "").lower()
        matched = [
            slug
            for slug in allowed
            if any(kw in q_low for kw in DOMAIN_ROUTING_KEYWORDS.get(slug, ()))
        ]
        # Fan out to all allowed domains if no specific domain keyword matched
        return matched if matched else list(allowed)

    def ask(
        self,
        query: str,
        *,
        domain: str = "auto",
        role: str = "employee",
        limit: int = 5,
        as_of: Optional[str] = None,
    ) -> Dict[str, Any]:
        q = str(query or "").strip()
        if not q or len(q) > 512:
            raise ValueError("Query 'q' must be 1..512 characters")
        clean_role = str(role or "employee").strip().lower()
        allowed = self.allowed_domains(clean_role)
        if not allowed:
            raise PermissionError(f"Unknown or unauthorized role: {clean_role!r}")

        targets = self.route_domains(q, requested_domain=domain, allowed=allowed)
        top_k = max(1, min(int(limit), 12))
        hits: List[Dict[str, Any]] = []
        for slug in targets:
            res = self._stores[slug].recall(
                q,
                limit=top_k,
                c3_mode="prune_and_hydrate",
                as_of=(str(as_of).strip() or None) if as_of else None,
            )
            for it in res.get("items") or []:
                meta = it.get("metadata") if isinstance(it.get("metadata"), Mapping) else {}
                hits.append({
                    "domain": slug,
                    "score": float(it.get("score") or 0.0),
                    "item_id": str(it.get("item_id") or ""),
                    "content": str(it.get("content") or ""),
                    "valid_time": str(it.get("valid_time") or ""),
                    "source_file": str(meta.get("source_file") or ""),
                    "line_start": meta.get("line_start"),
                    "line_end": meta.get("line_end"),
                    "heading": str(meta.get("heading") or ""),
                })
        hits.sort(key=lambda h: (h["score"], h["valid_time"]), reverse=True)
        return {
            "ok": True,
            "query": q,
            "role": clean_role,
            "routed_domains": targets,
            "as_of": as_of or None,
            "hits_count": len(hits[:top_k]),
            "hits": hits[:top_k],
            "note": "Pass only these Top-K excerpts to your LLM agent (minimal exposure, 0-LLM retrieval).",
        }


def make_handler(router: DomainAgentRouter):
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return  # Keep stdout clean JSON/logs

        def _send_json(self, status: int, payload: Mapping[str, Any]) -> None:
            body = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)

            def _qp(key: str, default: str = "") -> str:
                vals = qs.get(key)
                return str(vals[0]).strip() if vals else default

            try:
                if parsed.path == "/health":
                    self._send_json(HTTPStatus.OK, {"ok": True, "service": "mories-lite-domain-service"})
                    return
                if parsed.path == "/api/domains":
                    self._send_json(HTTPStatus.OK, router.list_domains(role=_qp("role", "employee")))
                    return
                if parsed.path == "/api/ask":
                    lim_raw = _qp("limit", "5")
                    lim = int(lim_raw) if lim_raw.isdigit() else 5
                    res = router.ask(
                        _qp("q"),
                        domain=_qp("domain", "auto"),
                        role=_qp("role", "employee"),
                        limit=lim,
                        as_of=_qp("as_of") or None,
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})
            except PermissionError as exc:
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "forbidden", "detail": str(exc)})
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "bad_request", "detail": str(exc)})
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": type(exc).__name__})

    return _Handler


def run_demo(router: DomainAgentRouter) -> int:
    scenarios = [
        ("1. Employee asks current travel lodging cap (v1 150k pruned -> v2 200k)", "국내 출장 숙박비 상한", "auto", "employee"),
        ("2. Employee asks expense approval authority (routed -> approval-flow)", "경비 전결권 300만원", "auto", "employee"),
        ("3. Security admin asks API key rotation (v1 180d pruned -> v2 90d)", "API key rotation days", "auto", "security_admin"),
        ("4. Cross-domain manager query (overseas trip + laptop export + sign-off)", "해외 출장 노트북 반출 결재 승인", "auto", "manager"),
    ]
    for title, q, dom, role in scenarios:
        res = router.ask(q, domain=dom, role=role, limit=3)
        print(f"\n=== {title} ===")
        print(f"Role={role} | Routed={res['routed_domains']} | Hits={res['hits_count']}")
        for h in res["hits"]:
            print(f"  - [{h['domain']}] ({h['source_file']}:{h['line_start']}-{h['line_end']}) {h['content']}")

    print("\n=== 5. Role-based DB isolation check (employee -> security-policy blocked) ===")
    try:
        router.ask("API key rotation", domain="security-policy", role="employee")
    except PermissionError as exc:
        print(f"  BLOCKED AS EXPECTED: {exc}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Mories Lite Read-Mostly Domain-Sharded Multi-Agent Sample Service")
    ap.add_argument("--packs-dir", default=str(Path(__file__).resolve().parent / "packs"))
    ap.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    ap.add_argument("--port", type=int, default=8088, help="Bind port (default: 8088)")
    ap.add_argument("--demo", action="store_true", help="Run built-in multi-domain demo queries and exit")
    args = ap.parse_args()

    router = DomainAgentRouter(Path(args.packs_dir))
    try:
        if args.demo:
            return run_demo(router)
        srv = ThreadingHTTPServer((args.host, int(args.port)), make_handler(router))
        print(f"Mories Lite Domain Service listening on http://{args.host}:{args.port} (read-only domain shards)")
        print("Try: /api/domains?role=manager  or  /api/ask?q=숙박비+상한&role=employee")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
    finally:
        router.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
