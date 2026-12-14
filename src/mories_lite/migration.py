"""Backup, Restore, and Idempotent Lite -> Full Migration for Mories Lite.

Supports:
  1. `export_bundle_to_file`: Atomic SHA-256-sealed JSON export (`mories.personal_lite.export.v2`)
     with fail-closed protection against accidental plaintext export from encrypted DBs.
  2. `verify_bundle_integrity`: Canonical SHA-256 verification before import or migration.
  3. `import_bundle_into_lite`: Idempotent restore into a local `MoriesLiteStore` preserving
     active items, `SUPERSEDES`/`CONTRADICTS` DAG edges, and `working_state` topic checkpoints.
  4. `migrate_bundle_to_full`: Idempotent 3-step promotion (`ingest -> sync -> promote`),
     relation edge replay, and `working_state` transfer to a Mories Full server over HTTPS
     (redirect-blocked, `--dry-run` supported, API key passed via env `MORIES_API_KEY` only).
"""
from __future__ import annotations

from collections.abc import Mapping
import hashlib
import json
import os
from pathlib import Path
import tempfile
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

from .hook_waiter import _build_http_opener, validate_http_endpoint

BUNDLE_SCHEMA_VERSION = "mories.personal_lite.export.v2"
_OS_SYSTEM_ROOT_SYMLINKS: frozenset[str] = frozenset({"/var", "/tmp", "/etc"})


def _validate_safe_file_path(path: str | os.PathLike[str], *, label: str) -> Path:
    p = Path(path).expanduser()
    if ".." in p.parts:
        raise ValueError(f"Path traversal '..' is forbidden in {label}: {p}")
    if p.is_symlink():
        raise ValueError(f"Symlink target is forbidden in {label}: {p}")
    for anc in p.parents:
        if str(anc) in _OS_SYSTEM_ROOT_SYMLINKS:
            continue
        if anc.is_symlink():
            raise ValueError(f"Symlink parent directory is forbidden in {label}: {anc}")
    return p


def _canonical_bundle_sha256(bundle: Mapping[str, Any]) -> str:
    body = {k: v for k, v in bundle.items() if k != "bundle_sha256"}
    canon = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def verify_bundle_integrity(bundle: Mapping[str, Any]) -> Dict[str, Any]:
    """Fail-Closed verification of schema version and `bundle_sha256`."""
    if not isinstance(bundle, Mapping):
        raise ValueError("Export bundle must be a JSON object")
    schema = str(bundle.get("schema_version") or "")
    if schema != BUNDLE_SCHEMA_VERSION:
        raise ValueError(f"Unsupported bundle schema_version {schema!r}; expected {BUNDLE_SCHEMA_VERSION!r}")
    declared = str(bundle.get("bundle_sha256") or "").strip().lower()
    if not declared:
        raise ValueError("Missing bundle_sha256 in export bundle")
    computed = _canonical_bundle_sha256(bundle)
    if declared != computed:
        raise ValueError(
            f"Bundle integrity check failed (bundle_sha256 mismatch: expected {computed[:16]}..., got {declared[:16]}...)"
        )
    return {
        "ok": True,
        "schema_version": schema,
        "bundle_sha256": computed,
        "namespace": str(bundle.get("namespace") or "default"),
        "items_count": len(bundle.get("items") or ()),
        "relations_count": len(bundle.get("relations") or ()),
        "working_states_count": len(bundle.get("working_states") or ()),
    }


def _load_bundle(bundle_or_path: Mapping[str, Any] | str | os.PathLike[str]) -> Dict[str, Any]:
    if isinstance(bundle_or_path, Mapping):
        data = dict(bundle_or_path)
    else:
        src = _validate_safe_file_path(bundle_or_path, label="bundle_path")
        if not src.is_file():
            raise FileNotFoundError(f"Bundle file not found: {src}")
        data = json.loads(src.read_text(encoding="utf-8"))
    verify_bundle_integrity(data)
    return data


def export_bundle_to_file(
    store: Any,
    out_path: str | os.PathLike[str],
    *,
    namespace: str = "default",
    include_revoked: bool = False,
    viewer_agent_id: Optional[str] = None,
    allow_plaintext_export: bool = False,
) -> Dict[str, Any]:
    """Export a Mories Lite namespace atomically to a SHA-256-sealed JSON bundle file."""
    if getattr(store, "crypto_enabled", False) and not allow_plaintext_export:
        raise ValueError(
            "Refusing to export decrypted plaintext JSON bundle from a crypto_enabled=True store "
            "without explicit allow_plaintext_export=True"
        )
    target = _validate_safe_file_path(out_path, label="out_path")
    bundle = store.export_bundle(
        namespace=namespace,
        include_revoked=bool(include_revoked),
        viewer_agent_id=viewer_agent_id,
    )
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".mories_bundle_", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(bundle, fh, ensure_ascii=False, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return {
        "ok": True,
        "out_path": str(target),
        "schema_version": bundle["schema_version"],
        "namespace": bundle["namespace"],
        "bundle_sha256": bundle["bundle_sha256"],
        "items_count": len(bundle.get("items") or ()),
        "relations_count": len(bundle.get("relations") or ()),
        "working_states_count": len(bundle.get("working_states") or ()),
    }


def import_bundle_into_lite(
    store: Any,
    bundle_or_path: Mapping[str, Any] | str | os.PathLike[str],
    *,
    namespace: Optional[str] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Idempotently import a verified export bundle into a local `MoriesLiteStore`."""
    bundle = _load_bundle(bundle_or_path)
    target_ns = namespace or str(bundle.get("namespace") or "default")
    items = [it for it in (bundle.get("items") or []) if str(it.get("state") or "active") == "active"]
    items.sort(key=lambda x: (str(x.get("created_at") or ""), str(x.get("item_id") or "")))
    relations = list(bundle.get("relations") or [])
    working_states = list(bundle.get("working_states") or [])

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "namespace": target_ns,
            "bundle_sha256": bundle["bundle_sha256"],
            "planned_items": len(items),
            "planned_relations": len(relations),
            "planned_working_states": len(working_states),
        }

    id_map: Dict[str, str] = {}
    imported_new = 0
    replayed = 0
    for it in items:
        orig_id = str(it["item_id"])
        meta = dict(it.get("metadata") or {})
        meta.setdefault("imported_from_lite_item_id", orig_id)
        res = store.remember(
            str(it.get("content") or ""),
            namespace=target_ns,
            memory_kind=str(it.get("memory_kind") or "fact"),
            valid_time=it.get("valid_time"),
            subject_id=it.get("subject_id"),
            agent_id=str(it.get("agent_id") or "default"),
            session_id=it.get("session_id"),
            conversation_id=it.get("conversation_id"),
            visibility=str(it.get("visibility") or "shared_local"),
            metadata=meta,
            request_id=f"lite_import:{orig_id}",
            detect_lineage_hints=False,
        )
        id_map[orig_id] = str(res["item_id"])
        if res.get("idempotent_replay"):
            replayed += 1
        else:
            imported_new += 1

    relations_linked = 0
    relations_skipped = 0
    for rel in relations:
        src = id_map.get(str(rel.get("source_id") or ""))
        tgt = id_map.get(str(rel.get("target_id") or ""))
        rtype = str(rel.get("rel_type") or "")
        if not src or not tgt or rtype not in ("SUPERSEDES", "CONTRADICTS"):
            relations_skipped += 1
            continue
        rres = store.link_relation(
            source_id=src,
            target_id=tgt,
            rel_type=rtype,
            namespace=target_ns,
            reason=rel.get("reason"),
        )
        if not rres.get("already_active"):
            relations_linked += 1

    ws_restored = 0
    for ws in working_states:
        mapped_eids = [id_map[e] for e in (ws.get("evidence_ids") or []) if e in id_map]
        store.memory_index(
            action="upsert_synthesis",
            namespace=target_ns,
            topic=str(ws.get("topic") or ""),
            summary_markdown=str(ws.get("summary_markdown") or ""),
            working_state=ws.get("working_state"),
            evidence_ids=mapped_eids,
        )
        ws_restored += 1

    return {
        "ok": True,
        "dry_run": False,
        "namespace": target_ns,
        "bundle_sha256": bundle["bundle_sha256"],
        "items_imported": imported_new,
        "items_replayed": replayed,
        "relations_linked": relations_linked,
        "relations_skipped": relations_skipped,
        "working_states_restored": ws_restored,
    }


def _default_http_json_request(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    api_key: str,
    payload: Mapping[str, Any],
    timeout_sec: float = 20.0,
) -> Dict[str, Any]:
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method=method.upper(),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-API-Key": api_key,
        },
    )
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            raw = resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {"ok": True}
    except urllib.error.HTTPError as exc:
        err_body = exc.read(4096).decode("utf-8", errors="replace") if exc.fp else ""
        raise RuntimeError(f"Full server HTTP {exc.code} on {url}: {err_body[:240]}") from None


def migrate_bundle_to_full(
    bundle_or_path: Mapping[str, Any] | str | os.PathLike[str],
    *,
    full_base_url: str,
    api_key: str = "",
    project: str = "personal",
    dry_run: bool = False,
    allow_insecure_http: bool = False,
    ca_bundle: str = "",
    http_request_fn: Optional[Callable[[str, str, Dict[str, Any]], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Idempotently migrate a verified Lite export bundle into a Mories Full server.

    Executes the canonical 3-step durability workflow (`ingest -> sync -> promote`),
    replays `SUPERSEDES`/`CONTRADICTS` relations with mapped IDs, and transfers `working_state`
    topic syntheses.
    """
    bundle = _load_bundle(bundle_or_path)
    base_url = validate_http_endpoint(full_base_url, allow_insecure_http=allow_insecure_http).rstrip("/")
    items = [it for it in (bundle.get("items") or []) if str(it.get("state") or "active") == "active"]
    items.sort(key=lambda x: (str(x.get("created_at") or ""), str(x.get("item_id") or "")))
    relations = list(bundle.get("relations") or [])
    working_states = list(bundle.get("working_states") or [])

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "target_url": base_url,
            "project": project,
            "bundle_sha256": bundle["bundle_sha256"],
            "planned_items": len(items),
            "planned_relations": len(relations),
            "planned_working_states": len(working_states),
        }

    eff_key = (api_key or os.environ.get("MORIES_API_KEY", "")).strip()
    if not eff_key and http_request_fn is None:
        raise ValueError("MORIES_API_KEY environment variable (or api_key parameter) is required for live migration")

    opener = _build_http_opener(ca_bundle) if http_request_fn is None else None

    def _call(method: str, path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        url = f"{base_url}{path}"
        if http_request_fn is not None:
            return http_request_fn(method, url, payload)
        assert opener is not None
        return _default_http_json_request(opener, method, url, eff_key, payload)

    id_map: Dict[str, str] = {}
    ingested_ids: List[Tuple[str, str]] = []
    for it in items:
        orig_id = str(it["item_id"])
        meta = dict(it.get("metadata") or {})
        meta["migrated_from_mories_lite"] = True
        meta["lite_item_id"] = orig_id
        ing_res = _call(
            "POST",
            "/api/v1/memory/basic/ingest",
            {
                "project": project,
                "request_id": f"lite_migrate:{orig_id}",
                "content": str(it.get("content") or ""),
                "memory_kind": str(it.get("memory_kind") or "fact"),
                "valid_time": it.get("valid_time"),
                "metadata": meta,
            },
        )
        full_id = str(ing_res.get("item_id") or (ing_res.get("item") or {}).get("item_id") or "")
        if not full_id:
            raise RuntimeError(f"Full server ingest did not return item_id for lite item {orig_id}")
        id_map[orig_id] = full_id
        ingested_ids.append((orig_id, full_id))

    if ingested_ids:
        _call("POST", "/api/v1/memory/basic/sync", {"project": project})
        for orig_id, full_id in ingested_ids:
            _call(
                "POST",
                f"/api/v1/memory/basic/items/{full_id}/promote",
                {
                    "project": project,
                    "expected_revision": 1,
                    "request_id": f"promote:lite_migrate:{orig_id}",
                },
            )

    relations_linked = 0
    relations_skipped = 0
    for rel in relations:
        src = id_map.get(str(rel.get("source_id") or ""))
        tgt = id_map.get(str(rel.get("target_id") or ""))
        rtype = str(rel.get("rel_type") or "")
        if not src or not tgt or rtype not in ("SUPERSEDES", "CONTRADICTS"):
            relations_skipped += 1
            continue
        _call(
            "POST",
            "/api/v1/memory/basic/relations/link",
            {
                "project": project,
                "source_id": src,
                "target_id": tgt,
                "rel_type": rtype,
                "reason": rel.get("reason") or "migrated_from_mories_lite",
            },
        )
        relations_linked += 1

    ws_migrated = 0
    for ws in working_states:
        mapped_eids = [id_map[e] for e in (ws.get("evidence_ids") or []) if e in id_map]
        _call(
            "POST",
            "/api/v1/memory/basic/index",
            {
                "project": project,
                "action": "upsert_synthesis",
                "topic": str(ws.get("topic") or ""),
                "summary_markdown": str(ws.get("summary_markdown") or ""),
                "working_state": ws.get("working_state"),
                "evidence_ids": mapped_eids,
            },
        )
        ws_migrated += 1

    return {
        "ok": True,
        "dry_run": False,
        "target_url": base_url,
        "project": project,
        "bundle_sha256": bundle["bundle_sha256"],
        "items_migrated": len(ingested_ids),
        "relations_linked": relations_linked,
        "relations_skipped": relations_skipped,
        "working_states_migrated": ws_migrated,
        "id_map_count": len(id_map),
    }


__all__ = [
    "BUNDLE_SCHEMA_VERSION",
    "export_bundle_to_file",
    "import_bundle_into_lite",
    "migrate_bundle_to_full",
    "verify_bundle_integrity",
]
