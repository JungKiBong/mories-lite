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
import re
import sqlite3
import stat
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

from .dream_audit import audit_store_conflicts
from .hook_waiter import _build_http_opener, validate_http_endpoint
from .importers import _SENSITIVE_NAME_RE, _SKIP_DIRS, _fit_metadata_budget
from .store import (
    ALLOWED_DOC_TYPES,
    ALLOWED_MEMORY_KINDS,
    ALLOWED_REL_TYPES,
    MAX_CONTENT_CHARS,
    _ENC_PREFIX,
    _ID_RE,
    _SENSITIVE_ATTR_KEY_RE,
    _SENSITIVE_VALUE_RE,
    _is_sensitive_attr,
    _parse_iso_utc,
    _validate_namespace,
)

BUNDLE_SCHEMA_VERSION = "mories.personal_lite.export.v2"
_OS_SYSTEM_ROOT_SYMLINKS: frozenset[str] = frozenset({"/var", "/tmp", "/etc"})
MAX_MERGE_DB_BYTES = 256 * 1024 * 1024
MAX_MERGE_ITEMS = 50_000
MAX_MERGE_RELATIONS = MAX_MERGE_ITEMS * 4
_SOURCE_PACK_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]{0,47}\Z")


def _normalize_source_pack(raw: Optional[str], *, fallback: Optional[str] = None) -> Optional[str]:
    if raw is None or not str(raw).strip():
        if fallback is None:
            return None
        raw = fallback
    cleaned = re.sub(r"[^a-z0-9._-]+", "-", str(raw).strip().lower()).strip("._-")[:48]
    if not cleaned or not _SOURCE_PACK_RE.match(cleaned):
        raise ValueError(f"Invalid source_pack name {raw!r}; expected lowercase slug matching [a-z0-9][a-z0-9._-]{{0,47}}")
    return cleaned


def _strip_ctrl(text: str) -> str:
    return "".join(ch for ch in str(text or "") if ord(ch) >= 32 and ord(ch) != 127).strip()


def _sanitize_figure_entry(raw_fig: Any) -> Optional[Dict[str, str]]:
    if not isinstance(raw_fig, Mapping):
        return None
    raw_path = str(raw_fig.get("path") or "")
    if not raw_path or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path):
        return None
    href = raw_path.strip().split("#", 1)[0].split("?", 1)[0].strip()
    if not href or "<" in href or ">" in href or ":" in href or href.startswith(("/", "\\")):
        return None
    unquoted = urllib.parse.unquote(href)
    if (
        any(ord(ch) < 32 or ord(ch) == 127 for ch in unquoted)
        or ":" in unquoted
        or "<" in unquoted
        or ">" in unquoted
        or unquoted.startswith(("/", "\\"))
    ):
        return None
    import posixpath

    norm_raw = posixpath.normpath(href.replace("\\", "/"))
    norm = posixpath.normpath(unquoted.replace("\\", "/"))
    for cand in (norm_raw, norm):
        if not cand or cand in (".", "..") or cand.startswith(("../", "/")):
            return None
    parts = Path(norm).parts
    if not parts:
        return None
    for seg in parts:
        if not seg or seg.startswith(".") or seg.lower() in _SKIP_DIRS or _SENSITIVE_NAME_RE.search(seg):
            return None
    if _SENSITIVE_VALUE_RE.search(norm) or _SENSITIVE_VALUE_RE.search(norm_raw) or _SENSITIVE_ATTR_KEY_RE.search(norm):
        return None
    cap = _strip_ctrl(str(raw_fig.get("caption") or ""))[:120]
    if _SENSITIVE_VALUE_RE.search(cap):
        cap = ""
    out: Dict[str, str] = {"path": norm[:160]}
    if cap:
        out["caption"] = cap
    return out


def _sanitize_imported_metadata(
    raw_meta: Any,
    *,
    orig_id: str,
    source_pack: Optional[str] = None,
    source_db_sha256: Optional[str] = None,
    strict_untrusted: bool = False,
) -> Dict[str, Any]:
    """Allowlist & scrub imported metadata so untrusted packs cannot spoof anchors, leak secrets, or blow 8KB cap."""
    src = raw_meta if isinstance(raw_meta, Mapping) else {}
    strict = strict_untrusted or bool(source_pack)
    meta: Dict[str, Any] = {} if strict else dict(src)

    # Unconditionally overwrite provenance fields (never trust caller-supplied values)
    meta["imported_from_lite_item_id"] = _strip_ctrl(orig_id)[:128]
    if source_pack:
        meta["source_pack"] = source_pack
    if source_db_sha256:
        meta["imported_from_db_sha256"] = source_db_sha256

    # Copy allowlisted safe scalar fields
    dt = _strip_ctrl(str(src.get("doc_type") or "")).lower()
    if dt in ALLOWED_DOC_TYPES:
        meta["doc_type"] = dt
    for key, cap in (("source_file", 200), ("heading", 200), ("profile", 32)):
        val = _strip_ctrl(str(src.get(key) or ""))[:cap]
        if val and not _SENSITIVE_VALUE_RE.search(val):
            meta[key] = val
    for ikey in ("line_start", "line_end", "page"):
        iv = src.get(ikey)
        if isinstance(iv, int) and not isinstance(iv, bool) and 1 <= iv <= 10_000_000:
            meta[ikey] = iv

    # Tags (always preserve pack:<source_pack> by slicing existing tags to <= 19 first)
    tags_raw = src.get("tags")
    clean_tags: List[str] = []
    seen_t: set[str] = set()
    if isinstance(tags_raw, list):
        for t in tags_raw:
            ts = _strip_ctrl(str(t or "")).lstrip("#")[:48]
            if not ts or _SENSITIVE_VALUE_RE.search(ts):
                continue
            if ts.lower() not in seen_t:
                seen_t.add(ts.lower())
                clean_tags.append(ts)
            if len(clean_tags) >= (19 if source_pack else 20):
                break
    if source_pack:
        pack_tag = f"pack:{source_pack}"
        if pack_tag.lower() not in seen_t:
            clean_tags.append(pack_tag)
    if clean_tags:
        meta["tags"] = clean_tags

    # Safe list fields (identifiers, measurements, formulas, wikilinks)
    for lkey, lcap, vcap in (("identifiers", 12, 80), ("measurements", 16, 48), ("formulas", 8, 220), ("wikilinks", 16, 128)):
        raw_lst = src.get(lkey)
        if isinstance(raw_lst, list):
            kept = []
            for entry in raw_lst[:lcap]:
                es = _strip_ctrl(str(entry or ""))[:vcap]
                if es and not _SENSITIVE_VALUE_RE.search(es):
                    kept.append(es)
            if kept:
                meta[lkey] = kept

    # Attributes (scrub sensitive keys & secret values)
    attrs = src.get("attributes")
    if isinstance(attrs, Mapping):
        clean_attrs: Dict[str, str] = {}
        for k, v in list(attrs.items())[:16]:
            ks = _strip_ctrl(str(k or ""))[:48]
            vs = _strip_ctrl(str(v or ""))[:100]
            if ks and vs and not _is_sensitive_attr(ks, vs):
                clean_attrs[ks] = vs
        if clean_attrs:
            meta["attributes"] = clean_attrs
        else:
            meta.pop("attributes", None)
    elif strict:
        meta.pop("attributes", None)

    # Tables (scrub caption, headers, sample_rows against sensitive keys & secret values)
    raw_tables = src.get("tables")
    if isinstance(raw_tables, list):
        clean_tables: List[Dict[str, Any]] = []
        for tbl in raw_tables[:4]:
            if not isinstance(tbl, Mapping):
                continue
            hdrs_raw = tbl.get("headers")
            hdrs = [
                ("" if _SENSITIVE_VALUE_RE.search(hs) else hs)
                for hs in (_strip_ctrl(str(h or ""))[:48] for h in (hdrs_raw[:8] if isinstance(hdrs_raw, list) else []))
            ]
            if not hdrs:
                continue
            t_out: Dict[str, Any] = {"headers": hdrs}
            rc = tbl.get("row_count")
            if isinstance(rc, int) and not isinstance(rc, bool) and rc >= 0:
                t_out["row_count"] = min(rc, 100_000)
            cap_s = _strip_ctrl(str(tbl.get("caption") or ""))[:120]
            if cap_s and not _SENSITIVE_VALUE_RE.search(cap_s):
                t_out["caption"] = cap_s
            srows_raw = tbl.get("sample_rows")
            if isinstance(srows_raw, list):
                srows: List[List[str]] = []
                for row in srows_raw[:3]:
                    if not isinstance(row, list):
                        continue
                    cells = [_strip_ctrl(str(c or ""))[:48] for c in row[:8]]
                    if not any(
                        _is_sensitive_attr(hdrs[ci] if ci < len(hdrs) else "", c)
                        for ci, c in enumerate(cells)
                    ):
                        srows.append(cells)
                if srows:
                    t_out["sample_rows"] = srows
            clean_tables.append(t_out)
        if clean_tables:
            meta["tables"] = clean_tables
        else:
            meta.pop("tables", None)

    # Figures (strict scheme/traversal/dotfile/secret validation)
    raw_figs = src.get("figures")
    if isinstance(raw_figs, list):
        clean_figs: List[Dict[str, str]] = []
        for fig in raw_figs[:8]:
            cf = _sanitize_figure_entry(fig)
            if cf is not None:
                clean_figs.append(cf)
        if clean_figs:
            meta["figures"] = clean_figs
        else:
            meta.pop("figures", None)

    return _fit_metadata_budget(meta)


def _sanitize_working_state_payload(raw_ws: Any) -> Optional[Dict[str, Any]]:
    """Allowlist & budget-bound imported working_state (<= 1,850 B UTF-8, scrubbed of secrets/control chars)."""
    if not isinstance(raw_ws, Mapping):
        return None
    out: Dict[str, Any] = {}
    cur = _strip_ctrl(str(raw_ws.get("current_state") or ""))[:200]
    if cur and not _SENSITIVE_VALUE_RE.search(cur):
        out["current_state"] = cur
    for list_field in ("discovered_rules", "blocked_paths", "next_actions"):
        vals = raw_ws.get(list_field)
        if isinstance(vals, list):
            kept: List[str] = []
            for entry in vals[:8]:
                es = _strip_ctrl(str(entry or ""))[:140]
                if es and not _SENSITIVE_VALUE_RE.search(es):
                    kept.append(es)
            if kept:
                out[list_field] = kept
    if not out:
        return None
    budget = 1_850
    while len(json.dumps(out, ensure_ascii=False, sort_keys=True).encode("utf-8")) > budget:
        shrunk = False
        for k in ("blocked_paths", "discovered_rules", "next_actions"):
            if isinstance(out.get(k), list) and out[k]:
                out[k].pop()
                if not out[k]:
                    out.pop(k, None)
                shrunk = True
                break
        if not shrunk:
            if "current_state" in out and len(out["current_state"]) > 32:
                out["current_state"] = out["current_state"][: len(out["current_state"]) // 2]
            else:
                return None
    return out


def _safe_valid_time(raw: Any) -> Optional[str]:
    if not raw:
        return None
    try:
        return _parse_iso_utc(str(raw), field_name="valid_time")
    except Exception:
        return None


def _safe_subject_id(raw: Any) -> Optional[str]:
    if not raw:
        return None
    s = str(raw).strip()
    return s if (s and _ID_RE.match(s)) else None


def _bounded_import_req_id(prefix: str, pack_norm: Optional[str], orig_id: str) -> str:
    digest = hashlib.sha256(str(orig_id).encode("utf-8")).hexdigest()[:24]
    if pack_norm:
        return f"{prefix}:{pack_norm}:{digest}"
    # Preserve exact legacy idempotency key for clean local backup/restore when orig_id fits _ID_RE
    legacy = f"lite_import:{orig_id}"
    return legacy if _ID_RE.match(legacy) else f"lite_import:{digest}"


def _inspect_regular_file_bytes(path: Path, *, max_bytes: int) -> int:
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(str(path), open_flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Non-regular file (FIFO/device/dir) forbidden: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"File exceeds max size ({max_bytes} bytes): {path}")
        return int(st.st_size)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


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
    """Fail-Closed verification of schema version, structural types, resource caps, and `bundle_sha256`."""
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
    raw_items = bundle.get("items")
    raw_rels = bundle.get("relations")
    raw_ws = bundle.get("working_states")
    items = [] if raw_items is None else raw_items
    rels = [] if raw_rels is None else raw_rels
    wss = [] if raw_ws is None else raw_ws
    if not isinstance(items, list) or not all(isinstance(x, Mapping) for x in items):
        raise ValueError("Invalid export bundle: 'items' must be a list of JSON objects")
    if not isinstance(rels, list) or not all(isinstance(x, Mapping) for x in rels):
        raise ValueError("Invalid export bundle: 'relations' must be a list of JSON objects")
    if not isinstance(wss, list) or not all(isinstance(x, Mapping) for x in wss):
        raise ValueError("Invalid export bundle: 'working_states' must be a list of JSON objects")
    if len(items) > MAX_MERGE_ITEMS:
        raise ValueError(f"Bundle exceeds max items limit ({MAX_MERGE_ITEMS})")
    if len(rels) > MAX_MERGE_RELATIONS:
        raise ValueError(f"Bundle exceeds max relations limit ({MAX_MERGE_RELATIONS})")
    if len(wss) > 200:
        raise ValueError("Bundle exceeds max working_states limit (200)")
    return {
        "ok": True,
        "schema_version": schema,
        "bundle_sha256": computed,
        "namespace": str(bundle.get("namespace") or "default"),
        "items_count": len(items),
        "relations_count": len(rels),
        "working_states_count": len(wss),
    }


def _read_regular_text_bounded(path: Path, *, max_bytes: int = MAX_MERGE_DB_BYTES) -> str:
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(str(path), open_flags)
    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Non-regular file (FIFO/device/dir) forbidden: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"File exceeds max size ({max_bytes} bytes): {path}")
        fd_owned = False
        chunks: List[bytes] = []
        seen = 0
        with os.fdopen(fd, "rb") as fh:
            while True:
                buf = fh.read(65536)
                if not buf:
                    break
                seen += len(buf)
                if seen > max_bytes:
                    raise ValueError(f"File exceeds max size ({max_bytes} bytes): {path}")
                chunks.append(buf)
        return b"".join(chunks).decode("utf-8")
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass


def _load_bundle(bundle_or_path: Mapping[str, Any] | str | os.PathLike[str]) -> Dict[str, Any]:
    if isinstance(bundle_or_path, Mapping):
        data = dict(bundle_or_path)
    else:
        src = _validate_safe_file_path(bundle_or_path, label="bundle_path")
        if not src.is_file():
            raise FileNotFoundError(f"Bundle file not found: {src}")
        data = json.loads(_read_regular_text_bounded(src, max_bytes=MAX_MERGE_DB_BYTES))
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
    source_pack: Optional[str] = None,
    include_working_states: bool = True,
    run_audit: bool = False,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Idempotently import a verified export bundle (JSON knowledge pack) into a local `MoriesLiteStore`."""
    bundle = _load_bundle(bundle_or_path)
    target_ns = _validate_namespace(namespace or str(bundle.get("namespace") or "default"))
    pack_norm = _normalize_source_pack(source_pack) if source_pack else None
    items = [it for it in (bundle.get("items") or []) if str(it.get("state") or "active") == "active"]
    if pack_norm:
        # Shared external packs only import shared_local knowledge (never private drafts)
        items = [it for it in items if str(it.get("visibility") or "shared_local") == "shared_local"]
    items.sort(key=lambda x: (str(x.get("created_at") or ""), str(x.get("item_id") or "")))
    for it in items:
        if str(it.get("content") or "").strip().startswith(_ENC_PREFIX):
            raise ValueError("Refusing to import encrypted ciphertext (ENC_V1:) from bundle")
    relations = list(bundle.get("relations") or [])
    working_states = list(bundle.get("working_states") or []) if include_working_states else []
    for ws in working_states:
        if str(ws.get("summary_markdown") or "").startswith(_ENC_PREFIX):
            raise ValueError("Refusing to import encrypted working_state ciphertext (ENC_V1:) from bundle")

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "namespace": target_ns,
            "source_pack": pack_norm,
            "bundle_sha256": bundle["bundle_sha256"],
            "planned_items": len(items),
            "planned_relations": len(relations),
            "planned_working_states": len(working_states),
        }

    id_map: Dict[str, str] = {}
    imported_new = 0
    replayed = 0
    for it in items:
        orig_id = str(it.get("item_id") or "").strip()
        content = str(it.get("content") or "").strip()
        if not orig_id or not content:
            continue
        if content.startswith(_ENC_PREFIX):
            raise ValueError("Refusing to import encrypted ciphertext (ENC_V1:) from bundle")
        meta = _sanitize_imported_metadata(
            it.get("metadata"),
            orig_id=orig_id,
            source_pack=pack_norm,
            source_db_sha256=(bundle["bundle_sha256"] if pack_norm else None),
            strict_untrusted=bool(pack_norm),
        )
        kind = str(it.get("memory_kind") or "fact").strip().lower()
        if kind not in ALLOWED_MEMORY_KINDS:
            kind = "fact"
        req_id = _bounded_import_req_id("pack_import", pack_norm, orig_id)
        res = store.remember(
            content[:MAX_CONTENT_CHARS],
            namespace=target_ns,
            memory_kind=kind,
            valid_time=_safe_valid_time(it.get("valid_time")),
            subject_id=None if pack_norm else _safe_subject_id(it.get("subject_id")),
            agent_id=(f"pack:{pack_norm}" if pack_norm else str(it.get("agent_id") or "default")),
            session_id=None if pack_norm else it.get("session_id"),
            conversation_id=None if pack_norm else it.get("conversation_id"),
            visibility="shared_local" if pack_norm else str(it.get("visibility") or "shared_local"),
            metadata=meta,
            request_id=req_id,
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
        if not src or not tgt or rtype not in ALLOWED_REL_TYPES:
            relations_skipped += 1
            continue
        try:
            clean_reason = _strip_ctrl(str(rel.get("reason") or ""))[:200] or None
            if clean_reason and _SENSITIVE_VALUE_RE.search(clean_reason):
                clean_reason = None
            rres = store.link_relation(
                source_id=src,
                target_id=tgt,
                rel_type=rtype,
                namespace=target_ns,
                reason=clean_reason,
            )
            if not rres.get("already_active"):
                relations_linked += 1
        except Exception:
            relations_skipped += 1

    ws_restored = 0
    for ws in working_states:
        raw_eids = ws.get("evidence_ids")
        mapped_eids = (
            [id_map[e] for e in raw_eids if isinstance(e, str) and e in id_map]
            if isinstance(raw_eids, list)
            else []
        )
        raw_topic = _strip_ctrl(str(ws.get("topic") or ""))
        if not raw_topic:
            continue
        raw_summary = str(ws.get("summary_markdown") or "")
        if raw_summary.startswith(_ENC_PREFIX):
            raise ValueError("Refusing to import encrypted working_state ciphertext (ENC_V1:) from bundle")
        clean_summary = _strip_ctrl(raw_summary)[:4000] or f"Imported topic ({raw_topic[:64]})"
        clean_ws = _sanitize_working_state_payload(ws.get("working_state")) if pack_norm else ws.get("working_state")
        topic_name = f"pack/{pack_norm}/{raw_topic}"[:128] if pack_norm else raw_topic[:128]
        store.memory_index(
            action="upsert_synthesis",
            namespace=target_ns,
            topic=topic_name,
            summary_markdown=clean_summary,
            working_state=clean_ws,
            evidence_ids=mapped_eids,
        )
        ws_restored += 1

    out: Dict[str, Any] = {
        "ok": True,
        "dry_run": False,
        "namespace": target_ns,
        "source_pack": pack_norm,
        "bundle_sha256": bundle["bundle_sha256"],
        "items_imported": imported_new,
        "items_replayed": replayed,
        "relations_linked": relations_linked,
        "relations_skipped": relations_skipped,
        "working_states_restored": ws_restored,
    }
    if run_audit and not getattr(store, "crypto_enabled", False):
        out["audit"] = audit_store_conflicts(store, namespace=target_ns, auto_link_contradicts=False)
    return out


def _sha256_file_bounded(path: Path, *, max_bytes: int = MAX_MERGE_DB_BYTES) -> str:
    h = hashlib.sha256()
    seen = 0
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(str(path), open_flags)
    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Source DB must be a regular file: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"Source DB exceeds max size ({max_bytes} bytes): {path}")
        fd_owned = False
        with os.fdopen(fd, "rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                seen += len(chunk)
                if seen > max_bytes:
                    raise ValueError(f"Source DB exceeds max size ({max_bytes} bytes): {path}")
                h.update(chunk)
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
    return h.hexdigest()


def merge_lite_db(
    target_store: Any,
    source_db_path: str | os.PathLike[str],
    *,
    source_namespace: str = "default",
    target_namespace: Optional[str] = None,
    source_pack: Optional[str] = None,
    include_working_states: bool = True,
    run_audit: bool = True,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Safely merge another user's/team's Mories Lite SQLite `.db` into `target_store` (strictly read-only, 0-LLM)."""
    src_ns = _validate_namespace(source_namespace)
    tgt_ns = _validate_namespace(target_namespace or src_ns)
    src_path = _validate_safe_file_path(source_db_path, label="source_db_path")
    if not src_path.is_file():
        raise FileNotFoundError(f"Source SQLite DB not found: {src_path}")
    src_resolved = src_path.resolve()

    # Reject symlink/FIFO/oversized sidecars (-wal/-shm/-journal) on BOTH raw and resolved paths
    total_db_bytes = _inspect_regular_file_bytes(src_resolved, max_bytes=MAX_MERGE_DB_BYTES)
    checked_sidecars: set[str] = set()
    for base_p in (src_path, src_resolved):
        for sidecar_suffix in ("-wal", "-shm", "-journal"):
            sidecar = Path(f"{base_p}{sidecar_suffix}")
            skey = str(sidecar)
            if skey in checked_sidecars:
                continue
            checked_sidecars.add(skey)
            if sidecar.is_symlink():
                raise ValueError(f"Refusing source DB with symlink sidecar: {sidecar}")
            if sidecar.exists():
                total_db_bytes += _inspect_regular_file_bytes(sidecar, max_bytes=MAX_MERGE_DB_BYTES)
                if total_db_bytes > MAX_MERGE_DB_BYTES:
                    raise ValueError(f"Source DB + sidecars exceed max merge size ({MAX_MERGE_DB_BYTES} bytes)")

    target_raw = getattr(target_store, "db_path", None)
    if target_raw is not None:
        target_resolved = Path(target_raw).resolve()
        if target_resolved.exists() and os.path.samefile(src_resolved, target_resolved):
            raise ValueError("Refusing to merge a Mories Lite database into itself")

    pack_norm = _normalize_source_pack(source_pack, fallback=src_resolved.stem)
    assert pack_norm is not None
    src_sha256 = _sha256_file_bounded(src_resolved)

    # Open strictly read-only with trusted_schema=OFF so untrusted DB files cannot execute schema triggers/views
    uri = f"file:{urllib.parse.quote(src_resolved.as_posix(), safe='/:')}?mode=ro"
    sconn = sqlite3.connect(uri, uri=True, timeout=5.0)
    sconn.row_factory = sqlite3.Row
    try:
        sconn.execute("PRAGMA query_only = ON")
        sconn.execute("PRAGMA trusted_schema = OFF")
        # Require real plain CREATE TABLE objects (strictly rejecting VIEWs and CREATE VIRTUAL TABLE)
        tables = {
            str(r["name"])
            for r in sconn.execute(
                "SELECT name, sql FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
            if str(r["sql"] or "").lstrip().upper().startswith("CREATE TABLE")
        }
        required_tables = {"lite_meta", "lite_items", "lite_relations"}
        missing = required_tables - tables
        if missing:
            raise ValueError(f"Not a valid Mories Lite database (missing tables: {sorted(missing)})")
        crypto_row = sconn.execute("SELECT v FROM lite_meta WHERE k = 'crypto_enabled'").fetchone()
        if crypto_row is not None and str(crypto_row["v"]).strip().lower() in ("1", "true", "yes"):
            raise ValueError(
                "Refusing to merge encrypted source DB (crypto_enabled=1); export a verified bundle from the owner first"
            )
        if "lite_deks" in tables:
            has_dek = sconn.execute("SELECT 1 FROM lite_deks LIMIT 1").fetchone()
            if has_dek is not None:
                raise ValueError("Refusing to merge encrypted source DB (non-empty lite_deks)")

        raw_items = sconn.execute(
            """
            SELECT item_id, memory_kind, content, valid_time, created_at, subject_id, metadata_json
            FROM lite_items
            WHERE namespace = ? AND state = 'active' AND visibility = 'shared_local'
            ORDER BY created_at ASC, item_id ASC
            LIMIT ?
            """,
            (src_ns, MAX_MERGE_ITEMS + 1),
        ).fetchall()
        if len(raw_items) > MAX_MERGE_ITEMS:
            raise ValueError(f"Source DB exceeds max merge limit ({MAX_MERGE_ITEMS} active shared items)")

        items: List[Dict[str, Any]] = []
        valid_src_ids: set[str] = set()
        for r in raw_items:
            iid = str(r["item_id"] or "").strip()
            content = str(r["content"] or "").strip()
            raw_meta_s = str(r["metadata_json"] or "{}")
            if not iid or not content:
                continue
            if content.startswith(_ENC_PREFIX) or raw_meta_s.startswith(_ENC_PREFIX):
                raise ValueError("Refusing to merge encrypted source DB (ENC_V1 ciphertext detected)")
            try:
                m_obj = json.loads(raw_meta_s)
            except Exception:
                m_obj = {}
            valid_src_ids.add(iid)
            items.append(
                {
                    "item_id": iid,
                    "memory_kind": str(r["memory_kind"] or "fact").strip().lower(),
                    "content": content,
                    "valid_time": r["valid_time"],
                    "subject_id": r["subject_id"],
                    "metadata": m_obj if isinstance(m_obj, Mapping) else {},
                }
            )

        raw_rels = sconn.execute(
            """
            SELECT rel_type, source_id, target_id, reason
            FROM lite_relations
            WHERE namespace = ? AND state = 'active'
            ORDER BY created_at ASC, rel_id ASC
            LIMIT ?
            """,
            (src_ns, MAX_MERGE_RELATIONS),
        ).fetchall()
        relations = [
            {
                "rel_type": str(r["rel_type"] or ""),
                "source_id": str(r["source_id"] or ""),
                "target_id": str(r["target_id"] or ""),
                "reason": str(r["reason"]) if r["reason"] is not None else None,
            }
            for r in raw_rels
            if str(r["rel_type"] or "") in ALLOWED_REL_TYPES
            and str(r["source_id"] or "") in valid_src_ids
            and str(r["target_id"] or "") in valid_src_ids
        ]

        working_states: List[Dict[str, Any]] = []
        if include_working_states and "lite_working_state" in tables:
            ws_rows = sconn.execute(
                """
                SELECT topic, summary_markdown, working_state_json, evidence_ids_json
                FROM lite_working_state
                WHERE namespace = ?
                ORDER BY topic ASC
                LIMIT 200
                """,
                (src_ns,),
            ).fetchall()
            for r in ws_rows:
                topic = _strip_ctrl(str(r["topic"] or ""))
                if not topic:
                    continue
                raw_sum = str(r["summary_markdown"] or "")
                raw_ws_s = str(r["working_state_json"] or "")
                if raw_sum.startswith(_ENC_PREFIX) or raw_ws_s.startswith(_ENC_PREFIX):
                    raise ValueError("Refusing to merge encrypted working_state ciphertext (ENC_V1:)")
                try:
                    ws_val = json.loads(raw_ws_s) if raw_ws_s else None
                except Exception:
                    ws_val = None
                try:
                    eids = json.loads(str(r["evidence_ids_json"] or "[]"))
                except Exception:
                    eids = []
                working_states.append(
                    {
                        "topic": topic,
                        "summary_markdown": _strip_ctrl(raw_sum)[:4000],
                        "working_state": _sanitize_working_state_payload(ws_val),
                        "evidence_ids": [str(e) for e in eids] if isinstance(eids, list) else [],
                    }
                )
    finally:
        sconn.close()

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "source_db": str(src_resolved),
            "source_db_sha256": src_sha256,
            "source_pack": pack_norm,
            "source_namespace": src_ns,
            "target_namespace": tgt_ns,
            "planned_items": len(items),
            "planned_relations": len(relations),
            "planned_working_states": len(working_states),
        }

    id_map: Dict[str, str] = {}
    imported_new = 0
    replayed = 0
    for it in items:
        orig_id = it["item_id"]
        kind = it["memory_kind"] if it["memory_kind"] in ALLOWED_MEMORY_KINDS else "fact"
        meta = _sanitize_imported_metadata(
            it["metadata"],
            orig_id=orig_id,
            source_pack=pack_norm,
            source_db_sha256=src_sha256,
            strict_untrusted=True,
        )
        res = target_store.remember(
            it["content"][:MAX_CONTENT_CHARS],
            namespace=tgt_ns,
            memory_kind=kind,
            valid_time=_safe_valid_time(it["valid_time"]),
            subject_id=None,
            agent_id=f"pack:{pack_norm}",
            visibility="shared_local",
            metadata=meta,
            request_id=_bounded_import_req_id("db_merge", pack_norm, orig_id),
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
        src = id_map.get(rel["source_id"])
        tgt = id_map.get(rel["target_id"])
        if not src or not tgt:
            relations_skipped += 1
            continue
        try:
            rres = target_store.link_relation(
                source_id=src,
                target_id=tgt,
                rel_type=rel["rel_type"],
                namespace=tgt_ns,
                reason=rel["reason"] or f"merged:{pack_norm}",
            )
            if not rres.get("already_active"):
                relations_linked += 1
        except Exception:
            relations_skipped += 1

    ws_merged = 0
    for ws in working_states:
        mapped_eids = [id_map[e] for e in ws["evidence_ids"] if e in id_map]
        namespaced_topic = f"pack/{pack_norm}/{ws['topic']}"[:128]
        target_store.memory_index(
            action="upsert_synthesis",
            namespace=tgt_ns,
            topic=namespaced_topic,
            summary_markdown=ws["summary_markdown"] or f"Imported pack checkpoint ({pack_norm})",
            working_state=ws["working_state"],
            evidence_ids=mapped_eids,
        )
        ws_merged += 1

    out: Dict[str, Any] = {
        "ok": True,
        "dry_run": False,
        "source_db": str(src_resolved),
        "source_db_sha256": src_sha256,
        "source_pack": pack_norm,
        "source_namespace": src_ns,
        "target_namespace": tgt_ns,
        "items_imported": imported_new,
        "items_replayed": replayed,
        "relations_linked": relations_linked,
        "relations_skipped": relations_skipped,
        "working_states_merged": ws_merged,
    }
    if run_audit and not getattr(target_store, "crypto_enabled", False):
        out["audit"] = audit_store_conflicts(target_store, namespace=tgt_ns, auto_link_contradicts=False)
    return out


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
        full_id = str(ing_res.get("item_id") or (ing_res.get("item") or {}).get("item_id") or "").strip()
        if not full_id or not _ID_RE.match(full_id):
            raise RuntimeError(f"Full server ingest returned invalid item_id for lite item {orig_id}")
        id_map[orig_id] = full_id
        ingested_ids.append((orig_id, full_id))

    if ingested_ids:
        _call("POST", "/api/v1/memory/basic/sync", {"project": project})
        for orig_id, full_id in ingested_ids:
            safe_full_id = urllib.parse.quote(full_id, safe="")
            _call(
                "POST",
                f"/api/v1/memory/basic/items/{safe_full_id}/promote",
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
    "merge_lite_db",
    "migrate_bundle_to_full",
    "verify_bundle_integrity",
]
