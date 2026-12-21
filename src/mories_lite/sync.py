"""Incremental 0-LLM multi-wiki sync engine and zombie-free zero-write background watcher.

Key design guarantees:
- Strictly O(N) chunk-level `SUPERSEDES` / `revoke` updates with monotonic per-file `file_rev`
  (zero cyclic `SUPERSEDES` crashes on `git revert` and full `as_of` time-travel fidelity).
- No cross-file content dedup during sync (prevents silent data loss on `a.md -> b.md` renames).
- Deletion/revocation pass is hard-blocked whenever `snapshot.is_complete` is False.
- Atomic per-file SQLite commit (`engine.apply_sync_file_delta`) with all I/O & parsing outside locks.
- Zero-Write Idle Poll Invariant: idle watcher ticks perform 0 SQLite opens, 0 WAL writes,
  and 0 `watch.state.json` rewrites.
- Kernel `fcntl.flock` + `0o600` `.watch.stop` token sentinel prevents PID-reuse mis-kills.
"""

from __future__ import annotations

from collections import deque
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.parse
from typing import Any, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

from .dream_audit import audit_store_conflicts
from .importers import (
    MAX_IMPORT_FILES,
    parse_wiki_document_text,
)
from .pack import https_request_pinned
from .pipeline import (
    _content_sha256,
    _extract_existing_db_index,
    _resolve_relation_target_ids,
)
from .projects import (
    _reject_symlinks_in_path,
    init_project,
    project_db_path,
    resolve_lite_home,
    validate_project_slug,
)
from .sources import (
    HttpRequester,
    RemoteEntry,
    SourceSyncError,
    SyncSnapshot,
    build_adapter,
    load_sources,
    sanitize_error_text,
    sources_registry_path,
    validate_source_id,
)
from .store import (
    MoriesPersonalLiteEngine,
    PersonalLiteError,
    PersonalLiteValidationError,
    _now_utc_iso,
)

WATCH_STATE_SCHEMA_VERSION = "mories.lite.watch_state.v1"
MAX_WATCH_LOG_BYTES = 2 * 1024 * 1024


def _rel_path_sha256(rel_posix: str) -> str:
    return hashlib.sha256(str(rel_posix).encode("utf-8")).hexdigest()


def _normalize_text_sha256(raw_text: str) -> str:
    norm = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    if norm.startswith("\ufeff"):
        norm = norm[1:]
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def _peek_db_sync_state_readonly(
    db_path: Path,
    *,
    source_id: str,
    namespace: str = "default",
) -> Dict[str, Any]:
    """Read `read_only`, `crypto_enabled`, `sync_source:<id>`, and tracked files strictly read-only (`?mode=ro`).

    Never creates or writes `.db` or `-wal` files (Zero-Write Idle Poll Invariant).
    """
    info: Dict[str, Any] = {
        "exists": False,
        "read_only": False,
        "crypto_enabled": False,
        "cursor": {},
        "last_meta": {},
        "files": {},          # rel_path_hash -> row dict (active 'synced' only)
        "deleted_revs": {},   # rel_path_hash -> file_rev (for deleted rows)
    }
    if not db_path.exists():
        return info
    info["exists"] = True
    quoted = urllib.parse.quote(str(db_path.resolve()), safe="/:")
    conn = sqlite3.connect(f"file:{quoted}?mode=ro", uri=True, timeout=2.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA query_only = ON")
        conn.execute("PRAGMA trusted_schema = OFF")
        tables = {
            str(r[0])
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "lite_meta" in tables:
            for k, v in conn.execute("SELECT k, v FROM lite_meta").fetchall():
                ks = str(k)
                vs = str(v)
                if ks == "read_only":
                    info["read_only"] = vs == "1"
                elif ks == "crypto_enabled":
                    info["crypto_enabled"] = vs == "1"
                elif ks == f"sync_source:{source_id}":
                    try:
                        obj = json.loads(vs)
                        if isinstance(obj, dict):
                            info["last_meta"] = obj
                            cur = obj.get("cursor")
                            if isinstance(cur, dict):
                                info["cursor"] = cur
                    except json.JSONDecodeError:
                        pass
        if "lite_sync_files" in tables and not info["crypto_enabled"]:
            rows = conn.execute(
                "SELECT rel_path_hash, rel_path, remote_etag, content_sha256, size_bytes, "
                "file_rev, chunks_json, state, updated_at "
                "FROM lite_sync_files WHERE namespace = ? AND source_id = ?",
                (namespace, source_id),
            ).fetchall()
            for r in rows:
                ph = str(r["rel_path_hash"])
                st = str(r["state"] or "synced")
                if st == "synced":
                    try:
                        chunks = json.loads(str(r["chunks_json"] or "[]"))
                        if not isinstance(chunks, list):
                            chunks = []
                    except json.JSONDecodeError:
                        chunks = []
                    info["files"][ph] = {
                        "rel_path_hash": ph,
                        "rel_path": str(r["rel_path"]),
                        "remote_etag": str(r["remote_etag"] or ""),
                        "content_sha256": str(r["content_sha256"] or ""),
                        "size_bytes": int(r["size_bytes"] or 0),
                        "file_rev": int(r["file_rev"] or 1),
                        "chunks": chunks,
                        "state": st,
                        "updated_at": str(r["updated_at"] or ""),
                    }
                else:
                    info["deleted_revs"][ph] = int(r["file_rev"] or 1)
    finally:
        conn.close()
    return info


@contextmanager
def _per_source_sync_lock(source_id: str, *, home: Optional[str | Path] = None) -> Iterator[bool]:
    """Acquire non-blocking per-source flock so manual `sync`, `prime --sync`, and `watch` never race."""
    base = resolve_lite_home(home)
    base.mkdir(parents=True, exist_ok=True)
    lock_path = base / f".sync_{source_id}.lock"
    _reject_symlinks_in_path(lock_path, label="source sync lock")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(lock_path), flags, 0o600)
    acquired = False
    try:
        if fcntl is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
            except BlockingIOError:
                acquired = False
        else:
            acquired = True
        yield acquired
    finally:
        if acquired and fcntl is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


def _plan_chunk_transitions(
    *,
    source_id: str,
    rel_path_hash: str,
    file_rev: int,
    old_chunks: Sequence[Mapping[str, Any]],
    new_records: Sequence[Any],
    deprecated_file: bool = False,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Tuple[int, str, str]], List[str]]:
    """Compute bounded O(N) chunk transitions `(new_chunks, kept_chunks, supersedes_pairs, revoke_ids)`.

    - Unchanged chunks (exact same-file `content_sha256` multiset match) stay untouched (`kept_chunks`).
    - Changed/added chunks get `file_rev`-scoped `request_id` (prevents `git revert` cycles).
    - Removed old chunks get at most 1 `SUPERSEDES` edge each when `new_chunks` is non-empty,
      or `revoke_item` when a section is purely deleted / file becomes empty or deprecated.
    """
    active_old = [dict(c) for c in old_chunks if str(c.get("item_id") or "").strip()]
    if deprecated_file or not new_records:
        return [], [], [], [str(c["item_id"]) for c in active_old]

    old_by_sha: Dict[str, deque[Dict[str, Any]]] = {}
    for oc in active_old:
        sha = str(oc.get("content_sha256") or "")
        if sha:
            old_by_sha.setdefault(sha, deque()).append(oc)

    kept_chunks: List[Dict[str, Any]] = []
    kept_old_ids: set[str] = set()
    unmatched_new_recs: List[Any] = []

    for rec in new_records:
        csha = _content_sha256(rec.content)
        q = old_by_sha.get(csha)
        if q:
            matched_old = q.popleft()
            oid = str(matched_old["item_id"])
            kept_old_ids.add(oid)
            kept_chunks.append({
                "chunk_index": int(rec.chunk_index),
                "item_id": oid,
                "content_sha256": csha,
                "heading": str(rec.metadata.get("heading") or "")[:200],
            })
        else:
            unmatched_new_recs.append((rec, csha))

    removed_old = [oc for oc in active_old if str(oc["item_id"]) not in kept_old_ids]

    new_chunks: List[Dict[str, Any]] = []
    for rec, csha in unmatched_new_recs:
        req_id = f"sync:{source_id}:{rel_path_hash[:16]}:r{file_rev}:{int(rec.chunk_index)}:{csha[:12]}"
        new_chunks.append({
            "chunk_index": int(rec.chunk_index),
            "content": rec.content,
            "memory_kind": rec.memory_kind,
            "valid_time": rec.valid_time,
            "subject_id": rec.subject_id,
            "metadata": rec.metadata,
            "request_id": req_id,
            "heading": str(rec.metadata.get("heading") or "")[:200],
            "content_sha256": csha,
            "_rec": rec,
        })

    supersedes_pairs: List[Tuple[int, str, str]] = []
    revoke_ids: List[str] = []

    if removed_old:
        if not new_chunks:
            # Pure section deletion with remaining chunks unchanged -> revoke removed chunks cleanly
            revoke_ids = [str(oc["item_id"]) for oc in removed_old]
        else:
            claimed_new: set[int] = set()
            claimed_old: set[str] = set()
            reason = f"sync_modify:{source_id}"

            # Pass A: exact normalized heading 1:1 match
            for old_c in removed_old:
                oid = str(old_c["item_id"])
                oh = str(old_c.get("heading") or "").strip().lower()
                if not oh:
                    continue
                for npos, nc in enumerate(new_chunks):
                    if npos in claimed_new:
                        continue
                    if str(nc["heading"]).strip().lower() == oh:
                        supersedes_pairs.append((npos, oid, reason))
                        claimed_new.add(npos)
                        claimed_old.add(oid)
                        break

            # Pass B: exact chunk_index match
            for old_c in removed_old:
                oid = str(old_c["item_id"])
                if oid in claimed_old:
                    continue
                oidx = int(old_c.get("chunk_index", -1))
                for npos, nc in enumerate(new_chunks):
                    if npos in claimed_new:
                        continue
                    if int(nc["chunk_index"]) == oidx:
                        supersedes_pairs.append((npos, oid, reason))
                        claimed_new.add(npos)
                        claimed_old.add(oid)
                        break

            # Pass C: positional or primary anchor (`new_chunks[0]`) — strictly 1 edge per removed old chunk (O(N))
            unclaimed_new_positions = [i for i in range(len(new_chunks)) if i not in claimed_new]
            pos_ptr = 0
            for old_c in removed_old:
                oid = str(old_c["item_id"])
                if oid in claimed_old:
                    continue
                if pos_ptr < len(unclaimed_new_positions):
                    npos = unclaimed_new_positions[pos_ptr]
                    pos_ptr += 1
                else:
                    npos = 0
                supersedes_pairs.append((npos, oid, reason))
                claimed_old.add(oid)

    return new_chunks, kept_chunks, supersedes_pairs, revoke_ids


def _build_same_source_active_index(
    engine: MoriesPersonalLiteEngine,
    *,
    source_id: str,
    namespace: str,
) -> Tuple[Dict[str, List[str]], Dict[str, List[str]], Dict[str, str]]:
    """Index ONLY non-superseded active items belonging to `source_id` (prevents cross-source SUPERSEDES hijacking)."""
    from .pipeline import _norm_ref_variants

    exact_keys: Dict[str, List[str]] = {}
    norm_keys: Dict[str, List[str]] = {}
    id_to_doc: Dict[str, str] = {}
    conn = engine._require_conn()
    with engine._lock:
        sup_targets = {
            str(r["target_id"])
            for r in conn.execute(
                "SELECT target_id FROM lite_relations WHERE namespace = ? AND rel_type = 'SUPERSEDES' AND state = 'active'",
                (namespace,),
            ).fetchall()
        }
        visible = engine._fetch_visible_items_locked(
            conn, namespace, viewer_agent_id="sync", include_all_visibilities=False
        )
    for it in visible:
        iid = str(it.get("item_id") or "")
        if not iid or iid in sup_targets:
            continue
        meta = it.get("metadata") if isinstance(it.get("metadata"), Mapping) else {}
        if str(meta.get("source_id") or "") != source_id:
            continue
        sf = str(meta.get("source_file") or "")
        rel_raw = str(meta.get("source_rel_path") or sf)
        id_to_doc[iid] = sf.lower()
        p = Path(rel_raw)
        cands = [
            sf.lower(),
            rel_raw.lower(),
            p.with_suffix("").as_posix().lower(),
            p.stem.lower(),
            str(meta.get("heading") or "").strip().lower(),
        ]
        for ident in (meta.get("identifiers") or []):
            cands.append(str(ident).strip().lower())
        for k in cands:
            if not k:
                continue
            lst = exact_keys.setdefault(k, [])
            if iid not in lst:
                lst.append(iid)
            for nv in _norm_ref_variants(k):
                nl = norm_keys.setdefault(nv, [])
                if iid not in nl:
                    nl.append(iid)
    return exact_keys, norm_keys, id_to_doc


def sync_source(
    source_id: str,
    *,
    home: Optional[str | Path] = None,
    dry_run: bool = False,
    force_rehash: bool = False,
    run_audit: Optional[bool] = None,
    http_request: HttpRequester = https_request_pinned,
    max_files: int = MAX_IMPORT_FILES,
    timeout_sec: Optional[float] = None,
    source_cfg_override: Optional[Mapping[str, Any]] = None,
    db_path_override: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run one 0-LLM incremental sync cycle for `source_id` (Zero-Write when unchanged)."""
    t0 = time.monotonic()
    sid = validate_source_id(source_id)
    if source_cfg_override is not None:
        cfg = dict(source_cfg_override)
    else:
        all_sources = load_sources(home=home)
        if sid not in all_sources:
            raise PersonalLiteValidationError(f"Unknown wiki source {sid!r}")
        cfg = dict(all_sources[sid])

    project = validate_project_slug(str(cfg.get("project") or "personal"), allow_personal=True)
    namespace = str(cfg.get("namespace") or "default")
    profile = str(cfg.get("profile") or "obsidian").strip().lower()
    default_kind = str(cfg.get("default_kind") or "fact").strip().lower()
    do_audit = bool(cfg.get("auto_audit", False)) if run_audit is None else bool(run_audit)
    db_path = db_path_override if db_path_override is not None else project_db_path(project, home=home)

    with _per_source_sync_lock(sid, home=home) as locked:
        if not locked:
            return {
                "ok": True,
                "source_id": sid,
                "project": project,
                "skipped": "sync_in_progress",
                "duration_ms": int((time.monotonic() - t0) * 1000),
            }

        # 1) Strictly read-only pre-flight peek BEFORE any network I/O or engine write tx
        peek = _peek_db_sync_state_readonly(db_path, source_id=sid, namespace=namespace)
        if peek["read_only"]:
            raise PersonalLiteValidationError(
                f"Target project {project!r} is read-only; refusing sync for source {sid!r} before remote fetch"
            )

        prev_cursor = dict(peek["cursor"])
        prev_files: Dict[str, Dict[str, Any]] = dict(peek["files"])
        deleted_revs: Dict[str, int] = dict(peek["deleted_revs"])
        crypto_enabled = bool(peek["crypto_enabled"])

        # For crypto-enabled DBs, we must decrypt `lite_sync_files` using the engine (only when DB exists)
        crypto_engine: Optional[MoriesPersonalLiteEngine] = None
        try:
            if crypto_enabled and peek["exists"]:
                crypto_engine = MoriesPersonalLiteEngine(db_path=db_path, local_ml_mode="off", crypto_enabled=True)
                all_rows = crypto_engine.get_sync_files(sid, namespace=namespace, include_deleted=True)
                prev_files = {ph: r for ph, r in all_rows.items() if r["state"] == "synced"}
                deleted_revs = {ph: int(r["file_rev"]) for ph, r in all_rows.items() if r["state"] != "synced"}

            adapter = build_adapter(cfg, http_request=http_request, max_files=max_files, timeout_sec=timeout_sec)
            snap: SyncSnapshot = adapter.list_entries(prev_cursor)

            # Fast zero-write exit for 304 Not Modified
            if snap.not_modified:
                return {
                    "ok": True,
                    "source_id": sid,
                    "project": project,
                    "namespace": namespace,
                    "dry_run": bool(dry_run),
                    "not_modified": True,
                    "is_complete": True,
                    "added": 0,
                    "modified": 0,
                    "renamed": 0,
                    "deleted": 0,
                    "unchanged": len(prev_files),
                    "chunks_created": 0,
                    "chunks_superseded": 0,
                    "chunks_revoked": 0,
                    "relations_linked": 0,
                    "duration_ms": int((time.monotonic() - t0) * 1000),
                }

            # Classify files against tracked active `prev_files`
            add_entries: Dict[str, RemoteEntry] = {}       # ph -> RemoteEntry
            candidate_mod: Dict[str, RemoteEntry] = {}     # ph -> RemoteEntry
            unchanged_count = 0
            seen_hashes: set[str] = set()

            for rel_posix, entry in sorted(snap.entries.items()):
                ph = _rel_path_sha256(rel_posix)
                seen_hashes.add(ph)
                prev = prev_files.get(ph)
                if prev is None:
                    add_entries[ph] = entry
                elif (
                    not force_rehash
                    and entry.remote_etag
                    and entry.remote_etag == prev["remote_etag"]
                    and entry.size_bytes == prev["size_bytes"]
                ):
                    unchanged_count += 1
                else:
                    candidate_mod[ph] = entry

            # Deletions are HARD-BLOCKED unless `snap.is_complete` is True
            delete_hashes: List[str] = []
            if snap.is_complete:
                for ph in sorted(prev_files.keys()):
                    if ph not in seen_hashes:
                        delete_hashes.append(ph)

            # Fast zero-write exit when nothing changed at all
            if not add_entries and not candidate_mod and not delete_hashes:
                # If this is the first sync with an empty folder or new cursor, record cursor only if changed
                cursor_changed = bool(snap.next_cursor and snap.next_cursor != prev_cursor)
                if not dry_run and cursor_changed and peek["exists"]:
                    eng_c = crypto_engine or MoriesPersonalLiteEngine(
                        db_path=db_path, local_ml_mode="off", crypto_enabled=crypto_enabled
                    )
                    try:
                        meta_payload = {
                            "source_id": sid,
                            "namespace": namespace,
                            "cursor": snap.next_cursor,
                            "last_sync_at": _now_utc_iso(),
                            "last_status": "ok",
                            "last_error": "",
                            "files_tracked": len(prev_files),
                            "last_counts": {"added": 0, "modified": 0, "renamed": 0, "deleted": 0, "unchanged": unchanged_count},
                            "duration_ms": int((time.monotonic() - t0) * 1000),
                        }
                        eng_c.set_sync_source_meta(sid, meta_payload)
                    finally:
                        if crypto_engine is None:
                            eng_c.close()
                return {
                    "ok": True,
                    "source_id": sid,
                    "project": project,
                    "namespace": namespace,
                    "dry_run": bool(dry_run),
                    "not_modified": False,
                    "is_complete": snap.is_complete,
                    "incomplete_reason": snap.incomplete_reason,
                    "added": 0,
                    "modified": 0,
                    "renamed": 0,
                    "deleted": 0,
                    "unchanged": unchanged_count,
                    "chunks_created": 0,
                    "chunks_superseded": 0,
                    "chunks_revoked": 0,
                    "relations_linked": 0,
                    "duration_ms": int((time.monotonic() - t0) * 1000),
                }

            # Fetch & parse all added / candidate_modify files OUTSIDE any SQLite write lock
            fetched_adds: Dict[str, Tuple[RemoteEntry, str, str, Any]] = {}  # ph -> (entry, raw_text, file_sha, bundle)
            fetched_mods: Dict[str, Tuple[RemoteEntry, str, str, Any]] = {}
            etag_only_updates: Dict[str, RemoteEntry] = {}

            for ph, entry in add_entries.items():
                raw_text = adapter.fetch_text(entry)
                fsha = _normalize_text_sha256(raw_text)
                b = parse_wiki_document_text(
                    entry.rel_path,
                    raw_text,
                    profile=profile,
                    default_kind=default_kind,
                    source_id=sid,
                    source_uri=entry.source_uri,
                )
                fetched_adds[ph] = (entry, raw_text, fsha, b)

            for ph, entry in candidate_mod.items():
                raw_text = adapter.fetch_text(entry)
                fsha = _normalize_text_sha256(raw_text)
                prev = prev_files[ph]
                if fsha == prev["content_sha256"]:
                    unchanged_count += 1
                    etag_only_updates[ph] = entry
                    continue
                b = parse_wiki_document_text(
                    entry.rel_path,
                    raw_text,
                    profile=profile,
                    default_kind=default_kind,
                    source_id=sid,
                    source_uri=entry.source_uri,
                )
                fetched_mods[ph] = (entry, raw_text, fsha, b)

            # Exact-hash 1:1 same-source rename detection (preserves SUPERSEDES lineage across `a.md -> b.md`)
            rename_pairs: Dict[str, str] = {}  # new_ph -> old_ph
            if fetched_adds and delete_hashes:
                del_by_sha: Dict[str, List[str]] = {}
                for old_ph in delete_hashes:
                    osha = prev_files[old_ph]["content_sha256"]
                    if osha:
                        del_by_sha.setdefault(osha, []).append(old_ph)
                add_by_sha: Dict[str, List[str]] = {}
                for new_ph, (_e, _t, fsha, _b) in fetched_adds.items():
                    add_by_sha.setdefault(fsha, []).append(new_ph)
                for fsha, new_phs in add_by_sha.items():
                    old_phs = del_by_sha.get(fsha) or []
                    if len(new_phs) == 1 and len(old_phs) == 1:
                        rename_pairs[new_phs[0]] = old_phs[0]

            renamed_old_set = set(rename_pairs.values())
            pure_delete_hashes = [ph for ph in delete_hashes if ph not in renamed_old_set]

            if dry_run:
                return {
                    "ok": True,
                    "source_id": sid,
                    "project": project,
                    "namespace": namespace,
                    "dry_run": True,
                    "not_modified": False,
                    "is_complete": snap.is_complete,
                    "incomplete_reason": snap.incomplete_reason,
                    "added": len(fetched_adds) - len(rename_pairs),
                    "modified": len(fetched_mods),
                    "renamed": len(rename_pairs),
                    "deleted": len(pure_delete_hashes),
                    "unchanged": unchanged_count,
                    "skipped_sensitive": snap.skipped_sensitive,
                    "skipped_symlink": snap.skipped_symlink,
                    "skipped_oversized": snap.skipped_oversized,
                    "duration_ms": int((time.monotonic() - t0) * 1000),
                }

            # Ensure project DB exists when committing real deltas
            if not peek["exists"] and db_path_override is None and project != "personal":
                init_project(project, home=home)
            db_path.parent.mkdir(parents=True, exist_ok=True)

            engine = crypto_engine or MoriesPersonalLiteEngine(
                db_path=db_path, local_ml_mode="off", crypto_enabled=crypto_enabled
            )
            chunks_created = 0
            chunks_superseded = 0
            chunks_revoked = 0
            relations_linked = 0
            pending_fm_links: List[Tuple[Any, str]] = []  # (ParsedRecord, item_id)
            ws_upserted = 0

            try:
                # Apply etag-only metadata refreshes (touch without content change)
                for ph, entry in etag_only_updates.items():
                    prev = prev_files[ph]
                    engine.apply_sync_file_delta(
                        source_id=sid,
                        rel_path=entry.rel_path,
                        rel_path_hash=ph,
                        remote_etag=entry.remote_etag,
                        content_sha256=prev["content_sha256"],
                        size_bytes=entry.size_bytes,
                        file_rev=int(prev["file_rev"]),
                        state="synced",
                        new_chunks=(),
                        kept_chunks=prev["chunks"],
                        supersedes_pairs=(),
                        revoke_item_ids=(),
                        namespace=namespace,
                    )

                # Apply additions & renames
                for ph, (entry, _raw_text, fsha, b) in fetched_adds.items():
                    file_rev = int(deleted_revs.get(ph, 0)) + 1
                    old_rename_ph = rename_pairs.get(ph)
                    old_rename_chunks = prev_files[old_rename_ph]["chunks"] if old_rename_ph else []
                    all_dep = bool(b.records) and all(bool(r.deprecated) for r in b.records)
                    new_ch, kept_ch, sup_pairs, rev_ids = _plan_chunk_transitions(
                        source_id=sid,
                        rel_path_hash=ph,
                        file_rev=file_rev,
                        old_chunks=old_rename_chunks if old_rename_ph else [],
                        new_records=b.records,
                        deprecated_file=all_dep,
                    )
                    # For rename, we ALWAYS mint new chunks with the new source_file (never keep old chunks under old source_file)
                    if old_rename_ph and kept_ch:
                        new_ch, kept_ch, sup_pairs, rev_ids = _plan_chunk_transitions(
                            source_id=sid,
                            rel_path_hash=ph,
                            file_rev=file_rev,
                            old_chunks=[],
                            new_records=b.records,
                            deprecated_file=all_dep,
                        )
                        if new_ch and old_rename_chunks:
                            sup_pairs = [
                                (min(idx, len(new_ch) - 1), str(oc["item_id"]), f"sync_rename:{sid}")
                                for idx, oc in enumerate(old_rename_chunks)
                                if str(oc.get("item_id") or "").strip()
                            ]
                        elif old_rename_chunks:
                            rev_ids = [str(oc["item_id"]) for oc in old_rename_chunks if str(oc.get("item_id") or "").strip()]

                    res = engine.apply_sync_file_delta(
                        source_id=sid,
                        rel_path=entry.rel_path,
                        rel_path_hash=ph,
                        remote_etag=entry.remote_etag,
                        content_sha256=fsha,
                        size_bytes=entry.size_bytes,
                        file_rev=file_rev,
                        state="synced",
                        new_chunks=new_ch,
                        kept_chunks=kept_ch,
                        supersedes_pairs=sup_pairs,
                        revoke_item_ids=rev_ids,
                        namespace=namespace,
                    )
                    chunks_created += len(res["created_ids"]) - int(res["replayed_count"])
                    chunks_superseded += int(res["superseded_count"])
                    chunks_revoked += int(res["revoked_count"])
                    for npos, iid in enumerate(res["created_ids"]):
                        rec = new_ch[npos].get("_rec")
                        if rec is not None and (rec.supersedes_refs or rec.contradicts_refs or rec.related_refs):
                            pending_fm_links.append((rec, iid))
                    for topic, ws_payload in (b.working_states or {}).items():
                        engine.memory_index(
                            action="upsert_synthesis",
                            namespace=namespace,
                            topic=topic,
                            summary_markdown=str(ws_payload.get("summary_markdown") or topic),
                            working_state=ws_payload.get("working_state"),
                            viewer_agent_id="sync",
                        )
                        ws_upserted += 1

                    # Mark renamed source's old path row deleted (chunks already superseded above)
                    if old_rename_ph:
                        old_prev = prev_files[old_rename_ph]
                        engine.apply_sync_file_delta(
                            source_id=sid,
                            rel_path=old_prev["rel_path"],
                            rel_path_hash=old_rename_ph,
                            remote_etag="",
                            content_sha256="",
                            size_bytes=0,
                            file_rev=int(old_prev["file_rev"]) + 1,
                            state="deleted",
                            namespace=namespace,
                        )

                # Apply modifications
                for ph, (entry, _raw_text, fsha, b) in fetched_mods.items():
                    prev = prev_files[ph]
                    file_rev = int(prev["file_rev"]) + 1
                    all_dep = bool(b.records) and all(bool(r.deprecated) for r in b.records)
                    new_ch, kept_ch, sup_pairs, rev_ids = _plan_chunk_transitions(
                        source_id=sid,
                        rel_path_hash=ph,
                        file_rev=file_rev,
                        old_chunks=prev["chunks"],
                        new_records=b.records,
                        deprecated_file=all_dep,
                    )
                    res = engine.apply_sync_file_delta(
                        source_id=sid,
                        rel_path=entry.rel_path,
                        rel_path_hash=ph,
                        remote_etag=entry.remote_etag,
                        content_sha256=fsha,
                        size_bytes=entry.size_bytes,
                        file_rev=file_rev,
                        state="synced",
                        new_chunks=new_ch,
                        kept_chunks=kept_ch,
                        supersedes_pairs=sup_pairs,
                        revoke_item_ids=rev_ids,
                        namespace=namespace,
                    )
                    chunks_created += len(res["created_ids"]) - int(res["replayed_count"])
                    chunks_superseded += int(res["superseded_count"])
                    chunks_revoked += int(res["revoked_count"])
                    for npos, iid in enumerate(res["created_ids"]):
                        rec = new_ch[npos].get("_rec")
                        if rec is not None and (rec.supersedes_refs or rec.contradicts_refs or rec.related_refs):
                            pending_fm_links.append((rec, iid))
                    for topic, ws_payload in (b.working_states or {}).items():
                        engine.memory_index(
                            action="upsert_synthesis",
                            namespace=namespace,
                            topic=topic,
                            summary_markdown=str(ws_payload.get("summary_markdown") or topic),
                            working_state=ws_payload.get("working_state"),
                            viewer_agent_id="sync",
                        )
                        ws_upserted += 1

                # Apply deletions (only when snap.is_complete was True)
                for ph in pure_delete_hashes:
                    prev = prev_files[ph]
                    old_ids = [str(c["item_id"]) for c in prev["chunks"] if str(c.get("item_id") or "").strip()]
                    res = engine.apply_sync_file_delta(
                        source_id=sid,
                        rel_path=prev["rel_path"],
                        rel_path_hash=ph,
                        remote_etag="",
                        content_sha256="",
                        size_bytes=0,
                        file_rev=int(prev["file_rev"]) + 1,
                        state="deleted",
                        revoke_item_ids=old_ids,
                        namespace=namespace,
                    )
                    chunks_revoked += int(res["revoked_count"])

                # Pass 2: link frontmatter supersedes/contradicts/related strictly within same source & non-superseded active items
                if pending_fm_links:
                    same_exact, same_norm, same_id_to_doc = _build_same_source_active_index(
                        engine, source_id=sid, namespace=namespace
                    )
                    _h_idx, all_exact, all_norm, all_id_to_doc = _extract_existing_db_index(
                        engine, namespace=namespace, viewer_agent_id="sync"
                    )
                    for rec, src_id in pending_fm_links:
                        for rtype, refs in (
                            ("SUPERSEDES", rec.supersedes_refs),
                            ("CONTRADICTS", rec.contradicts_refs),
                            ("RELATED_TO", rec.related_refs),
                        ):
                            use_exact, use_norm, use_doc = (
                                (same_exact, same_norm, same_id_to_doc)
                                if rtype in ("SUPERSEDES", "CONTRADICTS")
                                else (all_exact, all_norm, all_id_to_doc)
                            )
                            for ref in refs:
                                tgts, _st = _resolve_relation_target_ids(
                                    ref,
                                    src_id=src_id,
                                    exact_keys=use_exact,
                                    norm_keys=use_norm,
                                    id_to_doc_key=use_doc,
                                )
                                for tid in tgts[:5]:
                                    try:
                                        lr = engine.link_relation(
                                            source_id=src_id,
                                            target_id=tid,
                                            rel_type=rtype,
                                            namespace=namespace,
                                            reason=f"sync_frontmatter:{sid}",
                                        )
                                        if not lr.get("already_active"):
                                            relations_linked += 1
                                    except PersonalLiteValidationError:
                                        continue

                audit_summary: Optional[Dict[str, Any]] = None
                if (
                    do_audit
                    and not engine.crypto_enabled
                    and (chunks_created > 0 or chunks_superseded > 0 or chunks_revoked > 0)
                ):
                    audit_summary = audit_store_conflicts(engine, namespace=namespace, auto_link_contradicts=False)

                active_files_after = len(prev_files) + len(fetched_adds) - len(delete_hashes)
                counts = {
                    "added": len(fetched_adds) - len(rename_pairs),
                    "modified": len(fetched_mods),
                    "renamed": len(rename_pairs),
                    "deleted": len(pure_delete_hashes),
                    "unchanged": unchanged_count,
                }
                # Advance source cursor ONLY after all file deltas succeeded
                engine.set_sync_source_meta(
                    sid,
                    {
                        "source_id": sid,
                        "namespace": namespace,
                        "cursor": snap.next_cursor if snap.is_complete else prev_cursor,
                        "last_sync_at": _now_utc_iso(),
                        "last_status": "ok" if snap.is_complete else "partial",
                        "last_error": sanitize_error_text(snap.incomplete_reason),
                        "files_tracked": max(0, active_files_after),
                        "last_counts": counts,
                        "duration_ms": int((time.monotonic() - t0) * 1000),
                    },
                )
            finally:
                if crypto_engine is None:
                    engine.close()

            out: Dict[str, Any] = {
                "ok": True,
                "source_id": sid,
                "project": project,
                "namespace": namespace,
                "dry_run": False,
                "not_modified": False,
                "is_complete": snap.is_complete,
                "incomplete_reason": snap.incomplete_reason,
                "added": len(fetched_adds) - len(rename_pairs),
                "modified": len(fetched_mods),
                "renamed": len(rename_pairs),
                "deleted": len(pure_delete_hashes),
                "unchanged": unchanged_count,
                "chunks_created": chunks_created,
                "chunks_superseded": chunks_superseded,
                "chunks_revoked": chunks_revoked,
                "relations_linked": relations_linked,
                "working_states_upserted": ws_upserted,
                "skipped_sensitive": snap.skipped_sensitive,
                "skipped_symlink": snap.skipped_symlink,
                "skipped_oversized": snap.skipped_oversized,
                "duration_ms": int((time.monotonic() - t0) * 1000),
            }
            if audit_summary is not None:
                out["audit_conflicts"] = int(audit_summary.get("conflicts_found", 0))
            return out
        finally:
            if crypto_engine is not None:
                crypto_engine.close()


def sync_all_sources(
    *,
    home: Optional[str | Path] = None,
    project: Optional[str] = None,
    dry_run: bool = False,
    force_rehash: bool = False,
    run_audit: Optional[bool] = None,
    http_request: HttpRequester = https_request_pinned,
    timeout_sec: Optional[float] = None,
) -> Dict[str, Any]:
    """Incrementally sync all enabled sources (optionally filtered by project and bounded by wall-clock timeout)."""
    t0 = time.monotonic()
    deadline = (t0 + float(timeout_sec)) if timeout_sec is not None else None
    sources_map = load_sources(home=home, project=project)
    results: List[Dict[str, Any]] = []
    errors = 0
    timed_out = False

    for sid, cfg in sorted(sources_map.items()):
        if not bool(cfg.get("enabled", True)):
            continue
        rem_timeout: Optional[float] = None
        if deadline is not None:
            rem_timeout = deadline - time.monotonic()
            if rem_timeout <= 0:
                timed_out = True
                results.append({"ok": False, "source_id": sid, "error": "sync_timeout_exceeded"})
                break
        try:
            res = sync_source(
                sid,
                home=home,
                dry_run=dry_run,
                force_rehash=force_rehash,
                run_audit=run_audit,
                http_request=http_request,
                timeout_sec=rem_timeout,
                source_cfg_override=cfg,
            )
            results.append(res)
        except Exception as exc:
            errors += 1
            results.append({
                "ok": False,
                "source_id": sid,
                "project": str(cfg.get("project") or "personal"),
                "error": sanitize_error_text(exc),
            })

    return {
        "ok": errors == 0 and not timed_out,
        "sources_processed": len(results),
        "errors": errors,
        "timed_out": timed_out,
        "results": results,
        "duration_ms": int((time.monotonic() - t0) * 1000),
    }


def revoke_source_items(
    source_id: str,
    *,
    project: str,
    namespace: str = "default",
    home: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Revoke all tracked active items for `source_id` (used by `source remove --revoke-items`)."""
    sid = validate_source_id(source_id)
    db_path = project_db_path(project, home=home)
    peek = _peek_db_sync_state_readonly(db_path, source_id=sid, namespace=namespace)
    if not peek["exists"]:
        return {"ok": True, "revoked_items": 0}
    if peek["read_only"]:
        raise PersonalLiteValidationError(f"Project {project!r} is read-only; cannot revoke synced items")
    eng = MoriesPersonalLiteEngine(db_path=db_path, local_ml_mode="off", crypto_enabled=bool(peek["crypto_enabled"]))
    revoked = 0
    try:
        rows = eng.get_sync_files(sid, namespace=namespace, include_deleted=False)
        for ph, r in rows.items():
            old_ids = [str(c["item_id"]) for c in r["chunks"] if str(c.get("item_id") or "").strip()]
            res = eng.apply_sync_file_delta(
                source_id=sid,
                rel_path=r["rel_path"],
                rel_path_hash=ph,
                remote_etag="",
                content_sha256="",
                size_bytes=0,
                file_rev=int(r["file_rev"]) + 1,
                state="deleted",
                revoke_item_ids=old_ids,
                namespace=namespace,
            )
            revoked += int(res["revoked_count"])
    finally:
        eng.close()
    return {"ok": True, "revoked_items": revoked}


# ─────────────────────────────────────────────────────────────────────────────
# Managed Zombie-Free Background Watcher (flock + 0600 stop sentinel + 0-Write Idle)
# ─────────────────────────────────────────────────────────────────────────────

def watch_lock_path(*, home: Optional[str | Path] = None) -> Path:
    return resolve_lite_home(home) / ".watch.lock"


def watch_state_path(*, home: Optional[str | Path] = None) -> Path:
    return resolve_lite_home(home) / "watch.state.json"


def watch_stop_sentinel_path(*, home: Optional[str | Path] = None) -> Path:
    return resolve_lite_home(home) / ".watch.stop"


def watch_log_path(*, home: Optional[str | Path] = None) -> Path:
    return resolve_lite_home(home) / "watch.log"


def _write_atomic_0600_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    _reject_symlinks_in_path(path, label=path.name)
    raw = (json.dumps(dict(payload), ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    os.replace(tmp_name, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _read_watch_state_file(*, home: Optional[str | Path] = None) -> Optional[Dict[str, Any]]:
    path = watch_state_path(home=home)
    if not path.exists():
        return None
    try:
        _reject_symlinks_in_path(path, label="watch state")
        raw = path.read_bytes()
        if len(raw) > 65536:
            return None
        obj = json.loads(raw.decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _is_watch_lock_held(*, home: Optional[str | Path] = None) -> bool:
    """Probe `.watch.lock` non-blockingly via OS kernel `flock` (zero PID-reuse false positives)."""
    lpath = watch_lock_path(home=home)
    if not lpath.exists():
        return False
    try:
        _reject_symlinks_in_path(lpath, label="watch lock")
        fd = os.open(str(lpath), os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return False
    try:
        if fcntl is None:
            return False
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            # Lock was acquired -> NO watcher is running!
            fcntl.flock(fd, fcntl.LOCK_UN)
            return False
        except BlockingIOError:
            return True
    finally:
        os.close(fd)


def _append_watch_log(msg: str, *, home: Optional[str | Path] = None) -> None:
    lpath = watch_log_path(home=home)
    try:
        lpath.parent.mkdir(parents=True, exist_ok=True)
        if lpath.exists() and lpath.stat().st_size > MAX_WATCH_LOG_BYTES:
            try:
                lpath.unlink()
            except OSError:
                pass
        line = f"[{_now_utc_iso()}] {sanitize_error_text(msg, max_len=240)}\n".encode("utf-8")
        flags = os.O_CREAT | os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(lpath), flags, 0o600)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)
    except OSError:
        pass


def get_watch_status(*, home: Optional[str | Path] = None, clean_stale: bool = True) -> Dict[str, Any]:
    """Return accurate watcher status using kernel `.watch.lock` probe + `watch.state.json`."""
    held = _is_watch_lock_held(home=home)
    state = _read_watch_state_file(home=home)
    if not held:
        if clean_stale:
            for p in (watch_state_path(home=home), watch_stop_sentinel_path(home=home)):
                try:
                    if p.exists():
                        p.unlink()
                except OSError:
                    pass
        return {"ok": True, "running": False, "stale_cleaned": bool(state is not None and clean_stale)}
    return {
        "ok": True,
        "running": True,
        "pid": int(state.get("pid", 0)) if state else 0,
        "started_at": str(state.get("started_at") or "") if state else "",
        "interval_sec": int(state.get("interval_sec", 30)) if state else 30,
        "debounce_sec": float(state.get("debounce_sec", 5.0)) if state else 5.0,
        "sources_filter": list(state.get("sources_filter") or []) if state else [],
        "last_delta_at": str(state.get("last_delta_at") or "") if state else "",
        "last_delta_summary": dict(state.get("last_delta_summary") or {}) if state else {},
    }


def _pid_looks_like_mories_watch(pid: int) -> bool:
    if pid <= 1 or os.name != "posix":
        return False
    try:
        out = subprocess.check_output(
            ["ps", "-p", str(pid), "-o", "command="],
            stderr=subprocess.DEVNULL,
            timeout=1.5,
        ).decode("utf-8", errors="ignore").lower()
        return ("mories" in out) and ("watch" in out)
    except Exception:
        return False


def stop_watcher(*, home: Optional[str | Path] = None, timeout_sec: float = 3.5) -> Dict[str, Any]:
    """Safely stop a running watcher via `.watch.lock` + `.watch.stop` token sentinel (zero PID-reuse mis-kills)."""
    held = _is_watch_lock_held(home=home)
    state = _read_watch_state_file(home=home)
    if not held:
        for p in (watch_state_path(home=home), watch_stop_sentinel_path(home=home)):
            try:
                if p.exists():
                    p.unlink()
            except OSError:
                pass
        return {"ok": True, "stopped": False, "reason": "not_running", "stale_cleaned": bool(state is not None)}

    token = str((state or {}).get("instance_token") or "").strip()
    pid = int((state or {}).get("pid") or 0)
    if token:
        _write_atomic_0600_json(
            watch_stop_sentinel_path(home=home),
            {"instance_token": token, "requested_at": _now_utc_iso()},
        )
    deadline = time.monotonic() + max(0.5, float(timeout_sec))
    while time.monotonic() < deadline:
        if not _is_watch_lock_held(home=home):
            break
        time.sleep(0.1)

    # Last-resort SIGTERM ONLY if lock is STILL held AND OS cmdline confirms mories watch process
    if _is_watch_lock_held(home=home) and pid > 1 and _pid_looks_like_mories_watch(pid):
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
        grace = time.monotonic() + 2.0
        while time.monotonic() < grace:
            if not _is_watch_lock_held(home=home):
                break
            time.sleep(0.1)

    stopped = not _is_watch_lock_held(home=home)
    if stopped:
        for p in (watch_state_path(home=home), watch_stop_sentinel_path(home=home)):
            try:
                if p.exists():
                    p.unlink()
            except OSError:
                pass
    return {"ok": stopped, "stopped": stopped, "pid": pid}


def start_watcher_background(
    *,
    home: Optional[str | Path] = None,
    sources_filter: Sequence[str] = (),
    interval_sec: int = 30,
    debounce_sec: float = 5.0,
    startup_timeout_sec: float = 5.0,
) -> Dict[str, Any]:
    """Spawn a detached zombie-free `mories-lite watch run` daemon and verify `.watch.lock` readiness."""
    cur = get_watch_status(home=home, clean_stale=True)
    if cur["running"]:
        return {"ok": True, "already_running": True, **cur}

    token = secrets.token_hex(16)
    cmd = [
        sys.executable,
        "-m",
        "mories_lite.cli",
        "watch",
        "run",
        "--interval",
        str(max(5, int(interval_sec))),
        "--debounce",
        str(max(0.0, float(debounce_sec))),
    ]
    for s in sources_filter:
        cmd.extend(["--source", validate_source_id(s)])
    env = dict(os.environ)
    env["MORIES_LITE_WATCH_TOKEN"] = token
    if home is not None:
        env["MORIES_LITE_HOME"] = str(Path(home).expanduser().resolve())

    popen_kw: Dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
        "env": env,
    }
    if os.name == "nt":
        popen_kw["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
    else:
        popen_kw["start_new_session"] = True
    proc = subprocess.Popen(cmd, **popen_kw)
    deadline = time.monotonic() + max(1.0, float(startup_timeout_sec))
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            break
        st = _read_watch_state_file(home=home)
        if (
            st is not None
            and st.get("instance_token") == token
            and int(st.get("pid") or 0) == proc.pid
            and _is_watch_lock_held(home=home)
        ):
            return {"ok": True, "started": True, **get_watch_status(home=home, clean_stale=False)}
        time.sleep(0.1)

    # Startup failed: cleanly reap child so zero zombies remain
    try:
        proc.terminate()
        proc.wait(timeout=2.0)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=1.0)
        except Exception:
            pass
    raise SourceSyncError("Background watcher failed to acquire lock and report readiness within timeout")


def run_watcher_loop(
    *,
    home: Optional[str | Path] = None,
    sources_filter: Sequence[str] = (),
    interval_sec: int = 30,
    debounce_sec: float = 5.0,
    once: bool = False,
    http_request: HttpRequester = https_request_pinned,
) -> Dict[str, Any]:
    """Run the zero-write idle polling watcher loop holding kernel `.watch.lock`.

    Invariant: On idle ticks with 0 detected changes (or GitHub 304), performs ZERO SQLite opens,
    ZERO WAL writes, and ZERO `watch.state.json` rewrites!
    """
    base = resolve_lite_home(home)
    base.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(base, 0o700)
    except OSError:
        pass
    lpath = watch_lock_path(home=home)
    _reject_symlinks_in_path(lpath, label="watch lock")
    lock_fd = os.open(str(lpath), os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    if fcntl is not None:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(lock_fd)
            raise SourceSyncError("Another mories-lite watcher is already running") from None

    token = (os.environ.get("MORIES_LITE_WATCH_TOKEN") or "").strip() or secrets.token_hex(16)
    filt = [validate_source_id(s) for s in sources_filter]
    poll_interval = max(1, int(interval_sec))
    deb_sec = max(0.0, float(debounce_sec))
    stop_flag = False

    def _on_sig(_signum: int, _frame: Any) -> None:
        nonlocal stop_flag
        stop_flag = True

    prev_sigterm = None
    prev_sigint = None
    try:
        prev_sigterm = signal.signal(signal.SIGTERM, _on_sig)
        prev_sigint = signal.signal(signal.SIGINT, _on_sig)
    except ValueError:
        pass  # non-main thread in tests

    # Remove any leftover stop sentinel from previous runs
    spath = watch_stop_sentinel_path(home=home)
    try:
        if spath.exists():
            spath.unlink()
    except OSError:
        pass

    state_doc: Dict[str, Any] = {
        "schema_version": WATCH_STATE_SCHEMA_VERSION,
        "pid": os.getpid(),
        "instance_token": token,
        "started_at": _now_utc_iso(),
        "interval_sec": poll_interval,
        "debounce_sec": deb_sec,
        "sources_filter": filt,
        "last_delta_at": "",
        "last_delta_summary": {},
    }
    if not once:
        _write_atomic_0600_json(watch_state_path(home=home), state_doc)

    # In-memory zero-write tracking caches
    mem_seeded: Dict[str, Dict[str, Tuple[str, int]]] = {}   # sid -> {rel_path: (remote_etag, size)}
    mem_cursors: Dict[str, Dict[str, Any]] = {}              # sid -> cursor
    pending_local: Dict[str, Dict[str, Tuple[Tuple[int, int, int], float]]] = {}  # sid -> {rel_path: (stat_sig, first_ts)}
    next_due: Dict[str, float] = {}
    backoff_sec: Dict[str, float] = {}
    reg_mtime_ns = -1
    cached_sources: Dict[str, Dict[str, Any]] = {}
    cycles = 0
    deltas_committed = 0

    def _reload_sources_if_changed() -> None:
        nonlocal reg_mtime_ns, cached_sources
        rpath = sources_registry_path(home=home)
        try:
            cur_mt = rpath.stat().st_mtime_ns if rpath.exists() else 0
        except OSError:
            cur_mt = 0
        if cur_mt != reg_mtime_ns:
            cached_sources = load_sources(home=home)
            reg_mtime_ns = cur_mt

    def _seed_source_readonly(sid: str, cfg: Mapping[str, Any]) -> bool:
        proj = str(cfg.get("project") or "personal")
        ns = str(cfg.get("namespace") or "default")
        db_path = project_db_path(proj, home=home)
        peek = _peek_db_sync_state_readonly(db_path, source_id=sid, namespace=ns)
        if peek["read_only"]:
            return False
        mem_cursors[sid] = dict(peek["cursor"])
        if peek["crypto_enabled"] and peek["exists"]:
            # Seed crypto DB ONCE into RAM at startup so subsequent idle ticks do 0 DB opens & 0 WAL writes
            c_eng = MoriesPersonalLiteEngine(db_path=db_path, local_ml_mode="off", crypto_enabled=True)
            try:
                c_rows = c_eng.get_sync_files(sid, namespace=ns, include_deleted=False)
                mem_seeded[sid] = {
                    str(r["rel_path"]): (str(r["remote_etag"]), int(r["size_bytes"]))
                    for r in c_rows.values()
                }
            finally:
                c_eng.close()
        else:
            mem_seeded[sid] = {
                str(r["rel_path"]): (str(r["remote_etag"]), int(r["size_bytes"]))
                for r in peek["files"].values()
            }
        return True

    def _check_stop_sentinel() -> bool:
        if stop_flag:
            return True
        if not spath.exists():
            return False
        try:
            obj = json.loads(spath.read_bytes().decode("utf-8"))
            if isinstance(obj, dict) and obj.get("instance_token") == token:
                return True
        except Exception:
            pass
        return False

    try:
        while not _check_stop_sentinel():
            _reload_sources_if_changed()
            now_mono = time.monotonic()
            target_ids = [
                sid
                for sid, cfg in sorted(cached_sources.items())
                if bool(cfg.get("enabled", True)) and (not filt or sid in filt)
            ]

            for sid in target_ids:
                if _check_stop_sentinel():
                    break
                if not once and now_mono < next_due.get(sid, 0.0):
                    continue
                cfg = cached_sources[sid]
                src_interval = max(5, int(cfg.get("interval_sec") or poll_interval))
                kind = str(cfg.get("kind") or "local")

                if sid not in mem_seeded:
                    writable = _seed_source_readonly(sid, cfg)
                    if not writable:
                        next_due[sid] = now_mono + max(60.0, float(src_interval))
                        continue

                try:
                    adapter = build_adapter(cfg, http_request=http_request)
                    snap = adapter.list_entries(mem_cursors.get(sid, {}))
                    if snap.not_modified:
                        # ZERO-WRITE idle path (GitHub 304)
                        backoff_sec.pop(sid, None)
                        next_due[sid] = now_mono + float(src_interval)
                        continue

                    prev_map = mem_seeded.get(sid, {})
                    changed_paths: List[str] = []
                    for rel_posix, entry in snap.entries.items():
                        prev_sig = prev_map.get(rel_posix)
                        if prev_sig is None or prev_sig != (entry.remote_etag, entry.size_bytes):
                            changed_paths.append(rel_posix)
                    deleted_paths = [rp for rp in prev_map if rp not in snap.entries] if snap.is_complete else []

                    if not changed_paths and not deleted_paths:
                        # ZERO-WRITE idle path (no changes detected)
                        pending_local.pop(sid, None)
                        backoff_sec.pop(sid, None)
                        next_due[sid] = now_mono + float(src_interval)
                        continue

                    # 2-phase local stability debounce covering BOTH edits and transient deletions (atomic editor rename / git checkout)
                    if kind == "local" and deb_sec > 0.0 and not once and (changed_paths or deleted_paths):
                        pend = pending_local.setdefault(sid, {})
                        active_dirty: Dict[str, Tuple[int, int, int]] = {
                            rp: snap.entries[rp].stat_sig for rp in changed_paths
                        }
                        for rp in deleted_paths:
                            active_dirty[rp] = (-1, -1, -1)
                        # Prune paths that settled back to clean state
                        for stale_rp in [k for k in pend if k not in active_dirty]:
                            pend.pop(stale_rp, None)
                        all_stable = True
                        for rp, sig in active_dirty.items():
                            rec_p = pend.get(rp)
                            if rec_p is None or rec_p[0] != sig:
                                pend[rp] = (sig, now_mono)
                                all_stable = False
                            elif (now_mono - rec_p[1]) < deb_sec:
                                all_stable = False
                        if not all_stable:
                            next_due[sid] = now_mono + min(2.0, deb_sec)
                            continue
                        pending_local.pop(sid, None)

                    # Real delta confirmed -> execute atomic sync_source (opens & closes engine cleanly)
                    res = sync_source(sid, home=home, http_request=http_request, source_cfg_override=cfg)
                    backoff_sec.pop(sid, None)
                    next_due[sid] = now_mono + float(src_interval)
                    if res.get("ok") and not res.get("skipped"):
                        # Update in-memory snapshot directly without re-opening crypto DB
                        mem_seeded[sid] = {
                            rp: (entry.remote_etag, entry.size_bytes)
                            for rp, entry in snap.entries.items()
                        }
                        if snap.next_cursor and snap.is_complete:
                            mem_cursors[sid] = dict(snap.next_cursor)
                        has_delta = any(
                            int(res.get(k, 0)) > 0
                            for k in ("added", "modified", "renamed", "deleted", "chunks_created", "chunks_revoked")
                        )
                        if has_delta:
                            deltas_committed += 1
                            if not once:
                                state_doc["last_delta_at"] = _now_utc_iso()
                                state_doc["last_delta_summary"] = {
                                    "source_id": sid,
                                    "added": int(res.get("added", 0)),
                                    "modified": int(res.get("modified", 0)),
                                    "renamed": int(res.get("renamed", 0)),
                                    "deleted": int(res.get("deleted", 0)),
                                }
                                _write_atomic_0600_json(watch_state_path(home=home), state_doc)
                except (PersonalLiteError, sqlite3.OperationalError, OSError) as exc:
                    cur_bo = min(900.0, max(30.0, backoff_sec.get(sid, 15.0) * 2.0))
                    backoff_sec[sid] = cur_bo
                    next_due[sid] = now_mono + cur_bo
                    _append_watch_log(f"source={sid} error={exc} backoff={int(cur_bo)}s", home=home)

            cycles += 1
            if once:
                break
            # Sleep in 0.5s increments for responsive stop sentinel / SIGTERM
            sleep_end = time.monotonic() + min(5.0, float(poll_interval))
            while time.monotonic() < sleep_end:
                if _check_stop_sentinel():
                    break
                time.sleep(0.5)
    finally:
        if not once:
            try:
                if watch_state_path(home=home).exists():
                    st_now = _read_watch_state_file(home=home)
                    if st_now and st_now.get("instance_token") == token:
                        watch_state_path(home=home).unlink()
            except OSError:
                pass
            try:
                if spath.exists():
                    spath.unlink()
            except OSError:
                pass
        if prev_sigterm is not None:
            try:
                signal.signal(signal.SIGTERM, prev_sigterm)
            except ValueError:
                pass
        if prev_sigint is not None:
            try:
                signal.signal(signal.SIGINT, prev_sigint)
            except ValueError:
                pass
        if fcntl is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(lock_fd)

    return {"ok": True, "cycles": cycles, "deltas_committed": deltas_committed}
