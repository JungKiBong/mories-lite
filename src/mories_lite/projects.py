"""Safe Per-Project SQLite DB Isolation & Explicit Local Promotion (Zero catalog.db).

Provides deterministic filesystem routing (`personal.db` + `projects/<slug>.db`) and
user-owned `0600` directory bindings (`bindings.json`) without ever trusting repo-local
config files or splitting bi-temporal lineage across databases.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Tuple
import urllib.parse

from .store import (
    MoriesPersonalLiteEngine,
    PersonalLiteValidationError,
    _OS_SYSTEM_ROOT_SYMLINKS,
    _validate_db_path,
)

PROJECT_SLUG_RE = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,63}\Z")
RESERVED_PROJECT_SLUGS: frozenset[str] = frozenset({
    "catalog",
    "archive",
    "hooks",
    "bindings",
    "custom",
    "pinned",
    "ephemeral",
    "con",
    "prn",
    "aux",
    "nul",
    "com1",
    "com2",
    "com3",
    "com4",
    "lpt1",
    "lpt2",
    "lpt3",
})
MAX_BINDINGS_BYTES = 256 * 1024
MAX_PROJECTS_LIMIT = 64


def _reject_symlinks_in_path(path: Path, *, label: str) -> None:
    if ".." in path.parts:
        raise PersonalLiteValidationError(f"{label} must not contain '..' traversal segments")
    if path.is_symlink():
        raise PersonalLiteValidationError(f"{label} must not be a symlink: {path}")
    for anc in path.parents:
        if str(anc) in _OS_SYSTEM_ROOT_SYMLINKS:
            continue
        if anc.is_symlink():
            raise PersonalLiteValidationError(f"{label} ancestor directory must not be a symlink: {anc}")


def resolve_lite_home(home: Optional[str | Path] = None) -> Path:
    """Resolve and validate the Mories Lite home directory (`MORIES_LITE_HOME` or `~/.mories/lite`)."""
    raw = str(home).strip() if home is not None else os.environ.get("MORIES_LITE_HOME", "").strip()
    p = Path(raw).expanduser() if raw else (Path.home() / ".mories" / "lite")
    _reject_symlinks_in_path(p, label="MORIES_LITE_HOME")
    return p.resolve()


def validate_project_slug(slug: str, *, allow_personal: bool = True) -> str:
    """Validate lowercase project slug against strict allowlist and reserved names."""
    if not isinstance(slug, str):
        raise PersonalLiteValidationError("project slug must be a string")
    cleaned = slug.strip()
    if not cleaned:
        raise PersonalLiteValidationError("project slug must be non-empty")
    if cleaned == "personal":
        if not allow_personal:
            raise PersonalLiteValidationError("'personal' is reserved for the global personal store")
        return "personal"
    if not PROJECT_SLUG_RE.match(cleaned):
        raise PersonalLiteValidationError(
            f"Invalid project slug {slug!r}; must match lowercase ^[a-z0-9][a-z0-9_-]{{0,63}}$"
        )
    if cleaned in RESERVED_PROJECT_SLUGS:
        raise PersonalLiteValidationError(f"Project slug {cleaned!r} is reserved")
    return cleaned


def project_db_path(slug: str, *, home: Optional[str | Path] = None) -> Path:
    """Return the validated SQLite DB path for 'personal' or `projects/<slug>.db`."""
    root = resolve_lite_home(home)
    clean = validate_project_slug(slug, allow_personal=True)
    if clean == "personal":
        return _validate_db_path(root / "personal.db")
    return _validate_db_path(root / "projects" / f"{clean}.db")


def _bindings_file(home: Optional[str | Path] = None) -> Path:
    root = resolve_lite_home(home)
    p = root / "bindings.json"
    _reject_symlinks_in_path(p, label="bindings.json")
    return p


def load_bindings(*, home: Optional[str | Path] = None) -> Dict[str, str]:
    """Load user-owned `0600` cwd -> project slug bindings (fail-closed on symlinks/oversized files)."""
    p = _bindings_file(home)
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(p), open_flags)
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise PersonalLiteValidationError(f"Refusing to open bindings file {p}: {exc}") from exc
    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PersonalLiteValidationError(f"bindings.json must be a regular file: {p}")
        if st.st_size > MAX_BINDINGS_BYTES:
            raise PersonalLiteValidationError(f"bindings.json exceeds {MAX_BINDINGS_BYTES} bytes")
        fd_owned = False
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except PersonalLiteValidationError:
        raise
    except Exception as exc:
        raise PersonalLiteValidationError(f"Invalid bindings.json: {exc}") from exc
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
    if not isinstance(raw, Mapping):
        raise PersonalLiteValidationError("bindings.json must be a JSON object")
    entries = raw.get("bindings", raw) if isinstance(raw.get("bindings"), Mapping) else raw
    clean: Dict[str, str] = {}
    for k, v in entries.items():
        if not isinstance(k, str) or not isinstance(v, str):
            continue
        try:
            slug = validate_project_slug(v, allow_personal=True)
        except PersonalLiteValidationError:
            continue
        clean[k] = slug
    return clean


def _save_bindings(bindings: Mapping[str, str], *, home: Optional[str | Path] = None) -> Path:
    p = _bindings_file(home)
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(p.parent, 0o700)
    except OSError:
        pass
    payload = {
        "schema_version": "mories.lite.bindings.v1",
        "updated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "bindings": dict(sorted(bindings.items())),
    }
    fd, tmp_name = tempfile.mkstemp(prefix=".bindings_", suffix=".tmp", dir=str(p.parent))
    try:
        os.chmod(tmp_name, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, p)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return p


def _bindings_lock(home: Optional[str | Path] = None):
    from contextlib import contextmanager
    try:
        import fcntl as _fcntl
    except ImportError:
        _fcntl = None

    @contextmanager
    def _cm():
        p = _bindings_file(home)
        p.parent.mkdir(parents=True, exist_ok=True)
        lock_p = p.with_name(".bindings.json.lock")
        if lock_p.is_symlink():
            raise PersonalLiteValidationError("Symlinked bindings lockfile forbidden")
        lfd = os.open(str(lock_p), os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            if _fcntl is not None:
                _fcntl.flock(lfd, _fcntl.LOCK_EX)
            yield
        finally:
            try:
                if _fcntl is not None:
                    _fcntl.flock(lfd, _fcntl.LOCK_UN)
            finally:
                os.close(lfd)

    return _cm()


def bind_directory(
    directory: str | Path,
    slug: str,
    *,
    home: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Bind a local workspace directory to a validated project slug in user-owned bindings.json."""
    clean_slug = validate_project_slug(slug, allow_personal=True)
    d = Path(directory).expanduser()
    _reject_symlinks_in_path(d, label="bind directory")
    resolved_dir = d.resolve()
    if not resolved_dir.is_dir():
        raise PersonalLiteValidationError(f"Bind target is not an existing directory: {resolved_dir}")
    with _bindings_lock(home=home):
        bindings = load_bindings(home=home)
        bindings[str(resolved_dir)] = clean_slug
        _save_bindings(bindings, home=home)
    return {"ok": True, "directory": str(resolved_dir), "project": clean_slug}


def unbind_directory(
    directory: str | Path,
    *,
    home: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Remove a directory binding from bindings.json."""
    d = Path(directory).expanduser().resolve()
    with _bindings_lock(home=home):
        bindings = load_bindings(home=home)
        removed = bindings.pop(str(d), None)
        if removed is not None:
            _save_bindings(bindings, home=home)
    return {"ok": True, "directory": str(d), "removed_project": removed}


def lookup_bound_project(
    cwd: Optional[str | Path] = None,
    *,
    home: Optional[str | Path] = None,
) -> Optional[str]:
    """Return the most-specific project slug bound to `cwd` or one of its ancestors."""
    bindings = load_bindings(home=home)
    if not bindings:
        return None
    cur = Path(cwd).expanduser().resolve() if cwd is not None else Path.cwd().resolve()
    for candidate in (cur, *cur.parents):
        slug = bindings.get(str(candidate))
        if slug is not None:
            return slug
    return None


def resolve_db_path(
    *,
    db_path: Optional[str | Path] = None,
    project: Optional[str] = None,
    home: Optional[str | Path] = None,
    cwd: Optional[str | Path] = None,
) -> Tuple[Path, str, str]:
    """Resolve active SQLite DB path deterministically.

    Returns `(resolved_db_path, project_label, resolution_source)` where precedence is:
      1. Explicit `db_path` argument
      2. Explicit `project` argument
      3. `MORIES_LITE_DB_PATH` environment variable (v0.5.x 100% backward compatible)
      4. `MORIES_LITE_PROJECT` environment variable
      5. User-owned `bindings.json` match for `cwd` (never trusts repo-local config files)
      6. Legacy `~/.mories/lite/mories_lite.db` if present and `personal.db` does not yet exist
      7. Default `<home>/personal.db`
    """
    if db_path is not None and str(db_path).strip():
        return _validate_db_path(db_path), "custom", "arg:db_path"

    if project is not None and str(project).strip():
        slug = validate_project_slug(project, allow_personal=True)
        return project_db_path(slug, home=home), slug, "arg:project"

    env_db = os.environ.get("MORIES_LITE_DB_PATH", "").strip()
    if env_db:
        return _validate_db_path(env_db), "custom", "env:MORIES_LITE_DB_PATH"

    env_proj = os.environ.get("MORIES_LITE_PROJECT", "").strip()
    if env_proj:
        slug = validate_project_slug(env_proj, allow_personal=True)
        return project_db_path(slug, home=home), slug, "env:MORIES_LITE_PROJECT"

    bound = lookup_bound_project(cwd=cwd, home=home)
    if bound is not None:
        return project_db_path(bound, home=home), bound, "bindings.json"

    root = resolve_lite_home(home)
    personal = _validate_db_path(root / "personal.db")
    legacy = _validate_db_path(root / "mories_lite.db")
    if not personal.exists() and legacy.exists():
        return legacy, "personal", "legacy:mories_lite.db"
    return personal, "personal", "default:personal"


def init_project(
    slug: str,
    *,
    home: Optional[str | Path] = None,
    bind_dir: Optional[str | Path] = None,
    crypto_enabled: bool = False,
    kek_bytes: Optional[bytes] = None,
    kek_file: Optional[str | Path] = None,
    require_kek: bool = False,
) -> Dict[str, Any]:
    """Explicitly initialize an isolated SQLite WAL database for `slug` (or 'personal')."""
    clean = validate_project_slug(slug, allow_personal=True)
    root = resolve_lite_home(home)
    if clean != "personal":
        proj_dir = root / "projects"
        if proj_dir.is_dir():
            existing = [p.stem for p in proj_dir.glob("*.db") if not p.is_symlink()]
            if clean not in existing and len(existing) >= MAX_PROJECTS_LIMIT:
                raise PersonalLiteValidationError(
                    f"Project limit reached ({MAX_PROJECTS_LIMIT}); refuse creating unbounded DB files"
                )
    target = project_db_path(clean, home=root)
    eng = MoriesPersonalLiteEngine(
        db_path=target,
        crypto_enabled=crypto_enabled,
        kek_bytes=kek_bytes,
        kek_file=kek_file,
        require_kek=require_kek,
        local_ml_mode="off",
    )
    try:
        st = eng.status()
    finally:
        eng.close()
    bound_info = None
    if bind_dir is not None:
        bound_info = bind_directory(bind_dir, clean, home=root)
    return {
        "ok": True,
        "project": clean,
        "db_path": str(target),
        "crypto_enabled": st["crypto_enabled"],
        "kek_wrapping_enabled": st["kek_wrapping_enabled"],
        "fts5_enabled": st["fts5_enabled"],
        "binding": bound_info,
    }


_CTRL_BIDI_RE = re.compile(r"[\x00-\x1f\x7f\u2028\u2029\u202a-\u202e\u2066-\u2069]")


def _clean_summary_token(raw: Any, *, max_len: int = 64) -> str:
    return _CTRL_BIDI_RE.sub("", str(raw or "")).strip()[:max_len]


def _inspect_db_summary(db_file: Path) -> Dict[str, Any]:
    """Read-only lightweight SQLite summary without decrypting or loading ML models."""
    size_bytes = db_file.stat().st_size if db_file.exists() else 0
    active_items = 0
    conflicts = 0
    crypto = False
    read_only = False
    pack_kind = ""
    updated_at = ""
    topics: List[str] = []
    source_packs: List[str] = []
    top_tags: List[str] = []
    doc_types: List[str] = []
    try:
        quoted = urllib.parse.quote(str(db_file.resolve()), safe="/:")
        conn = sqlite3.connect(f"file:{quoted}?mode=ro", uri=True, timeout=1.0)
        try:
            conn.execute("PRAGMA query_only = ON")
            conn.execute("PRAGMA trusted_schema = OFF")
            row = conn.execute(
                "SELECT v FROM lite_meta WHERE k = 'crypto_enabled'"
            ).fetchone()
            if row is not None:
                crypto = str(row[0]).strip().lower() in ("1", "true", "yes")
            ro_row = conn.execute("SELECT v FROM lite_meta WHERE k = 'read_only'").fetchone()
            if ro_row is not None:
                read_only = str(ro_row[0]).strip().lower() in ("1", "true", "yes")
            pk_row = conn.execute("SELECT v FROM lite_meta WHERE k = 'pack_kind'").fetchone()
            if pk_row is not None:
                pack_kind = _clean_summary_token(pk_row[0], max_len=32)
            if not crypto:
                try:
                    if conn.execute("SELECT 1 FROM lite_deks LIMIT 1").fetchone() is not None:
                        crypto = True
                except sqlite3.Error:
                    pass
            if not crypto:
                try:
                    enc_hit = conn.execute(
                        "SELECT 1 FROM lite_items WHERE content LIKE 'ENC_V1:%' OR metadata_json LIKE 'ENC_V1:%' LIMIT 1"
                    ).fetchone()
                    if enc_hit is not None:
                        crypto = True
                except sqlite3.Error:
                    pass
            row_cnt = conn.execute(
                "SELECT COUNT(*) FROM lite_items WHERE state = 'active' AND (visibility IS NULL OR visibility = 'shared_local')"
            ).fetchone()
            active_items = int(row_cnt[0]) if row_cnt else 0
            row_con = conn.execute(
                """
                SELECT COUNT(*) FROM lite_relations r
                JOIN lite_items s ON s.item_id = r.source_id AND s.namespace = r.namespace
                JOIN lite_items t ON t.item_id = r.target_id AND t.namespace = r.namespace
                WHERE r.state = 'active' AND r.rel_type = 'CONTRADICTS'
                  AND s.state = 'active' AND (s.visibility IS NULL OR s.visibility = 'shared_local')
                  AND t.state = 'active' AND (t.visibility IS NULL OR t.visibility = 'shared_local')
                """
            ).fetchone()
            conflicts = int(row_con[0]) if row_con else 0
            row_ts = conn.execute(
                "SELECT MAX(updated_at) FROM lite_items "
                "WHERE state = 'active' AND (visibility IS NULL OR visibility = 'shared_local')"
            ).fetchone()
            updated_at = str(row_ts[0] or "") if row_ts else ""
            if not crypto:
                try:
                    ws_rows = conn.execute(
                        "SELECT topic FROM lite_working_state WHERE namespace = 'default' ORDER BY updated_at DESC LIMIT 8"
                    ).fetchall()
                    for wr in ws_rows:
                        raw_tp = str(wr[0] or "").strip()
                        if raw_tp.startswith("ENC_V1:"):
                            continue
                        tp = _clean_summary_token(raw_tp, max_len=64)
                        if tp and tp not in topics:
                            topics.append(tp)
                        if len(topics) >= 5:
                            break
                except sqlite3.Error:
                    pass
                tag_counts: Counter[str] = Counter()
                pack_counts: Counter[str] = Counter()
                dt_counts: Counter[str] = Counter()
                try:
                    mrows = conn.execute(
                        "SELECT metadata_json FROM lite_items "
                        "WHERE state = 'active' AND (visibility IS NULL OR visibility = 'shared_local') "
                        "ORDER BY valid_time DESC, created_at DESC LIMIT 200"
                    ).fetchall()
                    for mr in mrows:
                        raw_m = str(mr[0] or "").strip()
                        if not raw_m or raw_m.startswith("ENC_V1:"):
                            continue
                        try:
                            meta = json.loads(raw_m)
                        except Exception:
                            continue
                        if not isinstance(meta, Mapping):
                            continue
                        dt = _clean_summary_token(meta.get("doc_type"), max_len=32).lower()
                        if dt:
                            dt_counts[dt] += 1
                        sp = _clean_summary_token(meta.get("source_pack"), max_len=64)
                        if sp:
                            pack_counts[sp] += 1
                        rtags = meta.get("tags")
                        if isinstance(rtags, list):
                            for tg in rtags[:12]:
                                ts = _clean_summary_token(tg, max_len=64).lstrip("#")
                                if ts and not ts.startswith("pack:"):
                                    tag_counts[ts] += 1
                except sqlite3.Error:
                    pass
                source_packs = [p for p, _ in pack_counts.most_common(8)]
                top_tags = [t for t, _ in tag_counts.most_common(8)]
                doc_types = [d for d, _ in dt_counts.most_common(6)]
        finally:
            conn.close()
    except sqlite3.Error:
        pass
    return {
        "db_size_bytes": size_bytes,
        "active_items": active_items,
        "active_contradictions": conflicts,
        "read_only": read_only,
        "pack_kind": pack_kind or None,
        "crypto_enabled": crypto,
        "summary_redacted": crypto,
        "last_updated_at": updated_at,
        "topics": topics,
        "source_packs": source_packs,
        "top_tags": top_tags,
        "doc_types": doc_types,
    }


def set_project_read_only(
    slug: str,
    read_only: bool,
    *,
    home: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Lock or unlock an initialized named project DB (`read_only` guardrail; refuses locking 'personal')."""
    clean = validate_project_slug(slug, allow_personal=False)
    target = project_db_path(clean, home=home)
    if not target.is_file():
        raise PersonalLiteValidationError(f"Project DB not found: {clean!r}")
    summary = _inspect_db_summary(target)
    eng = MoriesPersonalLiteEngine(
        db_path=target,
        crypto_enabled=bool(summary.get("crypto_enabled")),
        local_ml_mode="off",
    )
    try:
        res = eng.set_read_only(bool(read_only))
    finally:
        eng.close()
    res["project"] = clean
    return res


def list_projects(*, home: Optional[str | Path] = None) -> Dict[str, Any]:
    """Pure directory scan of personal + per-project SQLite stores (zero catalog.db)."""
    root = resolve_lite_home(home)
    bindings = load_bindings(home=root)
    by_slug_dirs: Dict[str, List[str]] = {}
    for d, s in bindings.items():
        by_slug_dirs.setdefault(s, []).append(d)

    entries: List[Dict[str, Any]] = []
    personal_file = root / "personal.db"
    if personal_file.is_file() and not personal_file.is_symlink():
        entries.append({
            "project": "personal",
            "db_path": str(personal_file),
            "bound_directories": sorted(by_slug_dirs.get("personal", [])),
            **_inspect_db_summary(personal_file),
        })
    legacy_file = root / "mories_lite.db"
    if legacy_file.is_file() and not legacy_file.is_symlink():
        entries.append({
            "project": "legacy:mories_lite",
            "db_path": str(legacy_file),
            "bound_directories": [],
            **_inspect_db_summary(legacy_file),
        })

    proj_dir = root / "projects"
    if proj_dir.is_dir() and not proj_dir.is_symlink():
        for db_file in sorted(proj_dir.glob("*.db")):
            if db_file.is_symlink() or not db_file.is_file():
                continue
            slug = db_file.stem
            try:
                validate_project_slug(slug, allow_personal=False)
            except PersonalLiteValidationError:
                continue
            entries.append({
                "project": slug,
                "db_path": str(db_file),
                "bound_directories": sorted(by_slug_dirs.get(slug, [])),
                **_inspect_db_summary(db_file),
            })

    return {
        "ok": True,
        "lite_home": str(root),
        "project_count": len(entries),
        "projects": entries,
    }


def promote_item_to_personal(
    source_engine: MoriesPersonalLiteEngine,
    personal_engine: MoriesPersonalLiteEngine,
    *,
    item_id: str,
    from_project: str,
    namespace: str = "default",
    viewer_agent_id: Optional[str] = None,
    allow_private: bool = False,
    allow_untrusted: bool = False,
) -> Dict[str, Any]:
    """Explicit single-user idempotent copy of one active fact/decision from a project DB to personal.db.

    Security invariants:
      - Fails closed on `crypto_enabled=True -> False` confidentiality downgrade.
      - Rejects `agent_private` / `conversation_private` unless `allow_private=True`.
      - Rejects untrusted email/quote origins (`external_untrusted`, `promo_quarantine`, `unverified_quote`)
        unless `allow_untrusted=True`, and strips local-only `bcc_local_only` metadata.
      - Preserves `subject_id` and records provenance metadata (`promoted_from_project`,
        `promoted_from_item_id`, `promoted_from_sha256`).
      - Idempotent via deterministic `request_id = f"promote:{from_project}:{item_id}"`.
    """
    clean_proj = validate_project_slug(from_project, allow_personal=False)
    if source_engine.crypto_enabled and not personal_engine.crypto_enabled:
        raise PersonalLiteValidationError(
            "Refusing to promote from an encrypted project DB into a plaintext personal.db "
            "(enable crypto_enabled=True on personal.db first)"
        )
    detail = source_engine.get_item(
        item_id,
        namespace=namespace,
        viewer_agent_id=viewer_agent_id,
    )
    if not detail.get("ok"):
        raise PersonalLiteValidationError(f"Source item not found or invisible: {item_id}")
    item = detail.get("item") or detail
    if str(item.get("state") or "") != "active":
        raise PersonalLiteValidationError(f"Only active items can be promoted (got state={item.get('state')!r})")
    kind = str(item.get("memory_kind") or "")
    if kind not in ("fact", "decision"):
        raise PersonalLiteValidationError(
            f"Only 'fact' or 'decision' items can be promoted to personal.db (got {kind!r})"
        )
    vis = str(item.get("visibility") or "shared_local")
    if vis != "shared_local" and not allow_private:
        raise PersonalLiteValidationError(
            f"Refusing to promote non-shared item (visibility={vis!r}); pass allow_private=True to override"
        )
    src_meta = dict(item.get("metadata") or {}) if isinstance(item.get("metadata"), Mapping) else {}
    tier = str(src_meta.get("trust_tier") or "").strip().lower()
    if tier in ("external_untrusted", "promo_quarantine", "unverified_quote") and not allow_untrusted:
        raise PersonalLiteValidationError(
            f"Refusing to promote untrusted-origin item (trust_tier={tier!r}); pass allow_untrusted=True to override"
        )
    src_meta.pop("bcc_local_only", None)
    src_meta.update({
        "promoted_from_project": clean_proj,
        "promoted_from_item_id": str(item["item_id"]),
        "promoted_from_sha256": str(item.get("content_sha256") or ""),
        "detached_copy": True,
    })
    res = personal_engine.remember(
        content=str(item["content"]),
        namespace="default",
        memory_kind=kind,
        valid_time=item.get("valid_time"),
        subject_id=item.get("subject_id"),
        agent_id=str(item.get("agent_id") or "default"),
        visibility=vis,
        metadata=src_meta,
        request_id=f"promote:{clean_proj}:{item['item_id']}",
    )
    return {
        "ok": True,
        "from_project": clean_proj,
        "source_item_id": str(item["item_id"]),
        "personal_item_id": str(res["item_id"]),
        "idempotent_replay": bool(res.get("idempotent_replay", False)),
        "detached_copy": True,
        "subject_id_preserved": item.get("subject_id") is not None,
    }
