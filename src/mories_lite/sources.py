"""Zero-dependency multi-wiki source registry & pure-stdlib adapters (local, GitHub, S3/MinIO/R2).

Security invariants:
- Zero secrets persisted in `sources.json`, SQLite DBs, CLI argv, or Knowledge Packs.
- Only indirect credential references (`auth_env`, `token_file`, `env_prefix`, `creds_file`) are stored.
- `--token-file` / `--creds-file` enforce `O_NOFOLLOW | O_NONBLOCK`, `S_ISREG`, `<= 8 KiB`, POSIX `0600`
  (no group/world permissions), owner UID match, and must reside outside synced local vaults.
- Authenticated GitHub and S3 requests enforce `max_redirects=0` (zero `Authorization` / STS leak),
  pinned-IP HTTPS/TLS>=1.2, and permanent IMDS/link-local SSRF blocking even under `--allow-private-endpoint`.
"""

from __future__ import annotations

import configparser
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Protocol, Sequence, Tuple

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

from .importers import (
    MAX_IMPORT_FILE_BYTES,
    MAX_IMPORT_FILES,
    _safe_read_text_file,
    is_safe_wiki_relpath,
)
from .pack import (
    PackSecurityError,
    _is_loopback_ip,
    https_request_pinned,
)
from .projects import (
    _reject_symlinks_in_path,
    resolve_lite_home,
    validate_project_slug,
)
from .store import (
    ALLOWED_MEMORY_KINDS,
    PersonalLiteError,
    PersonalLiteValidationError,
    _SENSITIVE_VALUE_RE,
    _now_utc_iso,
    _validate_namespace,
)

SOURCES_SCHEMA_VERSION = "mories.lite.sources.v1"
MAX_SOURCES_LIMIT = 64
MAX_SOURCES_BYTES = 256 * 1024
MAX_CRED_FILE_BYTES = 8 * 1024
MAX_LOCAL_SCAN_ENTRIES = 50_000
MAX_LOCAL_DIR_DEPTH = 16
MAX_GITHUB_TREE_BYTES = 8 * 1024 * 1024
MAX_S3_XML_BYTES = 4 * 1024 * 1024
MAX_S3_LIST_PAGES = 20

SOURCE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
ENV_VAR_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
ENV_PREFIX_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,31}$")
REGION_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
GITHUB_OWNER_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
GITHUB_REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,120}$")
EMPTY_PAYLOAD_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

ALLOWED_SOURCE_KINDS: frozenset[str] = frozenset({"local", "github", "s3"})
ALLOWED_SYNC_PROFILES: frozenset[str] = frozenset({"obsidian", "llm-wiki", "rd", "claude-md"})


class SourceSyncError(PersonalLiteError):
    """Raised when a wiki source configuration, credential, or remote fetch fails closed."""


def sanitize_error_text(raw: Any, *, max_len: int = 200) -> str:
    """Scrub potential tokens/secrets and control chars from error messages before storing or printing."""
    txt = str(raw or "").replace("\r", " ").replace("\n", " ").strip()
    txt = _SENSITIVE_VALUE_RE.sub("[REDACTED]", txt)
    txt = re.sub(r"(?i)(authorization|x-amz-security-token|token|secret|password)\s*[:=]\s*\S+", r"\1=[REDACTED]", txt)
    txt = "".join(ch if (32 <= ord(ch) < 127 or ord(ch) >= 160) else " " for ch in txt)
    return txt[:max_len]


def validate_source_id(source_id: str) -> str:
    sid = str(source_id or "").strip().lower()
    if not SOURCE_ID_RE.match(sid):
        raise PersonalLiteValidationError(
            f"Invalid source id {source_id!r}; expected lowercase slug matching {SOURCE_ID_RE.pattern}"
        )
    return sid


def _assert_no_embedded_secret(val: str, *, field_name: str) -> None:
    if not val:
        return
    if _SENSITIVE_VALUE_RE.search(val):
        raise SourceSyncError(f"Refusing secret-like value in {field_name}; pass --auth-env or --token-file instead")
    if "@" in val and "://" in val:
        parsed = urllib.parse.urlsplit(val)
        if parsed.scheme.lower() in ("http", "https", "s3") and (
            parsed.username is not None or parsed.password is not None or "@" in parsed.netloc
        ):
            raise SourceSyncError(f"Credentials or '@' userinfo in {field_name} are forbidden")


def _validate_endpoint_url(endpoint: str, *, allow_loopback_http: bool = True) -> str:
    clean = str(endpoint or "").strip().rstrip("/")
    if not clean:
        return ""
    if len(clean) > 512 or any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in clean):
        raise SourceSyncError("Invalid --endpoint URL")
    _assert_no_embedded_secret(clean, field_name="endpoint")
    parsed = urllib.parse.urlsplit(clean)
    scheme = parsed.scheme.lower()
    if scheme == "https":
        pass
    elif scheme == "http" and allow_loopback_http:
        host = (parsed.hostname or "").strip().lower()
        if host not in ("localhost", "127.0.0.1", "::1") and not _is_loopback_ip(host):
            raise SourceSyncError(
                "Plaintext http:// --endpoint is forbidden for non-loopback hosts; use https:// (with --ca-bundle if needed)"
            )
    else:
        raise SourceSyncError(f"Unsupported --endpoint scheme {parsed.scheme!r}; use https://")
    if not parsed.hostname or parsed.query or parsed.fragment:
        raise SourceSyncError("--endpoint must be a base URL without query or fragment")
    return clean


def parse_source_uri(raw_uri: str) -> Dict[str, str]:
    """Parse a user-supplied source URI into `{kind, canonical_uri, ...}` fail-closed."""
    raw = str(raw_uri or "").strip()
    if not raw or len(raw) > 1024 or any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise SourceSyncError("Invalid source URI")
    low = raw.lower()

    if low.startswith("github://"):
        rest = raw[len("github://"):].strip("/")
        if not rest or "@" in rest and rest.startswith("@"):
            raise SourceSyncError("Invalid github:// URI; expected github://<owner>/<repo>[@<ref>][/<subpath>]")
        parts = rest.split("/")
        if len(parts) < 2:
            raise SourceSyncError("Invalid github:// URI; expected github://<owner>/<repo>[@<ref>][/<subpath>]")
        owner = parts[0].strip()
        repo_part = parts[1].strip()
        ref = "HEAD"
        if "@" in repo_part:
            repo, ref = repo_part.split("@", 1)
        else:
            repo = repo_part
        if repo.endswith(".git") and len(repo) > 4:
            repo = repo[:-4]
        subpath_parts = [p for p in parts[2:] if p]
        if not GITHUB_OWNER_REPO_RE.match(owner) or not GITHUB_OWNER_REPO_RE.match(repo):
            raise SourceSyncError(f"Invalid GitHub owner/repo in URI: {raw!r}")
        if not GITHUB_REF_RE.match(ref) or ".." in ref or ref.startswith("/") or ref.endswith("/"):
            raise SourceSyncError(f"Invalid GitHub ref {ref!r} in URI")
        for seg in subpath_parts:
            if seg in (".", "..") or "\\" in seg or "\x00" in seg:
                raise SourceSyncError(f"Invalid subpath segment {seg!r} in GitHub URI")
        subpath = "/".join(subpath_parts)
        canon = f"github://{owner}/{repo}@{ref}" + (f"/{subpath}" if subpath else "")
        return {"kind": "github", "uri": canon, "owner": owner, "repo": repo, "ref": ref, "subpath": subpath}

    if low.startswith("s3://"):
        _assert_no_embedded_secret(raw, field_name="uri")
        rest = raw[len("s3://"):].strip("/")
        if not rest:
            raise SourceSyncError("Invalid s3:// URI; expected s3://<bucket>[/<prefix>]")
        parts = rest.split("/", 1)
        bucket = parts[0].strip()
        prefix = parts[1].strip("/") if len(parts) > 1 else ""
        if not BUCKET_RE.match(bucket) or ".." in bucket:
            raise SourceSyncError(f"Invalid S3 bucket name {bucket!r}")
        if prefix:
            for seg in prefix.split("/"):
                if seg in ("", ".", "..") or "\\" in seg or "\x00" in seg:
                    raise SourceSyncError(f"Invalid S3 prefix segment {seg!r}")
        canon = f"s3://{bucket}" + (f"/{prefix}" if prefix else "")
        return {"kind": "s3", "uri": canon, "bucket": bucket, "prefix": prefix}

    # Local directory path (accepts plain path or local://...)
    local_raw = raw[len("local://"):] if low.startswith("local://") else raw
    if "://" in local_raw:
        raise SourceSyncError(f"Unsupported source URI scheme in {raw!r}; expected local path, github://, or s3://")
    p = Path(local_raw).expanduser()
    _reject_symlinks_in_path(p, label="wiki source path")
    resolved = p.resolve()
    home_dir = Path.home().resolve()
    if resolved == Path(resolved.anchor) or resolved == home_dir:
        raise SourceSyncError(f"Refusing overly broad local source root {resolved}; choose a dedicated wiki directory")
    if not resolved.exists() or not resolved.is_dir():
        raise SourceSyncError(f"Local wiki source directory does not exist: {resolved}")
    return {"kind": "local", "uri": str(resolved), "local_path": str(resolved)}


def _read_secret_file_strict(
    raw_path: str,
    *,
    label: str,
    forbidden_dirs: Sequence[Path] = (),
) -> str:
    """Read a small credential file (`<= 8 KiB`) with `O_NOFOLLOW`, `S_ISREG`, POSIX `0600` & UID checks."""
    clean = str(raw_path or "").strip()
    if not clean or any(ord(c) < 32 or ord(c) == 127 for c in clean):
        raise SourceSyncError(f"Invalid {label} path")
    p = Path(clean).expanduser()
    _reject_symlinks_in_path(p, label=label)
    resolved = p.resolve()
    for fdir in forbidden_dirs:
        try:
            resolved.relative_to(fdir.resolve())
            raise SourceSyncError(f"Refusing {label} located inside synced wiki directory ({fdir})")
        except ValueError:
            pass
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(resolved), flags)
    except OSError as exc:
        raise SourceSyncError(f"Cannot open {label}: {exc.strerror or type(exc).__name__}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SourceSyncError(f"{label} must be a regular file")
        if st.st_size > MAX_CRED_FILE_BYTES:
            raise SourceSyncError(f"{label} exceeds {MAX_CRED_FILE_BYTES} B limit")
        if os.name == "posix":
            if (st.st_mode & 0o077) != 0:
                raise SourceSyncError(
                    f"Refusing {label} with insecure permissions {oct(st.st_mode & 0o777)}; run `chmod 600`"
                )
            if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
                raise SourceSyncError(f"Refusing {label} not owned by current user")
        chunks: List[bytes] = []
        total = 0
        while True:
            buf = os.read(fd, 4096)
            if not buf:
                break
            total += len(buf)
            if total > MAX_CRED_FILE_BYTES:
                raise SourceSyncError(f"{label} exceeds {MAX_CRED_FILE_BYTES} B limit")
            chunks.append(buf)
    finally:
        os.close(fd)
    try:
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError:
        raise SourceSyncError(f"{label} is not valid UTF-8 text") from None


def resolve_github_token(
    auth_cfg: Mapping[str, Any],
    *,
    api_base: str = "https://api.github.com",
    forbidden_dirs: Sequence[Path] = (),
) -> Optional[str]:
    """Resolve optional GitHub PAT from `token_file` or `auth_env` (never from `sources.json` value).

    Opportunistic `GITHUB_TOKEN` env fallback is restricted strictly to `https://api.github.com`
    so a personal GitHub PAT is never leaked to custom `--endpoint` servers.
    """
    token_file = str(auth_cfg.get("token_file") or "").strip()
    auth_env = str(auth_cfg.get("auth_env") or "").strip()
    if token_file:
        text = _read_secret_file_strict(token_file, label="token_file", forbidden_dirs=forbidden_dirs)
        tok = text.strip().splitlines()[0].strip() if text.strip() else ""
        if not tok:
            raise SourceSyncError("GitHub token_file is empty")
        if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in tok):
            raise SourceSyncError("GitHub token_file contains invalid whitespace/control characters")
        return tok
    if auth_env:
        if not ENV_VAR_NAME_RE.match(auth_env):
            raise SourceSyncError(f"Invalid auth_env variable name: {auth_env!r}")
        tok = (os.environ.get(auth_env) or "").strip()
        if not tok:
            raise SourceSyncError(f"Required environment variable {auth_env!r} is not set")
        if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in tok):
            raise SourceSyncError(f"Environment variable {auth_env!r} contains invalid characters")
        return tok
    # Opportunistic standard GITHUB_TOKEN ONLY for official api.github.com
    if str(api_base or "").strip().rstrip("/").lower() == "https://api.github.com":
        default_tok = (os.environ.get("GITHUB_TOKEN") or "").strip()
        if default_tok and not any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in default_tok):
            return default_tok
    return None


def resolve_s3_credentials(
    auth_cfg: Mapping[str, Any],
    *,
    forbidden_dirs: Sequence[Path] = (),
) -> Tuple[str, str, str]:
    """Resolve `(access_key_id, secret_access_key, session_token)` from `creds_file` or `env_prefix`."""
    creds_file = str(auth_cfg.get("creds_file") or "").strip()
    creds_profile = str(auth_cfg.get("creds_profile") or "default").strip() or "default"
    env_prefix = str(auth_cfg.get("env_prefix") or "AWS_").strip() or "AWS_"

    if creds_file:
        raw = _read_secret_file_strict(creds_file, label="creds_file", forbidden_dirs=forbidden_dirs)
        ak = ""
        sk = ""
        st = ""
        # Support standard AWS INI (`[default]`) or plain `KEY=VALUE`
        if "[" in raw and "]" in raw:
            cp = configparser.ConfigParser(interpolation=None)
            try:
                cp.read_string(raw)
            except configparser.Error as exc:
                raise SourceSyncError(f"Invalid INI in creds_file: {type(exc).__name__}") from None
            if creds_profile not in cp:
                raise SourceSyncError(f"Profile {creds_profile!r} not found in creds_file")
            sec = cp[creds_profile]
            ak = (sec.get("aws_access_key_id") or sec.get("access_key_id") or "").strip()
            sk = (sec.get("aws_secret_access_key") or sec.get("secret_access_key") or "").strip()
            st = (sec.get("aws_session_token") or sec.get("session_token") or "").strip()
        else:
            kv: Dict[str, str] = {}
            for line in raw.splitlines():
                s = line.strip()
                if not s or s.startswith("#") or "=" not in s:
                    continue
                k, v = s.split("=", 1)
                kv[k.strip().lower()] = v.strip().strip('"').strip("'")
            ak = kv.get("aws_access_key_id") or kv.get("access_key_id") or ""
            sk = kv.get("aws_secret_access_key") or kv.get("secret_access_key") or ""
            st = kv.get("aws_session_token") or kv.get("session_token") or ""
        if not ak or not sk:
            raise SourceSyncError("creds_file must define aws_access_key_id and aws_secret_access_key")
        return ak, sk, st

    if not ENV_PREFIX_RE.match(env_prefix):
        raise SourceSyncError(f"Invalid env_prefix {env_prefix!r}")
    ak = (os.environ.get(f"{env_prefix}ACCESS_KEY_ID") or "").strip()
    sk = (os.environ.get(f"{env_prefix}SECRET_ACCESS_KEY") or "").strip()
    st = (os.environ.get(f"{env_prefix}SESSION_TOKEN") or "").strip()
    if not ak or not sk:
        raise SourceSyncError(
            f"S3 credentials missing: set {env_prefix}ACCESS_KEY_ID & {env_prefix}SECRET_ACCESS_KEY or --creds-file"
        )
    return ak, sk, st


# ─────────────────────────────────────────────────────────────────────────────
# Source Registry (`~/.mories/lite/sources.json`, 0600, flock, 0 secrets)
# ─────────────────────────────────────────────────────────────────────────────

def sources_registry_path(*, home: Optional[str | Path] = None) -> Path:
    return resolve_lite_home(home) / "sources.json"


@contextmanager
def _sources_lock(*, home: Optional[str | Path] = None) -> Iterator[None]:
    base = resolve_lite_home(home)
    base.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(base, 0o700)
    except OSError:
        pass
    lock_file = base / ".sources.json.lock"
    _reject_symlinks_in_path(lock_file, label="sources lock")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(lock_file), flags, 0o600)
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _read_sources_raw_unlocked(*, home: Optional[str | Path] = None) -> Dict[str, Dict[str, Any]]:
    path = sources_registry_path(home=home)
    if not path.exists():
        return {}
    _reject_symlinks_in_path(path, label="sources registry")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise SourceSyncError(f"Failed to read sources registry: {exc.strerror or type(exc).__name__}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_SOURCES_BYTES:
            os.close(fd)
            raise SourceSyncError("Invalid or oversized sources.json registry")
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read(MAX_SOURCES_BYTES + 1)
        if len(raw) > MAX_SOURCES_BYTES:
            raise SourceSyncError("sources.json exceeds 256 KiB limit")
    except SourceSyncError:
        raise
    except OSError as exc:
        raise SourceSyncError(f"Failed to read sources registry: {exc.strerror or type(exc).__name__}") from None
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SourceSyncError(f"Corrupted sources.json: {type(exc).__name__}") from None
    if not isinstance(obj, dict) or not isinstance(obj.get("sources"), dict):
        raise SourceSyncError("Malformed sources.json structure")
    out: Dict[str, Dict[str, Any]] = {}
    for k, v in obj["sources"].items():
        if isinstance(k, str) and isinstance(v, dict):
            out[k] = dict(v)
    return out


def _write_sources_unlocked(sources_map: Mapping[str, Mapping[str, Any]], *, home: Optional[str | Path] = None) -> Path:
    path = sources_registry_path(home=home)
    path.parent.mkdir(parents=True, exist_ok=True)
    _reject_symlinks_in_path(path, label="sources registry")
    payload = {
        "schema_version": SOURCES_SCHEMA_VERSION,
        "updated_at": _now_utc_iso(),
        "sources": {k: dict(v) for k, v in sorted(sources_map.items())},
    }
    raw = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    raw_bytes = raw.encode("utf-8")
    if len(raw_bytes) > MAX_SOURCES_BYTES:
        raise SourceSyncError("sources.json exceeds 256 KiB limit")
    # Fail-closed final secret scan before persisting to disk
    if _SENSITIVE_VALUE_RE.search(raw):
        raise SourceSyncError("Refusing to write secret-like value into sources.json")
    fd, tmp_name = tempfile.mkstemp(prefix=".sources.", suffix=".tmp", dir=str(path.parent))
    try:
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw_bytes)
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
    return path


def load_sources(*, home: Optional[str | Path] = None, project: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """Load registered wiki sources from `~/.mories/lite/sources.json` (read-only snapshot; zero disk writes if absent)."""
    if not sources_registry_path(home=home).exists():
        return {}
    with _sources_lock(home=home):
        all_sources = _read_sources_raw_unlocked(home=home)
    if project is None:
        return all_sources
    proj_slug = validate_project_slug(project, allow_personal=True)
    return {sid: cfg for sid, cfg in all_sources.items() if str(cfg.get("project") or "personal") == proj_slug}


def sanitize_source_for_ui(cfg: Mapping[str, Any]) -> Dict[str, Any]:
    """Return a UI/status-safe view of a source config with ZERO auth refs, token paths, or host abs paths."""
    kind = str(cfg.get("kind") or "local")
    sid = str(cfg.get("source_id") or "")
    raw_uri = str(cfg.get("uri") or "")
    display_uri = f"local://{sid}" if kind == "local" else raw_uri
    return {
        "source_id": sid,
        "kind": kind,
        "uri": display_uri,
        "project": str(cfg.get("project") or "personal"),
        "namespace": str(cfg.get("namespace") or "default"),
        "profile": str(cfg.get("profile") or "obsidian"),
        "interval_sec": int(cfg.get("interval_sec") or 300),
        "enabled": bool(cfg.get("enabled", True)),
        "created_at": str(cfg.get("created_at") or ""),
    }


def register_source(
    source_id: str,
    uri: str,
    *,
    project: str = "personal",
    namespace: str = "default",
    profile: str = "obsidian",
    default_kind: str = "fact",
    interval_sec: int = 300,
    enabled: bool = True,
    auto_audit: bool = False,
    endpoint: str = "",
    region: str = "",
    path_style: bool = False,
    ca_bundle: str = "",
    allow_private_endpoint: bool = False,
    auth_env: str = "",
    token_file: str = "",
    env_prefix: str = "",
    creds_file: str = "",
    creds_profile: str = "",
    overwrite: bool = False,
    home: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Validate and register a local, GitHub, or S3 wiki source in `~/.mories/lite/sources.json` (0 secrets)."""
    sid = validate_source_id(source_id)
    proj = validate_project_slug(project, allow_personal=True)
    ns = _validate_namespace(namespace)
    prof = str(profile or "obsidian").strip().lower()
    if prof not in ALLOWED_SYNC_PROFILES:
        raise PersonalLiteValidationError(
            f"Unsupported sync profile {profile!r}; expected one of {sorted(ALLOWED_SYNC_PROFILES)}"
        )
    dkind = str(default_kind or "fact").strip().lower()
    if dkind not in ALLOWED_MEMORY_KINDS:
        raise PersonalLiteValidationError(f"Unsupported default_kind {default_kind!r}")
    interval = max(5, min(int(interval_sec), 86400))

    parsed = parse_source_uri(uri)
    kind = parsed["kind"]

    clean_endpoint = _validate_endpoint_url(endpoint, allow_loopback_http=True) if endpoint else ""
    clean_region = str(region or "").strip().lower()
    if clean_region and not REGION_RE.match(clean_region):
        raise SourceSyncError(f"Invalid --region {region!r}")
    clean_ca = str(ca_bundle or "").strip()
    if clean_ca:
        _reject_symlinks_in_path(Path(clean_ca).expanduser(), label="ca_bundle")
        clean_ca = str(Path(clean_ca).expanduser().resolve())

    clean_auth_env = str(auth_env or "").strip()
    if clean_auth_env and not ENV_VAR_NAME_RE.match(clean_auth_env):
        raise SourceSyncError(f"Invalid --auth-env {auth_env!r}; expected uppercase env var name (e.g. GITHUB_TOKEN)")
    clean_env_prefix = str(env_prefix or "").strip()
    if clean_env_prefix and not ENV_PREFIX_RE.match(clean_env_prefix):
        raise SourceSyncError(f"Invalid --env-prefix {env_prefix!r}; expected uppercase prefix (e.g. AWS_ or TEAM_S3_)")

    forbidden_dirs = [Path(parsed["local_path"])] if kind == "local" else []
    clean_token_file = ""
    if token_file:
        _read_secret_file_strict(token_file, label="token_file", forbidden_dirs=forbidden_dirs)
        clean_token_file = str(Path(token_file).expanduser().resolve())
    clean_creds_file = ""
    if creds_file:
        _read_secret_file_strict(creds_file, label="creds_file", forbidden_dirs=forbidden_dirs)
        clean_creds_file = str(Path(creds_file).expanduser().resolve())
    clean_creds_profile = str(creds_profile or "").strip()
    if clean_creds_profile and (len(clean_creds_profile) > 64 or any(ord(c) < 32 for c in clean_creds_profile)):
        raise SourceSyncError("Invalid --creds-profile")

    for fname, fval in (
        ("uri", parsed["uri"]),
        ("endpoint", clean_endpoint),
        ("token_file", clean_token_file),
        ("creds_file", clean_creds_file),
        ("ca_bundle", clean_ca),
    ):
        _assert_no_embedded_secret(fval, field_name=fname)

    record: Dict[str, Any] = {
        "source_id": sid,
        "kind": kind,
        "uri": parsed["uri"],
        "project": proj,
        "namespace": ns,
        "profile": prof,
        "default_kind": dkind,
        "interval_sec": interval,
        "enabled": bool(enabled),
        "auto_audit": bool(auto_audit),
        "endpoint": clean_endpoint,
        "region": clean_region or ("us-east-1" if kind == "s3" else ""),
        "path_style": bool(path_style),
        "ca_bundle": clean_ca,
        "allow_private_endpoint": bool(allow_private_endpoint),
        "auth": {
            "auth_env": clean_auth_env,
            "token_file": clean_token_file,
            "env_prefix": clean_env_prefix,
            "creds_file": clean_creds_file,
            "creds_profile": clean_creds_profile,
        },
        "created_at": _now_utc_iso(),
    }

    with _sources_lock(home=home):
        existing = _read_sources_raw_unlocked(home=home)
        if sid in existing and not overwrite:
            raise PersonalLiteValidationError(
                f"Source {sid!r} already exists (pass --overwrite or remove it first)"
            )
        if sid not in existing and len(existing) >= MAX_SOURCES_LIMIT:
            raise PersonalLiteValidationError(f"Maximum sources limit ({MAX_SOURCES_LIMIT}) reached")
        if sid in existing:
            record["created_at"] = str(existing[sid].get("created_at") or record["created_at"])
        existing[sid] = record
        reg_path = _write_sources_unlocked(existing, home=home)

    return {"ok": True, "source": record, "registry_path": str(reg_path)}


def remove_source(source_id: str, *, home: Optional[str | Path] = None) -> Dict[str, Any]:
    sid = validate_source_id(source_id)
    with _sources_lock(home=home):
        existing = _read_sources_raw_unlocked(home=home)
        removed = existing.pop(sid, None)
        if removed is None:
            return {"ok": False, "error": "not_found", "source_id": sid}
        reg_path = _write_sources_unlocked(existing, home=home)
    return {"ok": True, "removed": removed, "registry_path": str(reg_path)}


# ─────────────────────────────────────────────────────────────────────────────
# Uniform Adapter Protocol + 3 Pure-Stdlib Implementations
# ─────────────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class RemoteEntry:
    rel_path: str
    remote_etag: str
    size_bytes: int
    source_uri: str
    fetch_ref: str = ""
    stat_sig: Tuple[int, int, int] = (0, 0, 0)  # (mtime_ns, size, ino) for local debounce


@dataclass(frozen=True)
class SyncSnapshot:
    entries: Dict[str, RemoteEntry]
    next_cursor: Dict[str, Any] = field(default_factory=dict)
    not_modified: bool = False
    is_complete: bool = True
    incomplete_reason: str = ""
    skipped_sensitive: int = 0
    skipped_symlink: int = 0
    skipped_oversized: int = 0


class WikiSourceAdapter(Protocol):
    def list_entries(self, prev_cursor: Mapping[str, Any]) -> SyncSnapshot: ...
    def fetch_text(self, entry: RemoteEntry) -> str: ...


HttpRequester = Callable[..., Tuple[int, Dict[str, str], bytes, str]]


class LocalWikiAdapter:
    """Pure-stdlib local vault scanner (`os.scandir`, non-symlink, bounded scan & depth)."""

    def __init__(self, source_cfg: Mapping[str, Any], *, max_files: int = MAX_IMPORT_FILES) -> None:
        self.source_id = validate_source_id(str(source_cfg["source_id"]))
        self.profile = str(source_cfg.get("profile") or "obsidian").strip().lower()
        p = Path(str(source_cfg["uri"])).expanduser()
        _reject_symlinks_in_path(p, label="local wiki source")
        self.root = p.resolve()
        self.max_files = max(1, min(int(max_files), MAX_IMPORT_FILES))

    def list_entries(self, prev_cursor: Mapping[str, Any]) -> SyncSnapshot:
        _ = prev_cursor
        if not self.root.exists() or not self.root.is_dir():
            raise SourceSyncError(f"Local source directory missing: {self.root}")
        entries: Dict[str, RemoteEntry] = {}
        skipped_sensitive = 0
        skipped_symlink = 0
        skipped_oversized = 0
        scanned = 0
        is_complete = True
        incomplete_reason = ""

        stack: List[Tuple[Path, int]] = [(self.root, 0)]
        while stack:
            cur_dir, depth = stack.pop()
            if depth > MAX_LOCAL_DIR_DEPTH:
                is_complete = False
                incomplete_reason = f"local_max_depth_exceeded:{MAX_LOCAL_DIR_DEPTH}"
                continue
            try:
                with os.scandir(cur_dir) as it:
                    children = sorted(list(it), key=lambda e: e.name)
            except OSError:
                is_complete = False
                incomplete_reason = "local_scandir_error"
                continue

            sub_dirs: List[Tuple[Path, int]] = []
            for de in children:
                scanned += 1
                if scanned > MAX_LOCAL_SCAN_ENTRIES:
                    is_complete = False
                    incomplete_reason = f"local_scan_cap:{MAX_LOCAL_SCAN_ENTRIES}"
                    break
                try:
                    if de.is_symlink():
                        skipped_symlink += 1
                        continue
                    is_d = de.is_dir(follow_symlinks=False)
                except OSError:
                    continue
                child_path = Path(de.path)
                rel_posix = child_path.relative_to(self.root).as_posix()
                if is_d:
                    # Prune hidden/sensitive/ignored dirs early
                    ok_probe, reason_probe = is_safe_wiki_relpath(f"{rel_posix}/probe.md", profile=self.profile)
                    if not ok_probe:
                        if reason_probe == "sensitive":
                            skipped_sensitive += 1
                        continue
                    sub_dirs.append((child_path, depth + 1))
                    continue

                ok_rel, reason = is_safe_wiki_relpath(rel_posix, profile=self.profile)
                if not ok_rel:
                    if reason == "sensitive":
                        skipped_sensitive += 1
                    continue
                try:
                    st = de.stat(follow_symlinks=False)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                if st.st_size > MAX_IMPORT_FILE_BYTES:
                    skipped_oversized += 1
                    continue
                if len(entries) >= self.max_files:
                    is_complete = False
                    incomplete_reason = f"local_file_cap:{self.max_files}"
                    break
                etag = f"{int(st.st_mtime_ns)}:{int(st.st_size)}:{int(getattr(st, 'st_ino', 0))}"
                entries[rel_posix] = RemoteEntry(
                    rel_path=rel_posix,
                    remote_etag=etag,
                    size_bytes=int(st.st_size),
                    source_uri=f"local://{self.source_id}/{rel_posix}",
                    fetch_ref=str(child_path),
                    stat_sig=(int(st.st_mtime_ns), int(st.st_size), int(getattr(st, "st_ino", 0))),
                )
            if not is_complete and incomplete_reason in (
                f"local_scan_cap:{MAX_LOCAL_SCAN_ENTRIES}",
                f"local_file_cap:{self.max_files}",
            ):
                break
            for sd in reversed(sub_dirs):
                stack.append(sd)

        return SyncSnapshot(
            entries=entries,
            next_cursor={},
            not_modified=False,
            is_complete=is_complete,
            incomplete_reason=incomplete_reason,
            skipped_sensitive=skipped_sensitive,
            skipped_symlink=skipped_symlink,
            skipped_oversized=skipped_oversized,
        )

    def fetch_text(self, entry: RemoteEntry) -> str:
        text = _safe_read_text_file(Path(entry.fetch_ref), max_bytes=MAX_IMPORT_FILE_BYTES)
        if text is None:
            raise SourceSyncError(f"Refusing oversized, binary, or non-regular local file: {entry.rel_path}")
        return text


class GitHubWikiAdapter:
    """Pure-stdlib GitHub REST API adapter (`If-None-Match` 304 + subpath subtree walk + `/git/blobs/{sha}`)."""

    def __init__(
        self,
        source_cfg: Mapping[str, Any],
        *,
        http_request: HttpRequester = https_request_pinned,
        max_files: int = MAX_IMPORT_FILES,
        timeout_sec: Optional[float] = None,
    ) -> None:
        self.source_id = validate_source_id(str(source_cfg["source_id"]))
        self.profile = str(source_cfg.get("profile") or "obsidian").strip().lower()
        parsed = parse_source_uri(str(source_cfg["uri"]))
        if parsed["kind"] != "github":
            raise SourceSyncError("GitHubWikiAdapter requires github:// URI")
        self.owner = parsed["owner"]
        self.repo = parsed["repo"]
        self.ref = parsed["ref"]
        self.subpath = parsed["subpath"]
        raw_ep = str(source_cfg.get("endpoint") or "").strip()
        self.api_base = _validate_endpoint_url(raw_ep, allow_loopback_http=True) if raw_ep else "https://api.github.com"
        self.ca_bundle = str(source_cfg.get("ca_bundle") or "")
        self.allow_private = bool(source_cfg.get("allow_private_endpoint", False))
        self.auth_cfg = dict(source_cfg.get("auth") or {})
        self.http_request = http_request
        self.max_files = max(1, min(int(max_files), MAX_IMPORT_FILES))
        self.timeout_sec = timeout_sec
        self._token = resolve_github_token(self.auth_cfg, api_base=self.api_base)

    def _base_headers(self, accept: str = "application/vnd.github+json") -> Dict[str, str]:
        hdrs = {
            "Accept": accept,
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "mories-lite-sync/0.10.4",
        }
        if self._token:
            hdrs["Authorization"] = f"Bearer {self._token}"
        return hdrs

    def _get(
        self,
        path: str,
        *,
        accept: str = "application/vnd.github+json",
        extra_headers: Optional[Mapping[str, str]] = None,
        max_bytes: int = MAX_GITHUB_TREE_BYTES,
    ) -> Tuple[int, Dict[str, str], bytes]:
        url = f"{self.api_base}{path}"
        hdrs = self._base_headers(accept=accept)
        if extra_headers:
            hdrs.update(extra_headers)
        allow_loopback_http = self.api_base.startswith("http://")
        req_kw: Dict[str, Any] = {
            "method": "GET",
            "headers": hdrs,
            "max_bytes": max_bytes,
            "ca_bundle": self.ca_bundle,
            "max_redirects": 0,  # Hard-disabled: zero Authorization leak on cross-host redirects
            "allow_private_endpoint": self.allow_private,
            "allow_loopback_http": allow_loopback_http,
        }
        if self.timeout_sec is not None:
            t_eff = max(0.2, float(self.timeout_sec))
            req_kw["timeout_sec"] = min(15.0, t_eff)
            req_kw["total_timeout_sec"] = t_eff
        status, resp_hdrs, body, _final = self.http_request(url, **req_kw)
        if status in (301, 302, 303, 307, 308):
            raise SourceSyncError(
                f"GitHub API returned redirect HTTP {status} (blocked to prevent token leakage); update repository URI"
            )
        if status in (403, 429):
            retry_after = resp_hdrs.get("retry-after") or ""
            rl_rem = resp_hdrs.get("x-ratelimit-remaining") or ""
            rl_reset = resp_hdrs.get("x-ratelimit-reset") or ""
            if rl_rem == "0" or status == 429 or retry_after:
                raise SourceSyncError(
                    f"GitHub API rate-limited (HTTP {status}, retry_after={retry_after or 'none'}, reset={rl_reset or 'unknown'})"
                )
            raise SourceSyncError(f"GitHub API access denied (HTTP {status}); check Read-Only Contents PAT")
        return status, resp_hdrs, body

    def _resolve_subpath_tree_sha(self, root_tree_sha: str) -> str:
        cur_sha = root_tree_sha
        for seg in [s for s in self.subpath.split("/") if s]:
            st, _h, body = self._get(
                f"/repos/{self.owner}/{self.repo}/git/trees/{urllib.parse.quote(cur_sha, safe='')}",
                max_bytes=MAX_GITHUB_TREE_BYTES,
            )
            if st != 200:
                raise SourceSyncError(f"GitHub subpath resolution failed (HTTP {st}) at segment {seg!r}")
            try:
                obj = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise SourceSyncError("Invalid JSON from GitHub tree API") from None
            next_sha = ""
            for item in obj.get("tree") or []:
                if isinstance(item, dict) and item.get("path") == seg and item.get("type") == "tree":
                    next_sha = str(item.get("sha") or "")
                    break
            if not next_sha:
                raise SourceSyncError(f"github_subpath_not_found: {self.subpath!r}")
            cur_sha = next_sha
        return cur_sha

    def list_entries(self, prev_cursor: Mapping[str, Any]) -> SyncSnapshot:
        prev_etag = str(prev_cursor.get("http_etag") or "").strip()
        prev_commit = str(prev_cursor.get("commit_sha") or "").strip()
        extra = {"If-None-Match": prev_etag} if prev_etag else None
        ref_q = urllib.parse.quote(self.ref, safe="/")
        st, hdrs, body = self._get(
            f"/repos/{self.owner}/{self.repo}/commits/{ref_q}",
            extra_headers=extra,
            max_bytes=1024 * 1024,
        )
        if st == 304:
            return SyncSnapshot(
                entries={},
                next_cursor=dict(prev_cursor),
                not_modified=True,
                is_complete=True,
            )
        if st != 200:
            raise SourceSyncError(f"GitHub commit lookup failed (HTTP {st}) for {self.owner}/{self.repo}@{self.ref}")
        try:
            commit_obj = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise SourceSyncError("Invalid JSON from GitHub commits API") from None

        commit_sha = str(commit_obj.get("sha") or "").strip()
        tree_sha = str(((commit_obj.get("commit") or {}).get("tree") or {}).get("sha") or "").strip()
        if not commit_sha or not tree_sha:
            raise SourceSyncError("GitHub commits API response missing commit/tree SHA")
        new_etag = str(hdrs.get("etag") or "").strip()
        next_cursor = {"commit_sha": commit_sha, "http_etag": new_etag}
        if prev_commit and commit_sha == prev_commit:
            return SyncSnapshot(entries={}, next_cursor=next_cursor, not_modified=True, is_complete=True)

        target_tree_sha = self._resolve_subpath_tree_sha(tree_sha) if self.subpath else tree_sha
        st2, _h2, body2 = self._get(
            f"/repos/{self.owner}/{self.repo}/git/trees/{urllib.parse.quote(target_tree_sha, safe='')}?recursive=1",
            max_bytes=MAX_GITHUB_TREE_BYTES,
        )
        if st2 != 200:
            raise SourceSyncError(f"GitHub tree listing failed (HTTP {st2})")
        try:
            tree_obj = json.loads(body2.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise SourceSyncError("Invalid JSON from GitHub recursive tree API") from None

        is_complete = not bool(tree_obj.get("truncated", False))
        incomplete_reason = "github_tree_truncated" if not is_complete else ""
        entries: Dict[str, RemoteEntry] = {}
        skipped_sensitive = 0
        skipped_symlink = 0
        skipped_oversized = 0

        for node in tree_obj.get("tree") or []:
            if not isinstance(node, dict):
                continue
            mode = str(node.get("mode") or "")
            ntype = str(node.get("type") or "")
            if mode == "120000":
                skipped_symlink += 1
                continue
            if mode == "160000" or ntype != "blob":
                continue
            rel_posix = str(node.get("path") or "").strip()
            ok_rel, reason = is_safe_wiki_relpath(rel_posix, profile=self.profile)
            if not ok_rel:
                if reason == "sensitive":
                    skipped_sensitive += 1
                continue
            fsize = int(node.get("size") or 0)
            if fsize > MAX_IMPORT_FILE_BYTES:
                skipped_oversized += 1
                continue
            blob_sha = str(node.get("sha") or "").strip()
            if not blob_sha:
                continue
            if len(entries) >= self.max_files:
                is_complete = False
                incomplete_reason = f"github_file_cap:{self.max_files}"
                break
            full_sub = f"{self.subpath}/{rel_posix}" if self.subpath else rel_posix
            entries[rel_posix] = RemoteEntry(
                rel_path=rel_posix,
                remote_etag=blob_sha,
                size_bytes=fsize,
                source_uri=f"github://{self.owner}/{self.repo}@{commit_sha[:12]}/{full_sub}",
                fetch_ref=blob_sha,
            )

        return SyncSnapshot(
            entries=entries,
            next_cursor=next_cursor,
            not_modified=False,
            is_complete=is_complete,
            incomplete_reason=incomplete_reason,
            skipped_sensitive=skipped_sensitive,
            skipped_symlink=skipped_symlink,
            skipped_oversized=skipped_oversized,
        )

    def fetch_text(self, entry: RemoteEntry) -> str:
        blob_q = urllib.parse.quote(entry.fetch_ref, safe="")
        st, _h, body = self._get(
            f"/repos/{self.owner}/{self.repo}/git/blobs/{blob_q}",
            accept="application/vnd.github.raw+json",
            max_bytes=MAX_IMPORT_FILE_BYTES,
        )
        if st != 200:
            raise SourceSyncError(f"GitHub blob fetch failed (HTTP {st}) for {entry.rel_path}")
        if b"\x00" in body:
            raise SourceSyncError(f"Refusing binary GitHub blob containing NUL bytes: {entry.rel_path}")
        try:
            return body.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise SourceSyncError(f"GitHub blob is not valid UTF-8 text: {entry.rel_path}") from None


# ─────────────────────────────────────────────────────────────────────────────
# Pure-Stdlib AWS Signature Version 4 (S3 / MinIO / Cloudflare R2 / NCP / GCS)
# ─────────────────────────────────────────────────────────────────────────────

def _sigv4_hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _sigv4_signing_key(secret_key: str, date_stamp: str, region: str, service: str = "s3") -> bytes:
    k_date = _sigv4_hmac(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _sigv4_hmac(k_date, region)
    k_service = _sigv4_hmac(k_region, service)
    return _sigv4_hmac(k_service, "aws4_request")


def build_s3_sigv4_headers(
    *,
    method: str,
    host_header: str,
    canonical_uri: str,
    query_params: Sequence[Tuple[str, str]],
    access_key: str,
    secret_key: str,
    region: str,
    session_token: str = "",
    now_utc: Optional[datetime] = None,
) -> Tuple[Dict[str, str], str]:
    """Compute exact AWS Signature Version 4 headers and canonical query string for S3 GET requests."""
    dt = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    amz_date = dt.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = dt.strftime("%Y%m%d")

    encoded_params = sorted(
        (
            urllib.parse.quote(str(k), safe="-_.~"),
            urllib.parse.quote(str(v), safe="-_.~"),
        )
        for k, v in query_params
    )
    canonical_query = "&".join(f"{k}={v}" for k, v in encoded_params)

    hdr_map: Dict[str, str] = {
        "host": host_header.strip(),
        "x-amz-content-sha256": EMPTY_PAYLOAD_SHA256,
        "x-amz-date": amz_date,
    }
    if session_token:
        hdr_map["x-amz-security-token"] = session_token.strip()

    sorted_keys = sorted(hdr_map.keys())
    canonical_headers = "".join(f"{k}:{hdr_map[k]}\n" for k in sorted_keys)
    signed_headers = ";".join(sorted_keys)
    canonical_request = "\n".join([
        method.upper(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        EMPTY_PAYLOAD_SHA256,
    ])
    credential_scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])
    signing_key = _sigv4_signing_key(secret_key, date_stamp, region, "s3")
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    out_headers: Dict[str, str] = {
        "Host": host_header.strip(),
        "x-amz-content-sha256": EMPTY_PAYLOAD_SHA256,
        "x-amz-date": amz_date,
        "Authorization": (
            f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        ),
        "User-Agent": "mories-lite-sync/0.10.4",
    }
    if session_token:
        out_headers["x-amz-security-token"] = session_token.strip()
    return out_headers, canonical_query


def parse_s3_list_objects_v2_xml(xml_bytes: bytes) -> Tuple[List[Dict[str, Any]], bool, str]:
    """Fail-closed namespace-agnostic parser for S3 `ListObjectsV2` XML (blocks UTF-16 & DTD/ENTITY bombs)."""
    if len(xml_bytes) > MAX_S3_XML_BYTES:
        raise SourceSyncError(f"S3 XML response exceeds {MAX_S3_XML_BYTES} B limit")
    if xml_bytes.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\x00" in xml_bytes:
        raise SourceSyncError("Blocked non-UTF-8/NUL-containing XML payload in S3 response")
    low_xml = xml_bytes.lower()
    if b"<!doctype" in low_xml or b"<!entity" in low_xml:
        raise SourceSyncError("Blocked XML DTD/ENTITY declaration in S3 response")
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        raise SourceSyncError(f"Invalid S3 ListObjectsV2 XML: {type(exc).__name__}") from None

    root_tag = root.tag.rsplit("}", 1)[-1]
    if root_tag == "Error":
        code = ""
        msg = ""
        for ch in root:
            t = ch.tag.rsplit("}", 1)[-1]
            if t == "Code":
                code = (ch.text or "").strip()
            elif t == "Message":
                msg = (ch.text or "").strip()
        raise SourceSyncError(f"S3 API error ({code or 'Unknown'}): {sanitize_error_text(msg, max_len=120)}")

    items: List[Dict[str, Any]] = []
    is_truncated = False
    next_token = ""
    for ch in root:
        tag = ch.tag.rsplit("}", 1)[-1]
        if tag == "IsTruncated":
            is_truncated = (ch.text or "").strip().lower() == "true"
        elif tag == "NextContinuationToken":
            next_token = (ch.text or "").strip()
        elif tag == "Contents":
            key = ""
            etag = ""
            size = 0
            last_mod = ""
            for field_el in ch:
                ft = field_el.tag.rsplit("}", 1)[-1]
                txt = (field_el.text or "").strip()
                if ft == "Key":
                    key = txt
                elif ft == "ETag":
                    etag = txt.strip('"')
                elif ft == "Size":
                    try:
                        size = int(txt)
                    except ValueError:
                        size = 0
                elif ft == "LastModified":
                    last_mod = txt
            if key:
                items.append({"key": key, "etag": etag, "size": size, "last_modified": last_mod})
    return items, is_truncated, next_token


class S3WikiAdapter:
    """Pure-stdlib S3-compatible adapter (AWS S3, MinIO, Cloudflare R2, NCP, GCS S3-Interop)."""

    def __init__(
        self,
        source_cfg: Mapping[str, Any],
        *,
        http_request: HttpRequester = https_request_pinned,
        max_files: int = MAX_IMPORT_FILES,
        timeout_sec: Optional[float] = None,
    ) -> None:
        self.source_id = validate_source_id(str(source_cfg["source_id"]))
        self.profile = str(source_cfg.get("profile") or "obsidian").strip().lower()
        parsed = parse_source_uri(str(source_cfg["uri"]))
        if parsed["kind"] != "s3":
            raise SourceSyncError("S3WikiAdapter requires s3:// URI")
        self.bucket = parsed["bucket"]
        self.prefix = parsed["prefix"]
        self.region = str(source_cfg.get("region") or "us-east-1").strip().lower() or "us-east-1"
        raw_ep = str(source_cfg.get("endpoint") or "").strip()
        self.endpoint = _validate_endpoint_url(raw_ep, allow_loopback_http=True) if raw_ep else ""
        # Path-style by default whenever a custom endpoint is given or bucket contains dots (TLS wildcard safety)
        self.path_style = bool(source_cfg.get("path_style", False)) or bool(self.endpoint) or ("." in self.bucket)
        self.ca_bundle = str(source_cfg.get("ca_bundle") or "")
        self.allow_private = bool(source_cfg.get("allow_private_endpoint", False))
        self.auth_cfg = dict(source_cfg.get("auth") or {})
        self.http_request = http_request
        self.max_files = max(1, min(int(max_files), MAX_IMPORT_FILES))
        self.timeout_sec = timeout_sec
        self._access_key, self._secret_key, self._session_token = resolve_s3_credentials(self.auth_cfg)

    def _build_url_and_canonical(self, object_key: Optional[str] = None) -> Tuple[str, str, str, bool]:
        if self.endpoint:
            ep = urllib.parse.urlsplit(self.endpoint)
            scheme = ep.scheme.lower()
            host = ep.hostname or ""
            port = ep.port
            base_path = ep.path.rstrip("/")
        else:
            scheme = "https"
            host = f"s3.{self.region}.amazonaws.com" if self.path_style else f"{self.bucket}.s3.{self.region}.amazonaws.com"
            port = None
            base_path = ""

        url_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
        default_port = 80 if scheme == "http" else 443
        if port is not None and port != default_port:
            host_header = f"{url_host}:{port}"
        else:
            host_header = url_host

        if self.path_style:
            raw_path = f"{base_path}/{self.bucket}"
            if object_key is not None:
                raw_path = f"{raw_path}/{object_key}"
            else:
                raw_path = f"{raw_path}/"
        else:
            raw_path = f"{base_path}/{object_key}" if object_key is not None else (f"{base_path}/" if base_path else "/")

        canonical_uri = urllib.parse.quote(raw_path, safe="/-_.~")
        base_url = f"{scheme}://{host_header}{canonical_uri}"
        return base_url, host_header, canonical_uri, (scheme == "http")

    def _signed_get(
        self,
        *,
        object_key: Optional[str],
        query_params: Sequence[Tuple[str, str]],
        max_bytes: int,
    ) -> Tuple[int, Dict[str, str], bytes]:
        base_url, host_header, canonical_uri, is_http = self._build_url_and_canonical(object_key=object_key)
        hdrs, canonical_query = build_s3_sigv4_headers(
            method="GET",
            host_header=host_header,
            canonical_uri=canonical_uri,
            query_params=query_params,
            access_key=self._access_key,
            secret_key=self._secret_key,
            region=self.region,
            session_token=self._session_token,
        )
        full_url = f"{base_url}?{canonical_query}" if canonical_query else base_url
        req_kw: Dict[str, Any] = {
            "method": "GET",
            "headers": hdrs,
            "max_bytes": max_bytes,
            "ca_bundle": self.ca_bundle,
            "max_redirects": 0,  # Hard-disabled: never leak SigV4 / STS headers on redirects
            "allow_private_endpoint": self.allow_private,
            "allow_loopback_http": is_http,
        }
        if self.timeout_sec is not None:
            t_eff = max(0.2, float(self.timeout_sec))
            req_kw["timeout_sec"] = min(15.0, t_eff)
            req_kw["total_timeout_sec"] = t_eff
        status, resp_hdrs, body, _final = self.http_request(full_url, **req_kw)
        if status in (301, 302, 307, 308):
            hint_region = resp_hdrs.get("x-amz-bucket-region") or ""
            hint = f" (try --region {hint_region})" if hint_region else ""
            raise SourceSyncError(
                f"S3 returned HTTP {status} redirect (blocked to protect SigV4 credentials){hint}"
            )
        return status, resp_hdrs, body

    def list_entries(self, prev_cursor: Mapping[str, Any]) -> SyncSnapshot:
        _ = prev_cursor
        entries: Dict[str, RemoteEntry] = {}
        skipped_sensitive = 0
        skipped_oversized = 0
        is_complete = True
        incomplete_reason = ""
        cont_token = ""
        seen_tokens: set[str] = set()
        prefix_with_slash = f"{self.prefix}/" if self.prefix else ""

        for page in range(MAX_S3_LIST_PAGES):
            q: List[Tuple[str, str]] = [("list-type", "2"), ("max-keys", "1000")]
            if prefix_with_slash:
                q.append(("prefix", prefix_with_slash))
            if cont_token:
                q.append(("continuation-token", cont_token))
            st, _hdrs, body = self._signed_get(object_key=None, query_params=q, max_bytes=MAX_S3_XML_BYTES)
            if st != 200:
                if body:
                    parse_s3_list_objects_v2_xml(body)  # raises sanitized S3 XML error if <Error>
                raise SourceSyncError(f"S3 ListObjectsV2 failed with HTTP {st}")
            items, is_truncated, next_token = parse_s3_list_objects_v2_xml(body)
            for item in items:
                key = str(item["key"])
                if key.endswith("/"):
                    continue
                if prefix_with_slash:
                    if not key.startswith(prefix_with_slash):
                        continue
                    rel_posix = key[len(prefix_with_slash):]
                else:
                    rel_posix = key
                ok_rel, reason = is_safe_wiki_relpath(rel_posix, profile=self.profile)
                if not ok_rel:
                    if reason == "sensitive":
                        skipped_sensitive += 1
                    continue
                fsize = int(item["size"])
                if fsize > MAX_IMPORT_FILE_BYTES:
                    skipped_oversized += 1
                    continue
                if len(entries) >= self.max_files:
                    is_complete = False
                    incomplete_reason = f"s3_file_cap:{self.max_files}"
                    break
                etag_fp = f"{item['etag']}:{fsize}:{item['last_modified']}"
                entries[rel_posix] = RemoteEntry(
                    rel_path=rel_posix,
                    remote_etag=etag_fp,
                    size_bytes=fsize,
                    source_uri=f"s3://{self.bucket}/{key}",
                    fetch_ref=key,
                )
            if not is_complete:
                break
            if not is_truncated:
                break
            if not next_token or next_token in seen_tokens:
                is_complete = False
                incomplete_reason = "s3_pagination_loop_or_missing_token"
                break
            if page == MAX_S3_LIST_PAGES - 1:
                is_complete = False
                incomplete_reason = f"s3_max_pages:{MAX_S3_LIST_PAGES}"
                break
            seen_tokens.add(next_token)
            cont_token = next_token

        return SyncSnapshot(
            entries=entries,
            next_cursor={},
            not_modified=False,
            is_complete=is_complete,
            incomplete_reason=incomplete_reason,
            skipped_sensitive=skipped_sensitive,
            skipped_symlink=0,
            skipped_oversized=skipped_oversized,
        )

    def fetch_text(self, entry: RemoteEntry) -> str:
        st, _h, body = self._signed_get(
            object_key=entry.fetch_ref,
            query_params=(),
            max_bytes=MAX_IMPORT_FILE_BYTES,
        )
        if st != 200:
            raise SourceSyncError(f"S3 GetObject failed (HTTP {st}) for {entry.rel_path}")
        if b"\x00" in body:
            raise SourceSyncError(f"Refusing binary S3 object containing NUL bytes: {entry.rel_path}")
        try:
            return body.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise SourceSyncError(f"S3 object is not valid UTF-8 text: {entry.rel_path}") from None


def build_adapter(
    source_cfg: Mapping[str, Any],
    *,
    http_request: HttpRequester = https_request_pinned,
    max_files: int = MAX_IMPORT_FILES,
    timeout_sec: Optional[float] = None,
) -> WikiSourceAdapter:
    kind = str(source_cfg.get("kind") or "").strip().lower()
    if kind == "local":
        return LocalWikiAdapter(source_cfg, max_files=max_files)
    if kind == "github":
        return GitHubWikiAdapter(source_cfg, http_request=http_request, max_files=max_files, timeout_sec=timeout_sec)
    if kind == "s3":
        return S3WikiAdapter(source_cfg, http_request=http_request, max_files=max_files, timeout_sec=timeout_sec)
    raise SourceSyncError(f"Unsupported source kind {kind!r}")
