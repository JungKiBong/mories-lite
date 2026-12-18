"""Shareable Knowledge Pack Standard (`mories.knowledge_pack.v1`) for Mories Lite.

Pure-stdlib implementation providing:
  1. `create_knowledge_pack`: Exports ONLY `active` + `shared_local` memory items, edges,
     and scrubbed working_state checkpoints into a clean, portable pack directory containing
     `manifest.json` + either a fresh VACUUMed single-file `pack.db` (zero freelist/private
     residue, zero WAL/SHM sidecars) or an identically scrubbed SHA-256-sealed `pack.bundle.json`,
     plus optional `README.md` stub.
  2. `verify_knowledge_pack`: Verifies a local pack directory, `manifest.json`, `.db`/`.json`
     file, or remote HTTPS/GitHub URL (with pinned public-IP SSRF/DNS-rebinding protection,
     HTTPS/TLS>=1.2 enforcement, wall-clock Slowloris deadline, bounded single-fd local copy,
     and exact SHA-256 verification) without mutating the caller's database.
  3. `install_knowledge_pack`: Verifies and idempotently merges/imports a local or remote
     knowledge pack into a target `MoriesPersonalLiteEngine` with `pack:<name>` provenance
     tagging and post-install 0-LLM conflict audit (`auto_mutated=False`).
  4. `list_installed_packs`: O(1)-memory streaming summary of installed knowledge packs in a store.
"""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import ssl
import stat
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request

from .dream_audit import audit_store_conflicts
from .migration import (
    BUNDLE_SCHEMA_VERSION,
    MAX_MERGE_DB_BYTES,
    _bounded_import_req_id,
    _canonical_bundle_sha256,
    _normalize_source_pack,
    _safe_valid_time,
    _sanitize_imported_metadata,
    _sanitize_working_state_payload,
    _strip_ctrl,
    _validate_safe_file_path,
    import_bundle_into_lite,
    merge_lite_db,
    verify_bundle_integrity,
)
from .pack_crypto import (
    PackCryptoError,
    assert_keyfile_outside_dir,
    build_pack_aad,
    decrypt_pack_bytes,
    encrypt_pack_bytes,
    generate_pack_keyfile,
    load_pack_key_material,
    require_pack_crypto_available,
)
from .store import (
    ALLOWED_DOC_TYPES,
    ALLOWED_MEMORY_KINDS,
    ALLOWED_REL_TYPES,
    MAX_CONTENT_CHARS,
    MoriesPersonalLiteEngine,
    PersonalLiteValidationError,
    _ENC_PREFIX,
    _ID_RE,
    _SENSITIVE_VALUE_RE,
    _now_utc_iso,
    _sha256_text,
    _validate_namespace,
)

PACK_SCHEMA_VERSION = "mories.knowledge_pack.v1"
ALLOWED_ACCESS_MODES: frozenset[str] = frozenset({"read_only", "read_write"})
MAX_MANIFEST_BYTES = 256 * 1024
MAX_CA_BUNDLE_BYTES = 10 * 1024 * 1024
MAX_REMOTE_PACK_BYTES = 128 * 1024 * 1024
MAX_REMOTE_REDIRECTS = 3
MAX_SELECTED_PACK_IDS = 5_000
DEFAULT_REMOTE_TIMEOUT_SEC = 20.0
DEFAULT_REMOTE_TOTAL_TIMEOUT_SEC = 60.0

_ARTIFACT_FILENAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_VERSION_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._+-]{0,31}\Z")
_GITHUB_SEGMENT_RE = re.compile(r"\A[A-Za-z0-9._-]{1,100}\Z")
_GITHUB_REF_RE = re.compile(r"\A[A-Za-z0-9._/-]{1,128}\Z")

# Explicit non-public / transition / CGNAT / NAT64 / site-local / SIIT networks (covers Python 3.10-3.13)
_NON_PUBLIC_NETS: Tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("100.64.0.0/10"),      # CGNAT (RFC 6598)
    ipaddress.ip_network("192.0.0.0/24"),       # IETF protocol assignments
    ipaddress.ip_network("198.18.0.0/15"),      # Benchmarking
    ipaddress.ip_network("64:ff9b::/96"),       # NAT64 well-known prefix
    ipaddress.ip_network("64:ff9b:1::/48"),     # NAT64 local-use prefix
    ipaddress.ip_network("100::/64"),           # Discard-only
    ipaddress.ip_network("::ffff:0:0/96"),      # IPv4-mapped IPv6
    ipaddress.ip_network("::/96"),              # Deprecated IPv4-compatible IPv6
    ipaddress.ip_network("fec0::/10"),          # Deprecated IPv6 site-local
    ipaddress.ip_network("2002::/16"),          # 6to4 transition
    ipaddress.ip_network("2001::/32"),          # Teredo transition
)


class PackSecurityError(ValueError):
    """Fail-closed security or integrity rejection for a knowledge pack."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_manifest_sha256(manifest: Mapping[str, Any]) -> str:
    body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    canon = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def _validate_sha256_hex(raw: str, *, label: str = "sha256") -> str:
    val = str(raw or "").strip().lower()
    if not _SHA256_HEX_RE.match(val):
        raise PackSecurityError(f"Invalid {label}: expected 64 lowercase hex characters")
    return val


def _validate_access_mode(raw: Optional[str]) -> str:
    val = str(raw or "read_write").strip().lower()
    if val not in ALLOWED_ACCESS_MODES:
        raise PackSecurityError(
            f"Unsupported access_mode {raw!r}; expected one of {sorted(ALLOWED_ACCESS_MODES)}"
        )
    return val


def _read_sqlite_pack_access_mode(db_path: Path) -> str:
    """Read optional `lite_meta.pack_access_mode` from a bare SQLite pack DB (strictly read-only)."""
    uri = f"file:{urllib.parse.quote(db_path.resolve().as_posix(), safe='/:')}?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=2.0)
    except sqlite3.Error:
        return "read_write"
    try:
        conn.execute("PRAGMA query_only = ON")
        conn.execute("PRAGMA trusted_schema = OFF")
        row = conn.execute("SELECT v FROM lite_meta WHERE k = 'pack_access_mode'").fetchone()
        if row is not None and str(row[0] or "").strip():
            return _validate_access_mode(str(row[0]))
    except sqlite3.Error:
        pass
    finally:
        conn.close()
    return "read_write"


def _assert_is_knowledge_pack_sqlite(db_path: Path) -> None:
    """Verify a bare SQLite file (without manifest.json) is a genuine Mories Knowledge Pack DB."""
    uri = f"file:{urllib.parse.quote(db_path.resolve().as_posix(), safe='/:')}?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=2.0)
    except sqlite3.Error as exc:
        raise PackSecurityError(f"Target file is not a readable SQLite database: {exc}") from None
    try:
        conn.execute("PRAGMA query_only = ON")
        conn.execute("PRAGMA trusted_schema = OFF")
        tables = {
            str(r[0])
            for r in conn.execute("SELECT name, sql FROM sqlite_master WHERE type = 'table'").fetchall()
            if str(r[1] or "").lstrip().upper().startswith("CREATE TABLE")
        }
        required = {"lite_meta", "lite_items", "lite_relations", "lite_working_state"}
        if not required.issubset(tables):
            raise PackSecurityError(
                "Target SQLite file is not a valid Mories Lite knowledge database (missing required tables)"
            )
        row = conn.execute("SELECT v FROM lite_meta WHERE k = 'pack_kind'").fetchone()
        if row is None or str(row[0] or "").strip().lower() != "knowledge_pack":
            raise PackSecurityError(
                "Target SQLite file is not a curated Mories Knowledge Pack "
                "(missing manifest.json and lite_meta.pack_kind='knowledge_pack'). "
                "Build a shareable pack via `mories-lite pack create`, use `mories-lite merge-db`, or pass `--allow-raw-db`."
            )
    except PackSecurityError:
        raise
    except sqlite3.Error as exc:
        raise PackSecurityError(f"SQLite knowledge DB validation failed: {exc}") from None
    finally:
        conn.close()


def _validate_artifact_filename(raw: str, *, expected_format: Optional[str] = None, encrypted: bool = False) -> str:
    name = str(raw or "").strip()
    if (
        not name
        or "/" in name
        or "\\" in name
        or ".." in name
        or name.startswith(".")
        or not _ARTIFACT_FILENAME_RE.match(name)
    ):
        raise PackSecurityError(f"Invalid pack artifact filename {raw!r}; expected safe single filename")
    low = name.lower()
    if encrypted:
        if expected_format == "sqlite" and not low.endswith((".db.enc", ".sqlite.enc", ".sqlite3.enc")):
            raise PackSecurityError(f"Encrypted SQLite artifact filename must end with .db.enc/.sqlite.enc/.sqlite3.enc: {name!r}")
        if expected_format == "json_bundle" and not low.endswith(".json.enc"):
            raise PackSecurityError(f"Encrypted JSON bundle artifact filename must end with .json.enc: {name!r}")
        if expected_format is None and not low.endswith((".db.enc", ".sqlite.enc", ".sqlite3.enc", ".json.enc")):
            raise PackSecurityError(f"Unsupported encrypted pack artifact extension: {name!r}")
        return name
    if expected_format == "sqlite" and not low.endswith((".db", ".sqlite", ".sqlite3")):
        raise PackSecurityError(f"SQLite artifact filename must end with .db/.sqlite/.sqlite3: {name!r}")
    if expected_format == "json_bundle" and not low.endswith(".json"):
        raise PackSecurityError(f"JSON bundle artifact filename must end with .json: {name!r}")
    if expected_format is None and not low.endswith((".db", ".sqlite", ".sqlite3", ".json")):
        raise PackSecurityError(f"Unsupported pack artifact extension: {name!r}")
    return name


def _sanitize_pack_text(raw: Optional[str], *, max_len: int, field_name: str) -> str:
    val = _strip_ctrl(str(raw or ""))[:max_len]
    if val and _SENSITIVE_VALUE_RE.search(val):
        raise PackSecurityError(f"Potential secret detected in pack {field_name}; refusing")
    return val


def _validate_optional_https_url(raw: Optional[str], *, field_name: str = "homepage") -> str:
    val = _strip_ctrl(str(raw or ""))
    if not val:
        return ""
    if len(val) > 256 or any(ch.isspace() for ch in val) or "#" in val:
        raise PackSecurityError(f"Invalid {field_name} URL")
    parsed = urllib.parse.urlsplit(val)
    if (
        parsed.scheme.lower() != "https"
        or not parsed.hostname
        or "@" in parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise PackSecurityError(f"{field_name} must be a clean https:// URL without credentials or fragments")
    try:
        raw_port = parsed.port
    except ValueError:
        raise PackSecurityError(f"Invalid port in {field_name} URL") from None
    if raw_port is not None and not (1 <= raw_port <= 65535):
        raise PackSecurityError(f"Invalid port {raw_port} in {field_name} URL")
    return val


def _validate_pack_tags(raw_tags: Any) -> List[str]:
    if not isinstance(raw_tags, list):
        return []
    out: List[str] = []
    seen: set[str] = set()
    for t in raw_tags:
        ts = _strip_ctrl(str(t or "")).lstrip("#")[:48]
        if not ts or _SENSITIVE_VALUE_RE.search(ts):
            continue
        if ts.lower() not in seen:
            seen.add(ts.lower())
            out.append(ts)
        if len(out) >= 16:
            break
    return out


def _read_regular_file_bounded(path: Path, *, max_bytes: int, label: str = "file") -> bytes:
    """Single-fd O_NOFOLLOW|O_NONBLOCK regular-file read with strict size cap (zero TOCTOU/FIFO hang)."""
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), open_flags)
    except OSError as exc:
        raise PackSecurityError(f"Cannot safely open {label} {path.name}: {exc.strerror or type(exc).__name__}") from None
    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PackSecurityError(f"Non-regular file (FIFO/device/dir) forbidden for {label}: {path.name}")
        if st.st_size > max_bytes:
            raise PackSecurityError(f"{label} exceeds max size ({max_bytes} bytes): {path.name}")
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
                    raise PackSecurityError(f"{label} exceeded streaming max size ({max_bytes} bytes): {path.name}")
                chunks.append(buf)
        return b"".join(chunks)
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass


def _copy_regular_file_to_temp_with_sha256(
    src_path: Path,
    dst_path: Path,
    *,
    max_bytes: int,
    label: str = "artifact",
) -> Tuple[str, int]:
    """Stream-copy a single-fd O_NOFOLLOW regular file into isolated `dst_path` while hashing (zero TOCTOU/sidecars)."""
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(src_path), open_flags)
    except OSError as exc:
        raise PackSecurityError(f"Cannot safely open {label} {src_path.name}: {exc.strerror or type(exc).__name__}") from None
    fd_owned = True
    h = hashlib.sha256()
    seen = 0
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PackSecurityError(f"Non-regular file (FIFO/device/dir) forbidden for {label}: {src_path.name}")
        if st.st_size > max_bytes:
            raise PackSecurityError(f"{label} exceeds max size ({max_bytes} bytes): {src_path.name}")
        dst_fd = os.open(str(dst_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        fd_owned = False
        try:
            with os.fdopen(fd, "rb") as rfh, os.fdopen(dst_fd, "wb") as wfh:
                while True:
                    buf = rfh.read(65536)
                    if not buf:
                        break
                    seen += len(buf)
                    if seen > max_bytes:
                        raise PackSecurityError(f"{label} exceeded streaming max size ({max_bytes} bytes): {src_path.name}")
                    h.update(buf)
                    wfh.write(buf)
                wfh.flush()
        except Exception:
            try:
                os.unlink(dst_path)
            except OSError:
                pass
            raise
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
    return h.hexdigest(), seen


def validate_pack_manifest(manifest: Mapping[str, Any]) -> Dict[str, Any]:
    """Fail-closed validation of a `mories.knowledge_pack.v1` manifest object."""
    if not isinstance(manifest, Mapping):
        raise PackSecurityError("Pack manifest must be a JSON object")
    schema = str(manifest.get("schema_version") or "")
    if schema != PACK_SCHEMA_VERSION:
        raise PackSecurityError(
            f"Unsupported pack manifest schema_version {schema!r}; expected {PACK_SCHEMA_VERSION!r}"
        )
    declared_hash = _validate_sha256_hex(str(manifest.get("manifest_sha256") or ""), label="manifest_sha256")
    computed_hash = _canonical_manifest_sha256(manifest)
    if declared_hash != computed_hash:
        raise PackSecurityError(
            f"Manifest integrity check failed (manifest_sha256 mismatch: expected {computed_hash[:16]}..., got {declared_hash[:16]}...)"
        )

    pack_name = _normalize_source_pack(str(manifest.get("pack_name") or ""))
    assert pack_name is not None
    version = str(manifest.get("version") or "1.0.0").strip()
    if not _VERSION_RE.match(version):
        raise PackSecurityError(f"Invalid pack version {version!r}")
    namespace = _validate_namespace(str(manifest.get("namespace") or "default"))

    art = manifest.get("artifact")
    if not isinstance(art, Mapping):
        raise PackSecurityError("Pack manifest missing 'artifact' object")
    fmt = str(art.get("format") or "").strip().lower()
    if fmt not in ("sqlite", "json_bundle"):
        raise PackSecurityError(f"Unsupported artifact.format {fmt!r}; expected 'sqlite' or 'json_bundle'")
    art_enc = art.get("encrypted", False)
    if not isinstance(art_enc, bool):
        raise PackSecurityError("Pack manifest artifact.encrypted must be a boolean")
    art_cipher = ""
    art_kdf = ""
    if art_enc:
        art_cipher = str(art.get("cipher") or "").strip().lower()
        art_kdf = str(art.get("kdf") or "").strip().lower()
        if art_cipher != "aes-256-gcm":
            raise PackSecurityError(f"Unsupported encrypted artifact.cipher {art_cipher!r}; expected 'aes-256-gcm'")
        if art_kdf not in ("scrypt", "raw256"):
            raise PackSecurityError(f"Unsupported encrypted artifact.kdf {art_kdf!r}; expected 'scrypt' or 'raw256'")
    filename = _validate_artifact_filename(str(art.get("filename") or ""), expected_format=fmt, encrypted=art_enc)
    art_sha = _validate_sha256_hex(str(art.get("sha256") or ""), label="artifact.sha256")
    art_size = art.get("size_bytes")
    if not isinstance(art_size, int) or isinstance(art_size, bool) or art_size <= 0 or art_size > MAX_MERGE_DB_BYTES:
        raise PackSecurityError(f"Invalid artifact.size_bytes: {art_size!r}")

    has_access_mode = "access_mode" in manifest and manifest["access_mode"] is not None
    access_mode = _validate_access_mode(manifest.get("access_mode")) if has_access_mode else "read_write"

    title = _sanitize_pack_text(str(manifest.get("title") or pack_name), max_len=120, field_name="title")
    description = _sanitize_pack_text(str(manifest.get("description") or ""), max_len=500, field_name="description")
    author = _sanitize_pack_text(str(manifest.get("author") or ""), max_len=100, field_name="author")
    license_spdx = _sanitize_pack_text(str(manifest.get("license") or ""), max_len=64, field_name="license")
    homepage = _validate_optional_https_url(str(manifest.get("homepage") or ""), field_name="homepage")
    tags = _validate_pack_tags(manifest.get("tags"))
    created_at = _strip_ctrl(str(manifest.get("created_at") or ""))[:40]

    raw_stats = manifest.get("stats") if isinstance(manifest.get("stats"), Mapping) else {}
    stats: Dict[str, int] = {}
    for sk in ("items_count", "relations_count", "working_states_count"):
        sv = raw_stats.get(sk)
        if isinstance(sv, int) and not isinstance(sv, bool) and sv >= 0:
            stats[sk] = sv

    export_scope: Optional[Dict[str, Any]] = None
    if "export_scope" in manifest and manifest["export_scope"] is not None:
        raw_scope = manifest["export_scope"]
        if not isinstance(raw_scope, Mapping):
            raise PackSecurityError("Pack manifest 'export_scope' must be a JSON object")
        bool_flags: Dict[str, bool] = {}
        for bk in (
            "include_experience",
            "include_working_states",
            "exclude_superseded",
            "exclude_external_packs",
            "selected_items_only",
        ):
            bv = raw_scope.get(bk, False)
            if not isinstance(bv, bool):
                raise PackSecurityError(f"Pack manifest export_scope.{bk} must be a boolean")
            bool_flags[bk] = bv
        raw_dts = raw_scope.get("doc_types", [])
        if not isinstance(raw_dts, list):
            raise PackSecurityError("Pack manifest export_scope.doc_types must be a list")
        es_doc_types = sorted(
            {
                d
                for d in (_strip_ctrl(str(x or "")).lower() for x in raw_dts[:16])
                if d in ALLOWED_DOC_TYPES
            }
        )
        raw_itags = raw_scope.get("include_tags", [])
        if not isinstance(raw_itags, list):
            raise PackSecurityError("Pack manifest export_scope.include_tags must be a list")
        es_tags = _validate_pack_tags(raw_itags)
        export_scope = {
            **bool_flags,
            "doc_types": es_doc_types,
            "include_tags": es_tags,
        }

    out_art: Dict[str, Any] = {
        "format": fmt,
        "filename": filename,
        "sha256": art_sha,
        "size_bytes": art_size,
    }
    if art_enc:
        out_art["encrypted"] = True
        out_art["cipher"] = art_cipher
        out_art["kdf"] = art_kdf
    out_manifest: Dict[str, Any] = {
        "schema_version": schema,
        "pack_name": pack_name,
        "version": version,
        "title": title or pack_name,
        "description": description,
        "author": author,
        "license": license_spdx,
        "homepage": homepage,
        "tags": tags,
        "namespace": namespace,
        "artifact": out_art,
        "stats": stats,
        "created_at": created_at,
        "manifest_sha256": computed_hash,
    }
    if has_access_mode:
        out_manifest["access_mode"] = access_mode
    if export_scope is not None:
        out_manifest["export_scope"] = export_scope
    return out_manifest


_PERMANENT_BLOCKED_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),      # AWS/GCP/Azure IMDS & IPv4 link-local
    ipaddress.ip_network("100.100.100.200/32"),  # Alibaba Cloud IMDS
    ipaddress.ip_network("224.0.0.0/4"),         # Multicast
    ipaddress.ip_network("240.0.0.0/4"),         # Reserved
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fe80::/10"),           # IPv6 link-local
    ipaddress.ip_network("fd00:ec2::254/128"),   # AWS IPv6 IMDS
    ipaddress.ip_network("ff00::/8"),            # IPv6 multicast
    ipaddress.ip_network("64:ff9b::/96"),        # NAT64
    ipaddress.ip_network("64:ff9b:1::/48"),      # Local NAT64
    ipaddress.ip_network("::ffff:0:0/96"),       # IPv4-mapped IPv6
)

_ALLOWED_PRIVATE_ENDPOINT_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("::1/128"),
)

_AUTH_HEADERS_STRIP_ON_REDIRECT: frozenset[str] = frozenset(
    {"authorization", "cookie", "host", "proxy-authorization", "x-amz-security-token"}
)


def _is_public_global_ip(raw_ip: str) -> bool:
    try:
        ip = ipaddress.ip_address(raw_ip)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None or ip.sixtofour is not None or ip.teredo is not None:
            return False
        if getattr(ip, "is_site_local", False):
            return False
    for net in _NON_PUBLIC_NETS:
        if ip.version == net.version and ip in net:
            return False
    return bool(
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def _is_allowed_private_endpoint_ip(raw_ip: str) -> bool:
    """Allow public IPs or RFC1918/ULA/loopback while permanently blocking cloud IMDS & link-local."""
    try:
        ip = ipaddress.ip_address(raw_ip)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None or ip.sixtofour is not None or ip.teredo is not None:
            return False
        if getattr(ip, "is_site_local", False):
            return False
    for net in _PERMANENT_BLOCKED_NETS:
        if ip.version == net.version and ip in net:
            return False
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    if _is_public_global_ip(raw_ip):
        return True
    return any(ip.version == net.version and ip in net for net in _ALLOWED_PRIVATE_ENDPOINT_NETS)


def _is_loopback_ip(raw_ip: str) -> bool:
    try:
        ip = ipaddress.ip_address(raw_ip)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and (ip.ipv4_mapped is not None or ip.sixtofour is not None or ip.teredo is not None):
        return False
    return bool(ip.is_loopback)


def _resolve_and_pin_ip(
    host: str,
    port: int,
    *,
    allow_private_endpoint: bool = False,
    loopback_only: bool = False,
) -> str:
    clean_host = host.strip().lower().rstrip(".")
    if not clean_host:
        raise PackSecurityError(f"Refusing empty host {host!r}")
    if not allow_private_endpoint and not loopback_only:
        if clean_host in ("localhost", "ip6-localhost", "ip6-loopback") or clean_host.endswith(".local"):
            raise PackSecurityError(f"Refusing non-public host {host!r}")
    try:
        infos = socket.getaddrinfo(clean_host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise PackSecurityError(f"DNS resolution failed for {clean_host!r}: {exc}") from None
    if not infos:
        raise PackSecurityError(f"No IP addresses resolved for {clean_host!r}")
    pinned_ip: Optional[str] = None
    for family, _socktype, _proto, _canon, sockaddr in infos:
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        addr = str(sockaddr[0])
        if loopback_only:
            if not _is_loopback_ip(addr):
                raise PackSecurityError(
                    f"Plaintext http:// is permitted on loopback only; blocked {addr!r} for {clean_host!r}"
                )
        elif allow_private_endpoint:
            if not _is_allowed_private_endpoint_ip(addr):
                raise PackSecurityError(
                    f"SSRF guard permanently blocked IMDS/link-local/reserved IP {addr!r} for host {clean_host!r}"
                )
        else:
            if not _is_public_global_ip(addr):
                raise PackSecurityError(
                    f"SSRF guard blocked non-public IP {addr!r} resolved for host {clean_host!r}"
                )
        if pinned_ip is None:
            pinned_ip = addr
    if pinned_ip is None:
        raise PackSecurityError(f"No permitted IPv4/IPv6 address resolved for {clean_host!r}")
    return pinned_ip


def _resolve_and_pin_public_ip(host: str, port: int) -> str:
    return _resolve_and_pin_ip(host, port, allow_private_endpoint=False)


def validate_remote_https_url(url: str) -> urllib.parse.SplitResult:
    """Validate that a remote pack URL is strict HTTPS with no credentials, control chars, invalid ports, or fragments."""
    raw = str(url or "").strip()
    if not raw or len(raw) > 2048 or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw):
        raise PackSecurityError("Invalid remote URL (empty, oversized, or contains control/whitespace chars)")
    if "#" in raw:
        raise PackSecurityError("URL fragments ('#') are forbidden in remote pack URLs")
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme.lower() != "https":
        raise PackSecurityError(f"Refusing non-HTTPS remote URL scheme {parsed.scheme!r}; only https:// is permitted")
    if not parsed.hostname:
        raise PackSecurityError("Remote URL missing hostname")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise PackSecurityError("Credentials or '@' userinfo in remote URL are forbidden")
    if parsed.fragment:
        raise PackSecurityError("URL fragments ('#') are forbidden in remote pack URLs")
    try:
        raw_port = parsed.port
    except ValueError:
        raise PackSecurityError("Invalid port in remote URL") from None
    if raw_port is not None and not (1 <= raw_port <= 65535):
        raise PackSecurityError(f"Invalid port {raw_port} in remote URL")
    return parsed


def _deep_unquote(path: str, *, max_passes: int = 3) -> str:
    cur = path
    for _ in range(max_passes):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def normalize_pack_url(raw_url: str) -> Tuple[str, str]:
    """Normalize a GitHub or HTTPS URL into `(target_url, target_kind)` where kind is `manifest | db | json_bundle`.

    Supported GitHub shortcuts (standard port 443 only):
      - `https://github.com/<owner>/<repo>` -> `https://raw.githubusercontent.com/<owner>/<repo>/HEAD/manifest.json`
      - `https://github.com/<owner>/<repo>/tree/<ref>[/<subpath>]` -> `.../raw.../<ref>[/<subpath>]/manifest.json`
      - `https://github.com/<owner>/<repo>/blob/<ref>/<path>` -> `https://raw.githubusercontent.com/<owner>/<repo>/<ref>/<path>`
    """
    parsed = validate_remote_https_url(raw_url)
    host = (parsed.hostname or "").lower()
    netloc = parsed.netloc
    path = parsed.path or "/"
    query = parsed.query
    unquoted_path = _deep_unquote(path)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in unquoted_path) or "\\" in unquoted_path:
        raise PackSecurityError("Invalid path characters in remote pack URL")
    if any(seg == ".." for seg in unquoted_path.split("/")):
        raise PackSecurityError("Path traversal '..' is forbidden in remote pack URL")

    if host in ("github.com", "www.github.com") and parsed.port in (None, 443):
        parts = [p for p in path.split("/") if p]
        unq_parts = [_deep_unquote(p) for p in parts]
        if len(parts) >= 2 and _GITHUB_SEGMENT_RE.match(unq_parts[0]) and _GITHUB_SEGMENT_RE.match(unq_parts[1]):
            owner, repo = unq_parts[0], unq_parts[1]
            if repo.endswith(".git") and len(repo) > 4:
                repo = repo[:-4]
            if len(parts) == 2:
                return f"https://raw.githubusercontent.com/{owner}/{repo}/HEAD/manifest.json", "manifest"
            if len(parts) >= 4 and unq_parts[2] == "tree":
                ref = unq_parts[3]
                tail = unq_parts[4:]
                if (
                    _GITHUB_REF_RE.match(ref)
                    and ".." not in unq_parts[3:]
                    and all(_GITHUB_SEGMENT_RE.match(seg) for seg in tail)
                ):
                    sub = "/".join(tail)
                    base = f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}"
                    target = f"{base}/{sub}/manifest.json" if sub else f"{base}/manifest.json"
                    return target, "manifest"
            if len(parts) >= 5 and unq_parts[2] == "blob":
                ref = unq_parts[3]
                tail = unq_parts[4:]
                if (
                    _GITHUB_REF_RE.match(ref)
                    and ".." not in unq_parts[3:]
                    and all(_GITHUB_SEGMENT_RE.match(seg) for seg in tail)
                ):
                    rel = "/".join(tail)
                    netloc = "raw.githubusercontent.com"
                    path = f"/{owner}/{repo}/{ref}/{rel}"
                    unquoted_path = path

    clean_url = urllib.parse.urlunsplit(("https", netloc, path, query, ""))
    low_path = unquoted_path.lower().rstrip("/")
    if low_path.endswith("/manifest.json") or low_path == "manifest.json":
        return clean_url, "manifest"
    if low_path.endswith((".db", ".sqlite", ".sqlite3")):
        return clean_url, "db"
    if low_path.endswith(".json"):
        return clean_url, "json_bundle"
    # Directory-style HTTPS URL -> append /manifest.json onto path (preserving query separately)
    dir_path = path.rstrip("/")
    manifest_path = f"{dir_path}/manifest.json" if dir_path else "/manifest.json"
    return urllib.parse.urlunsplit(("https", netloc, manifest_path, query, "")), "manifest"


def _derive_artifact_url_from_manifest(manifest_url: str, filename: str, *, encrypted: bool = False) -> str:
    """Resolve `artifact.filename` strictly inside the same directory as `manifest_url` (no cross-origin SSRF)."""
    safe_name = _validate_artifact_filename(filename, encrypted=encrypted)
    parsed = validate_remote_https_url(manifest_url)
    base_dir = parsed.path.rsplit("/", 1)[0] if "/" in parsed.path else ""
    art_path = f"{base_dir}/{safe_name}"
    return urllib.parse.urlunsplit(("https", parsed.netloc, art_path, "", ""))


def _make_ssl_context(ca_bundle: str = "") -> ssl.SSLContext:
    clean_ca = str(ca_bundle or "").strip()
    if clean_ca:
        if any(ord(c) < 32 or ord(c) == 127 for c in clean_ca):
            raise PackSecurityError("Invalid --ca-bundle path")
        ca_path = _validate_safe_file_path(clean_ca, label="ca_bundle")
        if not ca_path.is_file():
            raise PackSecurityError(f"CA bundle file not found: {ca_path.name}")
        pem_bytes = _read_regular_file_bounded(ca_path, max_bytes=MAX_CA_BUNDLE_BYTES, label="ca_bundle")
        try:
            ctx = ssl.create_default_context(cadata=pem_bytes.decode("ascii"))
        except (UnicodeDecodeError, ssl.SSLError, ValueError) as exc:
            raise PackSecurityError(f"Invalid --ca-bundle PEM file: {type(exc).__name__}") from None
    else:
        ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects directly to a pre-validated public IP while preserving TLS SNI & hostname check."""

    def __init__(
        self,
        host: str,
        *,
        pinned_ip: str,
        port: int = 443,
        timeout: float = DEFAULT_REMOTE_TIMEOUT_SEC,
        context: Optional[ssl.SSLContext] = None,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip
        self._sni_host = host

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._sni_host)
        except Exception:
            raw_sock.close()
            raise


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection pinned strictly to a validated loopback IP (local MinIO / test servers only)."""

    def __init__(
        self,
        host: str,
        *,
        pinned_ip: str,
        port: int = 80,
        timeout: float = DEFAULT_REMOTE_TIMEOUT_SEC,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


def https_request_pinned(
    url: str,
    *,
    method: str = "GET",
    headers: Optional[Mapping[str, str]] = None,
    max_bytes: int = 4 * 1024 * 1024,
    timeout_sec: float = DEFAULT_REMOTE_TIMEOUT_SEC,
    total_timeout_sec: float = DEFAULT_REMOTE_TOTAL_TIMEOUT_SEC,
    ca_bundle: str = "",
    max_redirects: int = 0,
    allow_private_endpoint: bool = False,
    allow_loopback_http: bool = False,
) -> Tuple[int, Dict[str, str], bytes, str]:
    """Perform a pinned-IP HTTPS request with strict TLS>=1.2, IMDS SSRF defense, redirect control, and streaming caps.

    By default `max_redirects=0` so authenticated GitHub/S3 requests never leak `Authorization` or
    `X-Amz-Security-Token` across redirects. Returns `(status, lowercased_headers, body_bytes, final_url)`.
    """
    meth = str(method or "GET").strip().upper()
    if meth not in ("GET", "HEAD"):
        raise PackSecurityError(f"Unsupported HTTP method {method!r}; only GET/HEAD allowed")
    ctx: Optional[ssl.SSLContext] = None
    deadline = time.monotonic() + max(0.05, float(total_timeout_sec))
    current_url = str(url or "").strip()
    cur_headers: Dict[str, str] = {}
    if headers:
        for k, v in headers.items():
            ks = str(k or "").strip()
            vs = str(v or "")
            if not ks or any(c in ks for c in "\r\n:") or any(c in vs for c in "\r\n"):
                raise PackSecurityError("Invalid HTTP header name or value")
            cur_headers[ks] = vs

    orig_origin: Optional[Tuple[str, str, int]] = None
    hops = max(0, min(int(max_redirects), MAX_REMOTE_REDIRECTS))

    for hop in range(hops + 1):
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise PackSecurityError("Remote request exceeded total wall-clock timeout")
        raw = current_url
        if not raw or len(raw) > 2048 or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw):
            raise PackSecurityError("Invalid remote URL")
        if "#" in raw:
            raise PackSecurityError("URL fragments ('#') are forbidden in remote URLs")
        parsed = urllib.parse.urlsplit(raw)
        scheme = parsed.scheme.lower()
        if scheme == "https":
            is_http = False
        elif scheme == "http" and allow_loopback_http:
            is_http = True
        else:
            raise PackSecurityError(f"Refusing non-HTTPS remote URL scheme {parsed.scheme!r}; only https:// is permitted")
        if not parsed.hostname:
            raise PackSecurityError("Remote URL missing hostname")
        if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
            raise PackSecurityError("Credentials or '@' userinfo in remote URL are forbidden")
        try:
            raw_port = parsed.port
        except ValueError:
            raise PackSecurityError("Invalid port in remote URL") from None
        if raw_port is not None and not (1 <= raw_port <= 65535):
            raise PackSecurityError(f"Invalid port {raw_port} in remote URL")
        host = parsed.hostname
        port = raw_port or (80 if is_http else 443)
        this_origin = (scheme, host.lower(), port)
        if orig_origin is None:
            orig_origin = this_origin
        elif this_origin != orig_origin:
            cur_headers = {
                k: v for k, v in cur_headers.items() if k.lower() not in _AUTH_HEADERS_STRIP_ON_REDIRECT
            }

        if not allow_private_endpoint and not is_http:
            pinned_ip = _resolve_and_pin_public_ip(host, port)
        else:
            pinned_ip = _resolve_and_pin_ip(
                host,
                port,
                allow_private_endpoint=allow_private_endpoint,
                loopback_only=is_http,
            )
        req_path = parsed.path or "/"
        if parsed.query:
            req_path = f"{req_path}?{parsed.query}"

        req_headers = {
            "Host": parsed.netloc,
            "User-Agent": "mories-lite-sync/0.10.1",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        for k, v in cur_headers.items():
            # Avoid duplicate case-variant Host/Connection headers
            low = k.lower()
            if low == "host":
                req_headers["Host"] = v
            elif low == "user-agent":
                req_headers["User-Agent"] = v
            elif low == "accept-encoding":
                req_headers["Accept-Encoding"] = v
            elif low == "connection":
                req_headers["Connection"] = v
            else:
                req_headers[k] = v

        if is_http:
            conn: http.client.HTTPConnection = _PinnedHTTPConnection(
                host,
                pinned_ip=pinned_ip,
                port=port,
                timeout=min(float(timeout_sec), rem),
            )
        else:
            if ctx is None:
                ctx = _make_ssl_context(ca_bundle)
            conn = _PinnedHTTPSConnection(
                host,
                pinned_ip=pinned_ip,
                port=port,
                timeout=min(float(timeout_sec), rem),
                context=ctx,
            )
        try:
            conn.request(meth, req_path, headers=req_headers)
            resp = conn.getresponse()
            status = int(resp.status)
            if hasattr(resp, "getheaders"):
                resp_headers = {str(k).lower(): str(v) for k, v in resp.getheaders()}
            else:
                resp_headers = {
                    k: str(v)
                    for k, v in (
                        ("location", resp.getheader("Location")),
                        ("content-length", resp.getheader("Content-Length")),
                        ("etag", resp.getheader("ETag")),
                        ("retry-after", resp.getheader("Retry-After")),
                        ("x-ratelimit-remaining", resp.getheader("X-RateLimit-Remaining")),
                        ("x-ratelimit-reset", resp.getheader("X-RateLimit-Reset")),
                        ("x-amz-bucket-region", resp.getheader("x-amz-bucket-region")),
                    )
                    if v is not None
                }
            if status in (301, 302, 303, 307, 308):
                if hop < hops:
                    loc = (resp_headers.get("location") or "").strip()
                    if not loc:
                        raise PackSecurityError(f"HTTP {status} redirect missing Location header")
                    next_url = urllib.parse.urljoin(current_url, loc)
                    current_url = next_url
                    continue
                return status, resp_headers, b"", current_url
            if meth == "HEAD" or status in (204, 304):
                return status, resp_headers, b"", current_url
            cl_hdr = resp_headers.get("content-length")
            if cl_hdr is not None:
                try:
                    cl_val = int(cl_hdr.strip())
                except ValueError:
                    cl_val = -1
                if cl_val > max_bytes:
                    raise PackSecurityError(
                        f"Remote payload Content-Length ({cl_val} B) exceeds limit ({max_bytes} B)"
                    )
            chunks: List[bytes] = []
            seen = 0
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise PackSecurityError("Remote request exceeded total wall-clock timeout")
                if getattr(conn, "sock", None) is not None:
                    try:
                        conn.sock.settimeout(min(float(timeout_sec), rem))
                    except OSError:
                        pass
                buf = resp.read(65536)
                if not buf:
                    break
                seen += len(buf)
                if seen > max_bytes:
                    raise PackSecurityError(f"Remote payload exceeded streaming size limit ({max_bytes} B)")
                chunks.append(buf)
            return status, resp_headers, b"".join(chunks), current_url
        finally:
            try:
                conn.close()
            except Exception:
                pass
    raise PackSecurityError("Remote request exhausted redirects")


def _fetch_https_bytes_pinned(
    url: str,
    *,
    max_bytes: int,
    timeout_sec: float = DEFAULT_REMOTE_TIMEOUT_SEC,
    total_timeout_sec: float = DEFAULT_REMOTE_TOTAL_TIMEOUT_SEC,
    ca_bundle: str = "",
) -> Tuple[bytes, str]:
    """Download bytes over strict HTTPS/TLS>=1.2 with pinned public-IP SSRF defense, redirect cap, byte cap, and Slowloris deadline."""
    status, _headers, body, final_url = https_request_pinned(
        url,
        method="GET",
        headers={
            "User-Agent": "mories-lite-pack/0.10.1",
            "Accept": "application/octet-stream, application/json;q=0.9",
        },
        max_bytes=max_bytes,
        timeout_sec=timeout_sec,
        total_timeout_sec=total_timeout_sec,
        ca_bundle=ca_bundle,
        max_redirects=MAX_REMOTE_REDIRECTS,
        allow_private_endpoint=False,
        allow_loopback_http=False,
    )
    if status in (301, 302, 303, 307, 308):
        raise PackSecurityError(f"Too many HTTPS redirects (>{MAX_REMOTE_REDIRECTS}) fetching pack")
    if status != 200:
        parsed = urllib.parse.urlsplit(final_url)
        raise PackSecurityError(f"Remote fetch failed with HTTP {status} for {parsed.netloc}{parsed.path}")
    return body, final_url


def _normalize_doc_types_filter(doc_types: Optional[Sequence[str]]) -> List[str]:
    if doc_types is None:
        return []
    if isinstance(doc_types, (str, bytes)):
        raise PackSecurityError("doc_types must be a sequence of strings, not a bare string")
    raw_list = list(doc_types)
    if not raw_list:
        return []
    out: List[str] = []
    seen: set[str] = set()
    for raw in raw_list:
        dt = _strip_ctrl(str(raw or "")).lower()
        if not dt or dt not in ALLOWED_DOC_TYPES:
            raise PackSecurityError(
                f"Invalid doc_type filter {raw!r}; allowed: {sorted(ALLOWED_DOC_TYPES)}"
            )
        if dt not in seen:
            seen.add(dt)
            out.append(dt)
    if not out:
        raise PackSecurityError("doc_types filter resolved to empty set")
    return sorted(out)


def _normalize_include_tags_filter(include_tags: Optional[Sequence[str]]) -> List[str]:
    if include_tags is None:
        return []
    if isinstance(include_tags, (str, bytes)):
        raise PackSecurityError("include_tags must be a sequence of strings, not a bare string")
    raw_list = list(include_tags)
    if not raw_list:
        return []
    out: List[str] = []
    seen: set[str] = set()
    for raw in raw_list:
        ts = _strip_ctrl(str(raw or "")).lstrip("#")[:48]
        if not ts:
            raise PackSecurityError(f"Invalid empty tag in include_tags filter: {raw!r}")
        if _SENSITIVE_VALUE_RE.search(ts):
            raise PackSecurityError("Potential secret detected in include_tags filter; refusing")
        if ts.lower() not in seen:
            seen.add(ts.lower())
            out.append(ts)
            if len(out) > 16:
                raise PackSecurityError("Too many include_tags entries (max 16)")
    if not out:
        raise PackSecurityError("include_tags filter resolved to empty set")
    return out


def _normalize_include_item_ids(include_item_ids: Optional[Sequence[str]]) -> List[str]:
    if include_item_ids is None:
        return []
    if isinstance(include_item_ids, (str, bytes)):
        raise PackSecurityError("include_item_ids must be a sequence of item IDs, not a bare string")
    raw_list = list(include_item_ids)
    if not raw_list:
        return []
    out: List[str] = []
    seen: set[str] = set()
    for raw in raw_list:
        iid = str(raw or "").strip()
        if not iid or not _ID_RE.match(iid):
            raise PackSecurityError(f"Invalid item_id in include_item_ids: {raw!r}")
        if iid not in seen:
            seen.add(iid)
            out.append(iid)
            if len(out) > MAX_SELECTED_PACK_IDS:
                raise PackSecurityError(f"Too many selected item IDs (max {MAX_SELECTED_PACK_IDS})")
    if not out:
        raise PackSecurityError("include_item_ids filter resolved to empty set")
    return out


_PACK_CONTENT_LEAK_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("api_token", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{30,}|pypi-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b")),
    ("bearer_or_jwt", re.compile(r"(?:\bBearer\s+[A-Za-z0-9._-]{20,}|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b)")),
    ("db_uri_creds", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:@]+:[^/\s@]+@")),
    ("korean_rrn", re.compile(r"\b\d{6}-[1-4]\d{6}\b")),
    ("credit_card", re.compile(r"\b(?:\d{4}[-\s]){3}\d{4}\b")),
    ("bcc_header", re.compile(r"(?im)^\s*(?:bcc|비밀참조)\s*[:：]")),
)
_PACK_CONFIDENTIAL_TAGS: frozenset[str] = frozenset({
    "confidential", "private", "personal_mail", "mail_private", "bcc_private", "secret",
})
_PACK_CONFIDENTIAL_ENTITY_TYPES: frozenset[str] = frozenset({"email", "quoted_segment"})
_PACK_UNTRUSTED_TIERS: frozenset[str] = frozenset({"external_untrusted", "promo_quarantine", "unverified_quote"})


def _scan_content_for_pack_leaks(content: str) -> Optional[str]:
    text = str(content or "")
    for label, pat in _PACK_CONTENT_LEAK_PATTERNS:
        if pat.search(text):
            return label
    return None


def _is_confidential_or_email_item(meta: Mapping[str, Any]) -> bool:
    if not isinstance(meta, Mapping):
        return False
    etype = str(meta.get("entity_type") or "").strip().lower()
    if etype in _PACK_CONFIDENTIAL_ENTITY_TYPES:
        return True
    tier = str(meta.get("trust_tier") or "").strip().lower()
    if tier in _PACK_UNTRUSTED_TIERS:
        return True
    if meta.get("bcc_local_only"):
        return True
    raw_t = meta.get("tags") if isinstance(meta.get("tags"), list) else []
    for t in raw_t:
        if _strip_ctrl(str(t or "")).lstrip("#").lower() in _PACK_CONFIDENTIAL_TAGS:
            return True
    return False


def _extract_sanitized_pack_snapshot(
    store: Any,
    *,
    namespace: str,
    pack_name: str,
    allow_plaintext_export: bool = False,
    allow_confidential_items: bool = False,
    allow_unredacted_content: bool = False,
    include_experience: bool = False,
    include_working_states: bool = False,
    exclude_superseded: bool = False,
    exclude_external_packs: bool = False,
    doc_types: Optional[Sequence[str]] = None,
    include_tags: Optional[Sequence[str]] = None,
    include_item_ids: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Extract & uniformly scrub active shared_local records for BOTH sqlite and json_bundle pack formats.

    Safe-by-default sharing hygiene:
      - ALWAYS excludes personal DBs (when creating from a project DB), `agent_private` / `conversation_private`,
        revoked/purged items, sessions/inbox, and secrets.
      - Excludes episodic `experience` logs and mutable `working_state` checkpoints by default unless opted in.
      - Supports explicit cherry-picking via `include_item_ids`, `doc_types`, `include_tags`, `exclude_superseded`,
        and `exclude_external_packs`.
    """
    if getattr(store, "crypto_enabled", False) and not allow_plaintext_export:
        raise PackSecurityError(
            "Refusing to create plaintext knowledge pack from crypto_enabled=True store "
            "without explicit allow_plaintext_export=True"
        )
    norm_doc_types = _normalize_doc_types_filter(doc_types)
    norm_doc_types_set = set(norm_doc_types)
    norm_tags = _normalize_include_tags_filter(include_tags)
    norm_tags_lower = {t.lower() for t in norm_tags}
    norm_ids = _normalize_include_item_ids(include_item_ids)
    norm_ids_set = set(norm_ids)

    bundle = store.export_bundle(namespace=namespace, include_revoked=False, viewer_agent_id=None)
    all_relations = list(bundle.get("relations") or [])
    superseded_targets: set[str] = set()
    if exclude_superseded:
        for rel in all_relations:
            if str(rel.get("rel_type") or "") == "SUPERSEDES":
                tgt = str(rel.get("target_id") or "").strip()
                if tgt:
                    superseded_targets.add(tgt)

    raw_items = [
        it
        for it in (bundle.get("items") or [])
        if str(it.get("state") or "active") == "active"
        and str(it.get("visibility") or "shared_local") == "shared_local"
    ]
    raw_items.sort(key=lambda x: (str(x.get("created_at") or ""), str(x.get("item_id") or "")))

    clean_items: List[Dict[str, Any]] = []
    valid_ids: set[str] = set()
    for it in raw_items:
        orig_id = str(it.get("item_id") or "").strip()
        content = str(it.get("content") or "").strip()
        if not orig_id or not content:
            continue
        if content.startswith(_ENC_PREFIX):
            raise PackSecurityError("Refusing to pack encrypted ciphertext (ENC_V1:)")
        if norm_ids_set and orig_id not in norm_ids_set:
            continue
        kind = str(it.get("memory_kind") or "fact").strip().lower()
        if kind not in ALLOWED_MEMORY_KINDS:
            kind = "fact"
        if kind == "experience" and not include_experience:
            continue
        if exclude_superseded and orig_id in superseded_targets:
            continue
        raw_meta = it.get("metadata") if isinstance(it.get("metadata"), Mapping) else {}
        if not allow_confidential_items and _is_confidential_or_email_item(raw_meta):
            continue
        if not allow_unredacted_content:
            leak_hit = _scan_content_for_pack_leaks(content)
            if leak_hit is not None:
                raise PackSecurityError(
                    f"Refusing to pack item {orig_id!r}: detected sensitive content ({leak_hit}); "
                    "redact or exclude it first (or pass allow_unredacted_content=True if explicitly cleared)"
                )
        if exclude_external_packs and str(raw_meta.get("source_pack") or "").strip():
            continue
        if norm_doc_types_set:
            item_dt = _strip_ctrl(str(raw_meta.get("doc_type") or "")).lower()
            if item_dt not in norm_doc_types_set:
                continue
        if norm_tags_lower:
            raw_t = raw_meta.get("tags") if isinstance(raw_meta.get("tags"), list) else []
            item_tags_lower = {_strip_ctrl(str(t or "")).lstrip("#").lower() for t in raw_t}
            if not (item_tags_lower & norm_tags_lower):
                continue

        meta = _sanitize_imported_metadata(
            raw_meta,
            orig_id=orig_id,
            source_pack=None,
            strict_untrusted=True,
        )
        meta.pop("imported_from_lite_item_id", None)
        valid_ids.add(orig_id)
        clean_items.append(
            {
                "item_id": orig_id,
                "namespace": namespace,
                "memory_kind": kind,
                "content": content[:MAX_CONTENT_CHARS],
                "valid_time": it.get("valid_time"),
                "created_at": it.get("created_at"),
                "subject_id": None,
                "agent_id": f"pack:{pack_name}",
                "visibility": "shared_local",
                "state": "active",
                "metadata": meta,
            }
        )

    clean_relations: List[Dict[str, Any]] = []
    for rel in all_relations:
        src = str(rel.get("source_id") or "")
        tgt = str(rel.get("target_id") or "")
        rtype = str(rel.get("rel_type") or "")
        if src in valid_ids and tgt in valid_ids and rtype in ALLOWED_REL_TYPES:
            reason_s = _strip_ctrl(str(rel.get("reason") or ""))[:200]
            if reason_s and _SENSITIVE_VALUE_RE.search(reason_s):
                reason_s = ""
            clean_relations.append(
                {
                    "rel_type": rtype,
                    "source_id": src,
                    "target_id": tgt,
                    "reason": reason_s or None,
                }
            )

    clean_working_states: List[Dict[str, Any]] = []
    if include_working_states:
        for ws in (bundle.get("working_states") or [])[:200]:
            topic = _strip_ctrl(str(ws.get("topic") or ""))[:128]
            if not topic or _SENSITIVE_VALUE_RE.search(topic):
                continue
            if not allow_confidential_items and topic.lower().startswith("thread:"):
                continue
            raw_sum = str(ws.get("summary_markdown") or "")
            if raw_sum.startswith(_ENC_PREFIX):
                raise PackSecurityError("Refusing to pack encrypted working_state ciphertext (ENC_V1:)")
            summary = _strip_ctrl(raw_sum)[:4000]
            if summary and _SENSITIVE_VALUE_RE.search(summary):
                summary = f"Topic checkpoint ({topic[:64]})"
            summary = summary or f"Topic checkpoint ({topic[:64]})"
            clean_ws = _sanitize_working_state_payload(ws.get("working_state"))
            if not allow_unredacted_content:
                ws_blob = f"{topic}\n{summary}\n{json.dumps(clean_ws, ensure_ascii=False)}"
                ws_leak = _scan_content_for_pack_leaks(ws_blob)
                if ws_leak is not None:
                    raise PackSecurityError(
                        f"Refusing to pack working_state {topic!r}: detected sensitive content ({ws_leak})"
                    )
            raw_eids = ws.get("evidence_ids") if isinstance(ws.get("evidence_ids"), list) else []
            mapped_eids = [str(e) for e in raw_eids if isinstance(e, str) and e in valid_ids]
            if not allow_confidential_items and raw_eids and not mapped_eids:
                continue
            clean_working_states.append(
                {
                    "topic": topic,
                    "summary_markdown": summary,
                    "working_state": clean_ws,
                    "evidence_ids": mapped_eids,
                }
            )

    return {
        "namespace": namespace,
        "items": clean_items,
        "relations": clean_relations,
        "working_states": clean_working_states,
        "export_scope": {
            "include_experience": bool(include_experience),
            "include_working_states": bool(include_working_states),
            "exclude_superseded": bool(exclude_superseded),
            "exclude_external_packs": bool(exclude_external_packs),
            "selected_items_only": bool(norm_ids_set),
            "doc_types": norm_doc_types,
            "include_tags": norm_tags,
        },
    }


def _write_clean_sqlite_pack(
    store: Any,
    out_db: Path,
    *,
    namespace: str,
    pack_name: str,
    access_mode: str = "read_write",
    allow_plaintext_export: bool = False,
    allow_confidential_items: bool = False,
    allow_unredacted_content: bool = False,
    include_experience: bool = False,
    include_working_states: bool = False,
    exclude_superseded: bool = False,
    exclude_external_packs: bool = False,
    doc_types: Optional[Sequence[str]] = None,
    include_tags: Optional[Sequence[str]] = None,
    include_item_ids: Optional[Sequence[str]] = None,
    encrypt_fn: Optional[Callable[[bytes], bytes]] = None,
) -> Dict[str, Any]:
    """Create a fresh, single-file VACUUMed SQLite DB containing ONLY active shared_local records (zero freelist residue)."""
    snap = _extract_sanitized_pack_snapshot(
        store,
        namespace=namespace,
        pack_name=pack_name,
        allow_plaintext_export=allow_plaintext_export,
        allow_confidential_items=allow_confidential_items,
        allow_unredacted_content=allow_unredacted_content,
        include_experience=include_experience,
        include_working_states=include_working_states,
        exclude_superseded=exclude_superseded,
        exclude_external_packs=exclude_external_packs,
        doc_types=doc_types,
        include_tags=include_tags,
        include_item_ids=include_item_ids,
    )
    with tempfile.TemporaryDirectory(prefix="mories_pack_build_") as td:
        try:
            os.chmod(td, 0o700)
        except OSError:
            pass
        tmp_db = Path(td) / "pack.db"
        eng = MoriesPersonalLiteEngine(db_path=tmp_db, crypto_enabled=False, local_ml_mode="off")
        id_map: Dict[str, str] = {}
        rels_written = 0
        ws_written = 0
        try:
            for it in snap["items"]:
                orig_id = it["item_id"]
                res = eng.remember(
                    it["content"],
                    item_id=orig_id,
                    namespace=namespace,
                    memory_kind=it["memory_kind"],
                    valid_time=it["valid_time"],
                    subject_id=it["subject_id"],
                    agent_id=it["agent_id"],
                    visibility="shared_local",
                    metadata=it["metadata"],
                    request_id=f"pack_build:{hashlib.sha256(orig_id.encode('utf-8')).hexdigest()[:24]}",
                    detect_lineage_hints=False,
                )
                id_map[orig_id] = str(res["item_id"])

            for rel in snap["relations"]:
                src = id_map.get(rel["source_id"])
                tgt = id_map.get(rel["target_id"])
                if not src or not tgt:
                    continue
                try:
                    rres = eng.link_relation(
                        source_id=src,
                        target_id=tgt,
                        rel_type=rel["rel_type"],
                        namespace=namespace,
                        reason=rel["reason"],
                    )
                    if not rres.get("already_active"):
                        rels_written += 1
                except Exception:
                    continue

            for ws in snap["working_states"]:
                mapped_eids = [id_map[e] for e in ws["evidence_ids"] if e in id_map]
                eng.memory_index(
                    action="upsert_synthesis",
                    namespace=namespace,
                    topic=ws["topic"],
                    summary_markdown=ws["summary_markdown"],
                    working_state=ws["working_state"],
                    evidence_ids=mapped_eids,
                )
                ws_written += 1
        finally:
            eng.close()

        conn = sqlite3.connect(str(tmp_db))
        try:
            conn.execute(
                "INSERT INTO lite_meta(k, v) VALUES ('pack_kind', 'knowledge_pack') "
                "ON CONFLICT(k) DO UPDATE SET v = excluded.v"
            )
            conn.execute(
                "INSERT INTO lite_meta(k, v) VALUES ('pack_access_mode', ?) "
                "ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                (access_mode,),
            )
            conn.commit()
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            conn.execute("PRAGMA journal_mode = DELETE")
            conn.execute("VACUUM")
            conn.commit()
        finally:
            conn.close()

        data = tmp_db.read_bytes()

    if encrypt_fn is not None:
        data = encrypt_fn(data)

    if len(data) > MAX_MERGE_DB_BYTES:
        raise PackSecurityError(f"Generated pack artifact ({len(data)} B) exceeds MAX_MERGE_DB_BYTES ({MAX_MERGE_DB_BYTES} B)")

    out_db.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_out = tempfile.mkstemp(prefix=".mories_pack_db_", suffix=".tmp", dir=str(out_db.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_out, out_db)
    except Exception:
        try:
            os.unlink(tmp_out)
        except OSError:
            pass
        raise

    return {
        "items_count": len(id_map),
        "relations_count": rels_written,
        "working_states_count": ws_written,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "export_scope": snap["export_scope"],
    }


def _write_clean_json_bundle_pack(
    store: Any,
    out_json: Path,
    *,
    namespace: str,
    pack_name: str,
    allow_plaintext_export: bool = False,
    allow_confidential_items: bool = False,
    allow_unredacted_content: bool = False,
    include_experience: bool = False,
    include_working_states: bool = False,
    exclude_superseded: bool = False,
    exclude_external_packs: bool = False,
    doc_types: Optional[Sequence[str]] = None,
    include_tags: Optional[Sequence[str]] = None,
    include_item_ids: Optional[Sequence[str]] = None,
    encrypt_fn: Optional[Callable[[bytes], bytes]] = None,
) -> Dict[str, Any]:
    """Create a scrubbed, SHA-256-sealed `pack.bundle.json` with exact privacy/secret-scrubbing parity to `pack.db`."""
    snap = _extract_sanitized_pack_snapshot(
        store,
        namespace=namespace,
        pack_name=pack_name,
        allow_plaintext_export=allow_plaintext_export,
        allow_confidential_items=allow_confidential_items,
        allow_unredacted_content=allow_unredacted_content,
        include_experience=include_experience,
        include_working_states=include_working_states,
        exclude_superseded=exclude_superseded,
        exclude_external_packs=exclude_external_packs,
        doc_types=doc_types,
        include_tags=include_tags,
        include_item_ids=include_item_ids,
    )
    bundle: Dict[str, Any] = {
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "namespace": namespace,
        "exported_at": _utc_now_iso(),
        "items": snap["items"],
        "relations": snap["relations"],
        "working_states": snap["working_states"],
    }
    bundle["bundle_sha256"] = _canonical_bundle_sha256(bundle)
    raw_bytes = (json.dumps(bundle, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if encrypt_fn is not None:
        raw_bytes = encrypt_fn(raw_bytes)
    if len(raw_bytes) > MAX_MERGE_DB_BYTES:
        raise PackSecurityError(
            f"Generated pack.bundle.json ({len(raw_bytes)} B) exceeds MAX_MERGE_DB_BYTES ({MAX_MERGE_DB_BYTES} B)"
        )

    out_json.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_out = tempfile.mkstemp(prefix=".mories_pack_json_", suffix=".tmp", dir=str(out_json.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_out, out_json)
    except Exception:
        try:
            os.unlink(tmp_out)
        except OSError:
            pass
        raise

    return {
        "items_count": len(snap["items"]),
        "relations_count": len(snap["relations"]),
        "working_states_count": len(snap["working_states"]),
        "size_bytes": len(raw_bytes),
        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "export_scope": snap["export_scope"],
    }


def _render_pack_readme(manifest: Mapping[str, Any]) -> str:
    art = manifest["artifact"]
    stats = manifest.get("stats") or {}
    tags_s = ", ".join(f"`{t}`" for t in (manifest.get("tags") or [])) or "_none_"
    acc_mode = str(manifest.get("access_mode") or "read_write")
    enc_line = (
        f"- **Encryption**: `aes-256-gcm` (`{art.get('kdf', 'scrypt')}` — access key required via `--key-file`, `MORIES_LITE_PACK_KEY`, or interactive prompt)\n"
        if art.get("encrypted")
        else ""
    )
    return (
        f"# {manifest['title']}\n\n"
        f"{manifest.get('description') or 'Mories Lite portable knowledge pack.'}\n\n"
        f"- **Pack Name**: `{manifest['pack_name']}`\n"
        f"- **Version**: `{manifest['version']}`\n"
        f"- **Access Mode**: `{acc_mode}`\n"
        f"{enc_line}"
        f"- **Author**: {manifest.get('author') or '_unspecified_'}\n"
        f"- **License**: `{manifest.get('license') or 'Apache-2.0'}`\n"
        f"- **Artifact**: `{art['filename']}` (`{art['format']}`, `{art['size_bytes']}` bytes)\n"
        f"- **SHA-256**: `{art['sha256']}`\n"
        f"- **Contents**: `{stats.get('items_count', 0)}` active shared items, "
        f"`{stats.get('relations_count', 0)}` graph edges, "
        f"`{stats.get('working_states_count', 0)}` working_state checkpoints\n"
        f"- **Tags**: {tags_s}\n\n"
        f"## Install into Mories Lite\n\n"
        f"```bash\n"
        f"# 1. Preview & verify SHA-256 without modifying your local memory\n"
        f"mories-lite pack verify '<this-repo-url-or-folder>'\n"
        f"mories-lite pack install '<this-repo-url-or-folder>' --dry-run\n\n"
        f"# 2. Merge as tagged reference knowledge (pack:{manifest['pack_name']})\n"
        f"mories-lite pack install '<this-repo-url-or-folder>'\n"
        f"```\n"
    )


def create_knowledge_pack(
    store: Any,
    out_dir: str | os.PathLike[str],
    *,
    pack_name: str,
    version: str = "1.0.0",
    title: str = "",
    description: str = "",
    author: str = "",
    license_spdx: str = "Apache-2.0",
    homepage: str = "",
    tags: Optional[List[str]] = None,
    namespace: str = "default",
    artifact_format: str = "sqlite",
    access_mode: str = "read_write",
    encrypt: bool = False,
    key_file: Optional[str | os.PathLike[str]] = None,
    key_material: Optional[str] = None,
    allow_prompt: bool = False,
    force_reexport: bool = False,
    allow_plaintext_export: bool = False,
    allow_personal_db: bool = False,
    allow_confidential_items: bool = False,
    allow_unredacted_content: bool = False,
    with_readme: bool = True,
    include_experience: bool = False,
    include_working_states: bool = False,
    exclude_superseded: bool = False,
    exclude_external_packs: bool = False,
    doc_types: Optional[Sequence[str]] = None,
    include_tags: Optional[Sequence[str]] = None,
    include_item_ids: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Create a verifiable, shareable Mories Lite Knowledge Pack directory (`manifest.json` + artifact).

    Safe-by-default:
      - Refuses accidental packaging directly from `personal.db` unless `allow_personal_db=True`.
      - Refuses accidental re-packaging from a `read_only` store unless `force_reexport=True`.
      - Excludes private items, confidential/email items, revoked/purged records, `experience` logs,
        and `working_state` checkpoints unless explicitly opted in, and fails closed on secrets/PII/Bcc in content.
      - Optional AEAD transit/hosting encryption (`encrypt=True`, `mories-lite[crypto]`) produces
        `pack.db.enc` / `pack.bundle.json.enc` with AAD binding manifest fields (note: `manifest.json`
        and `README.md` remain plaintext metadata).
    """
    src_db_path = getattr(store, "db_path", None)
    if src_db_path is not None and not allow_personal_db:
        src_p = Path(src_db_path)
        is_personal_role = src_p.name.lower() in ("personal.db", "mories_lite.db")
        if not is_personal_role and src_p.is_file():
            try:
                q_p = urllib.parse.quote(str(src_p.resolve()), safe="/:")
                rcon = sqlite3.connect(f"file:{q_p}?mode=ro", uri=True, timeout=1.0)
                try:
                    rr = rcon.execute("SELECT v FROM lite_meta WHERE k = 'store_role'").fetchone()
                    if rr is not None and str(rr[0]).strip().lower() == "personal":
                        is_personal_role = True
                finally:
                    rcon.close()
            except sqlite3.Error:
                pass
        if is_personal_role:
            raise PackSecurityError(
                "Refusing to create a shareable Knowledge Pack directly from personal.db "
                "(copy curated shareable items into a dedicated project DB first, or pass allow_personal_db=True)"
            )
    if getattr(store, "read_only", False) and not force_reexport:
        raise PackSecurityError(
            "Refusing to re-export from a read-only shared knowledge pack DB "
            "(accidental re-sharing guardrail; pass --force / force_reexport=True if you are authorized to re-publish)"
        )
    pack_norm = _normalize_source_pack(pack_name)
    assert pack_norm is not None
    ver = str(version or "1.0.0").strip()
    if not _VERSION_RE.match(ver):
        raise PackSecurityError(f"Invalid pack version {version!r}")
    ns = _validate_namespace(namespace)
    fmt = str(artifact_format or "sqlite").strip().lower()
    if fmt not in ("sqlite", "json_bundle"):
        raise PackSecurityError(f"Unsupported artifact format {artifact_format!r}; expected 'sqlite' or 'json_bundle'")
    eff_access = _validate_access_mode(access_mode)

    clean_title = _sanitize_pack_text(title or pack_norm, max_len=120, field_name="title")
    clean_desc = _sanitize_pack_text(description, max_len=500, field_name="description")
    clean_author = _sanitize_pack_text(author, max_len=100, field_name="author")
    clean_lic = _sanitize_pack_text(license_spdx or "Apache-2.0", max_len=64, field_name="license")
    clean_home = _validate_optional_https_url(homepage, field_name="homepage")
    clean_tags = _validate_pack_tags(tags or [])

    target_dir = _validate_safe_file_path(out_dir, label="out_dir")
    has_key_arg = bool((key_file is not None and str(key_file).strip()) or (key_material is not None and str(key_material).strip()))
    if not encrypt and has_key_arg:
        raise PackSecurityError(
            "--key-file / key_material requires --encrypt (refusing to silently emit a plaintext pack)"
        )
    enc_kdf = ""
    encrypt_fn: Optional[Callable[[bytes], bytes]] = None
    if encrypt:
        try:
            require_pack_crypto_available()
        except PackCryptoError as exc:
            raise PackSecurityError(str(exc)) from None
        if key_file is not None and str(key_file).strip():
            try:
                assert_keyfile_outside_dir(key_file, target_dir)
            except PackCryptoError as exc:
                raise PackSecurityError(str(exc)) from None
        try:
            key_kind, key_bytes = load_pack_key_material(
                key_file=key_file,
                key_material=key_material,
                allow_prompt=allow_prompt,
                confirm_prompt=allow_prompt,
                for_encrypt=True,
            )
            aad = build_pack_aad(
                schema_version=PACK_SCHEMA_VERSION,
                pack_name=pack_norm,
                version=ver,
                namespace=ns,
                access_mode=eff_access,
                inner_format=fmt,
            )
            enc_kdf = key_kind

            def _do_encrypt(plain: bytes) -> bytes:
                try:
                    ct, _ = encrypt_pack_bytes(plain, key_kind=key_kind, key_bytes=key_bytes, aad=aad)
                    return ct
                except PackCryptoError as exc:
                    raise PackSecurityError(str(exc)) from None

            encrypt_fn = _do_encrypt
        except PackCryptoError as exc:
            raise PackSecurityError(str(exc)) from None

    target_dir.mkdir(parents=True, exist_ok=True)

    if fmt == "sqlite":
        filename = "pack.db.enc" if encrypt else "pack.db"
        art_path = _validate_safe_file_path(target_dir / filename, label="pack_artifact")
        art_stats = _write_clean_sqlite_pack(
            store,
            art_path,
            namespace=ns,
            pack_name=pack_norm,
            access_mode=eff_access,
            allow_plaintext_export=allow_plaintext_export,
            allow_confidential_items=allow_confidential_items,
            allow_unredacted_content=allow_unredacted_content,
            include_experience=include_experience,
            include_working_states=include_working_states,
            exclude_superseded=exclude_superseded,
            exclude_external_packs=exclude_external_packs,
            doc_types=doc_types,
            include_tags=include_tags,
            include_item_ids=include_item_ids,
            encrypt_fn=encrypt_fn,
        )
    else:
        filename = "pack.bundle.json.enc" if encrypt else "pack.bundle.json"
        art_path = _validate_safe_file_path(target_dir / filename, label="pack_artifact")
        art_stats = _write_clean_json_bundle_pack(
            store,
            art_path,
            namespace=ns,
            pack_name=pack_norm,
            allow_plaintext_export=allow_plaintext_export,
            allow_confidential_items=allow_confidential_items,
            allow_unredacted_content=allow_unredacted_content,
            include_experience=include_experience,
            include_working_states=include_working_states,
            exclude_superseded=exclude_superseded,
            exclude_external_packs=exclude_external_packs,
            doc_types=doc_types,
            include_tags=include_tags,
            include_item_ids=include_item_ids,
            encrypt_fn=encrypt_fn,
        )

    art_block: Dict[str, Any] = {
        "format": fmt,
        "filename": filename,
        "sha256": art_stats["sha256"],
        "size_bytes": art_stats["size_bytes"],
    }
    if encrypt:
        art_block["encrypted"] = True
        art_block["cipher"] = "aes-256-gcm"
        art_block["kdf"] = enc_kdf

    manifest: Dict[str, Any] = {
        "schema_version": PACK_SCHEMA_VERSION,
        "pack_name": pack_norm,
        "version": ver,
        "access_mode": eff_access,
        "title": clean_title or pack_norm,
        "description": clean_desc,
        "author": clean_author,
        "license": clean_lic,
        "homepage": clean_home,
        "tags": clean_tags,
        "namespace": ns,
        "artifact": art_block,
        "stats": {
            "items_count": art_stats["items_count"],
            "relations_count": art_stats["relations_count"],
            "working_states_count": art_stats["working_states_count"],
        },
        "export_scope": art_stats["export_scope"],
        "created_at": _utc_now_iso(),
    }
    manifest["manifest_sha256"] = _canonical_manifest_sha256(manifest)

    manifest_path = _validate_safe_file_path(target_dir / "manifest.json", label="manifest_path")
    fd, tmp_m = tempfile.mkstemp(prefix=".mories_manifest_", suffix=".tmp", dir=str(target_dir))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(manifest, fh, ensure_ascii=False, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_m, manifest_path)
    except Exception:
        try:
            os.unlink(tmp_m)
        except OSError:
            pass
        raise

    readme_path: Optional[Path] = None
    if with_readme:
        readme_path = _validate_safe_file_path(target_dir / "README.md", label="readme_path")
        if not readme_path.exists():
            fd_r, tmp_r = tempfile.mkstemp(prefix=".mories_readme_", suffix=".tmp", dir=str(target_dir))
            try:
                with os.fdopen(fd_r, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(_render_pack_readme(manifest))
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_r, readme_path)
            except Exception:
                try:
                    os.unlink(tmp_r)
                except OSError:
                    pass
                raise

    return {
        "ok": True,
        "out_dir": str(target_dir),
        "manifest_path": str(manifest_path),
        "artifact_path": str(art_path),
        "readme_path": str(readme_path) if readme_path is not None else None,
        "manifest": manifest,
    }


def _is_remote_source(source: str) -> bool:
    s = str(source or "").strip()
    return "://" in s


def _write_isolated_temp_bytes(temp_dir: Path, filename: str, data: bytes) -> Path:
    dst = temp_dir / filename
    fd = os.open(str(dst), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
    return dst


def _decrypt_resolved_artifact_if_needed(
    resolved: Dict[str, Any],
    temp_dir: Path,
    *,
    key_file: Optional[str | os.PathLike[str]] = None,
    key_material: Optional[str] = None,
    allow_prompt: bool = False,
    require_decrypt: bool = True,
) -> Dict[str, Any]:
    manifest = resolved.get("manifest")
    art = manifest.get("artifact") if isinstance(manifest, Mapping) else {}
    is_enc = bool(art.get("encrypted", False))
    resolved["encrypted"] = is_enc
    resolved["access_mode"] = (
        str(manifest.get("access_mode") or "read_write")
        if isinstance(manifest, Mapping)
        else str(resolved.get("access_mode") or "read_write")
    )
    if not is_enc:
        resolved["decrypted_verified"] = True
        return resolved

    # Optional decrypt on verify when no key is provided
    has_key_hint = bool(
        (key_material is not None and str(key_material).strip())
        or (key_file is not None and str(key_file).strip())
        or os.environ.get("MORIES_LITE_PACK_KEY", "").strip()
    )
    if not require_decrypt and not has_key_hint:
        resolved["decrypted_verified"] = False
        return resolved

    try:
        key_kind, key_bytes = load_pack_key_material(
            key_file=key_file,
            key_material=key_material,
            allow_prompt=allow_prompt,
            confirm_prompt=False,
            for_encrypt=False,
        )
        declared_kdf = str(art.get("kdf") or "").strip().lower()
        if declared_kdf and declared_kdf != key_kind:
            raise PackCryptoError(
                f"Access key type mismatch: manifest declares kdf={declared_kdf!r}, supplied key is {key_kind!r}"
            )
        aad = build_pack_aad(
            schema_version=str(manifest["schema_version"]),
            pack_name=str(manifest["pack_name"]),
            version=str(manifest["version"]),
            namespace=str(manifest["namespace"]),
            access_mode=resolved["access_mode"],
            inner_format=str(art["format"]),
        )
        enc_bytes = Path(resolved["artifact_path"]).read_bytes()
        plain_bytes = decrypt_pack_bytes(enc_bytes, key_kind=key_kind, key_bytes=key_bytes, aad=aad)
    except PackCryptoError as exc:
        raise PackSecurityError(str(exc)) from None

    if len(plain_bytes) > MAX_MERGE_DB_BYTES:
        raise PackSecurityError(f"Decrypted pack artifact exceeds {MAX_MERGE_DB_BYTES} bytes")

    inner_name = "pack_decrypted.db" if resolved["artifact_format"] == "sqlite" else "pack_decrypted.bundle.json"
    plain_path = _write_isolated_temp_bytes(temp_dir, inner_name, plain_bytes)
    if resolved["artifact_format"] == "json_bundle":
        try:
            verify_bundle_integrity(json.loads(plain_bytes.decode("utf-8")))
        except Exception as exc:
            raise PackSecurityError(f"Decrypted JSON bundle integrity failed: {exc}") from None
    resolved["artifact_path"] = plain_path
    resolved["decrypted_verified"] = True
    return resolved


def _resolve_pack_artifact_to_temp(
    source: str,
    temp_dir: Path,
    *,
    expected_sha256: str = "",
    ca_bundle: str = "",
    allow_raw_db: bool = False,
    fetch_bytes_fn: Optional[Callable[[str, int], Tuple[bytes, str]]] = None,
) -> Dict[str, Any]:
    """Resolve and cryptographically verify a local or remote pack into an isolated temp artifact file (zero TOCTOU/sidecars)."""
    pinned_sha = _validate_sha256_hex(expected_sha256, label="expected_sha256") if str(expected_sha256 or "").strip() else ""

    def _fetch(url: str, max_bytes: int) -> Tuple[bytes, str]:
        if fetch_bytes_fn is not None:
            validate_remote_https_url(url)
            data, final_url = fetch_bytes_fn(url, max_bytes)
            if len(data) > max_bytes:
                raise PackSecurityError(f"Fetched payload exceeds limit ({max_bytes} B)")
            return data, final_url
        return _fetch_https_bytes_pinned(url, max_bytes=max_bytes, ca_bundle=ca_bundle)

    if _is_remote_source(source):
        target_url, target_kind = normalize_pack_url(source)
        if target_kind == "manifest":
            raw_m, final_m_url = _fetch(target_url, MAX_MANIFEST_BYTES)
            try:
                manifest_obj = json.loads(raw_m.decode("utf-8"))
            except Exception as exc:
                raise PackSecurityError(f"Invalid JSON in remote manifest.json: {type(exc).__name__}") from None
            manifest = validate_pack_manifest(manifest_obj)
            art = manifest["artifact"]
            art_enc = bool(art.get("encrypted", False))
            if pinned_sha and art["sha256"] != pinned_sha:
                raise PackSecurityError(
                    f"Manifest artifact.sha256 ({art['sha256'][:16]}...) does not match pinned --sha256 ({pinned_sha[:16]}...)"
                )
            art_url = _derive_artifact_url_from_manifest(final_m_url, art["filename"], encrypted=art_enc)
            art_bytes, _final_art_url = _fetch(art_url, min(MAX_REMOTE_PACK_BYTES, MAX_MERGE_DB_BYTES))
            actual_sha = hashlib.sha256(art_bytes).hexdigest()
            if actual_sha != art["sha256"]:
                raise PackSecurityError(
                    f"Downloaded artifact SHA-256 mismatch (expected {art['sha256'][:16]}..., got {actual_sha[:16]}...)"
                )
            if len(art_bytes) != art["size_bytes"]:
                raise PackSecurityError(
                    f"Downloaded artifact size mismatch (expected {art['size_bytes']} B, got {len(art_bytes)} B)"
                )
            local_art = _write_isolated_temp_bytes(temp_dir, art["filename"], art_bytes)
            if art["format"] == "json_bundle" and not art_enc:
                verify_bundle_integrity(json.loads(art_bytes.decode("utf-8")))
            return {
                "source_mode": "remote_manifest",
                "source_url": final_m_url,
                "artifact_url": art_url,
                "manifest": manifest,
                "artifact_format": art["format"],
                "artifact_path": local_art,
                "artifact_sha256": actual_sha,
                "artifact_size_bytes": len(art_bytes),
                "default_pack_name": manifest["pack_name"],
                "source_namespace": manifest["namespace"],
            }

        if target_kind == "db":
            if not pinned_sha:
                raise PackSecurityError(
                    "Refusing unverified direct remote SQLite .db URL without --sha256 pin "
                    "(provide a repo/manifest.json URL or explicit --sha256 <64-hex>)"
                )
            art_bytes, final_url = _fetch(target_url, min(MAX_REMOTE_PACK_BYTES, MAX_MERGE_DB_BYTES))
            actual_sha = hashlib.sha256(art_bytes).hexdigest()
            if actual_sha != pinned_sha:
                raise PackSecurityError(
                    f"Downloaded .db SHA-256 mismatch (expected {pinned_sha[:16]}..., got {actual_sha[:16]}...)"
                )
            stem = Path(urllib.parse.urlsplit(final_url).path).stem or "remote-pack"
            local_art = _write_isolated_temp_bytes(temp_dir, "pack.db", art_bytes)
            if not allow_raw_db:
                _assert_is_knowledge_pack_sqlite(local_art)
            bare_access = _read_sqlite_pack_access_mode(local_art)
            return {
                "source_mode": "remote_db_pinned",
                "source_url": final_url,
                "artifact_url": final_url,
                "manifest": None,
                "access_mode": bare_access,
                "artifact_format": "sqlite",
                "artifact_path": local_art,
                "artifact_sha256": actual_sha,
                "artifact_size_bytes": len(art_bytes),
                "default_pack_name": _normalize_source_pack(stem, fallback="remote-pack"),
                "source_namespace": "default",
            }

        art_bytes, final_url = _fetch(target_url, min(MAX_REMOTE_PACK_BYTES, MAX_MERGE_DB_BYTES))
        actual_sha = hashlib.sha256(art_bytes).hexdigest()
        if pinned_sha and actual_sha != pinned_sha:
            raise PackSecurityError(
                f"Downloaded JSON bundle SHA-256 mismatch (expected {pinned_sha[:16]}..., got {actual_sha[:16]}...)"
            )
        try:
            b_obj = json.loads(art_bytes.decode("utf-8"))
        except Exception as exc:
            raise PackSecurityError(f"Invalid JSON in remote bundle: {type(exc).__name__}") from None
        b_info = verify_bundle_integrity(b_obj)
        stem = Path(urllib.parse.urlsplit(final_url).path).stem or "remote-pack"
        local_art = _write_isolated_temp_bytes(temp_dir, "pack.bundle.json", art_bytes)
        return {
            "source_mode": "remote_json_bundle",
            "source_url": final_url,
            "artifact_url": final_url,
            "manifest": None,
            "artifact_format": "json_bundle",
            "artifact_path": local_art,
            "artifact_sha256": actual_sha,
            "artifact_size_bytes": len(art_bytes),
            "default_pack_name": _normalize_source_pack(stem, fallback="remote-pack"),
            "source_namespace": b_info["namespace"],
        }

    # Local filesystem path: always single-fd read/copy into isolated temp_dir (eliminates TOCTOU & unverified -wal sidecars)
    local_p = _validate_safe_file_path(source, label="pack_source")
    if local_p.is_dir():
        manifest_file = _validate_safe_file_path(local_p / "manifest.json", label="manifest_path")
        if not manifest_file.is_file():
            raise FileNotFoundError(f"Pack directory missing regular manifest.json: {manifest_file}")
        local_p = manifest_file

    if not local_p.is_file():
        raise FileNotFoundError(f"Knowledge pack source not found: {local_p}")

    low_name = local_p.name.lower()
    if low_name == "manifest.json":
        raw_m_bytes = _read_regular_file_bounded(local_p, max_bytes=MAX_MANIFEST_BYTES, label="manifest.json")
        try:
            manifest_obj = json.loads(raw_m_bytes.decode("utf-8"))
        except Exception as exc:
            raise PackSecurityError(f"Invalid JSON in manifest.json: {type(exc).__name__}") from None
        manifest = validate_pack_manifest(manifest_obj)
        art = manifest["artifact"]
        art_enc = bool(art.get("encrypted", False))
        if pinned_sha and art["sha256"] != pinned_sha:
            raise PackSecurityError(
                f"Manifest artifact.sha256 ({art['sha256'][:16]}...) does not match pinned --sha256 ({pinned_sha[:16]}...)"
            )
        art_path = _validate_safe_file_path(local_p.parent / art["filename"], label="pack_artifact")
        if not art_path.is_file():
            raise FileNotFoundError(f"Manifest artifact file not found: {art_path}")
        isolated_art = temp_dir / art["filename"]
        actual_sha, art_size = _copy_regular_file_to_temp_with_sha256(
            art_path, isolated_art, max_bytes=MAX_MERGE_DB_BYTES, label="pack_artifact"
        )
        if art_size != art["size_bytes"]:
            raise PackSecurityError(
                f"Local artifact size mismatch (expected {art['size_bytes']} B, got {art_size} B)"
            )
        if actual_sha != art["sha256"]:
            raise PackSecurityError(
                f"Local artifact SHA-256 mismatch (expected {art['sha256'][:16]}..., got {actual_sha[:16]}...)"
            )
        if art["format"] == "json_bundle" and not art_enc:
            verify_bundle_integrity(json.loads(isolated_art.read_text(encoding="utf-8")))
        return {
            "source_mode": "local_manifest",
            "source_path": str(local_p.resolve()),
            "manifest": manifest,
            "artifact_format": art["format"],
            "artifact_path": isolated_art,
            "artifact_sha256": actual_sha,
            "artifact_size_bytes": art_size,
            "default_pack_name": manifest["pack_name"],
            "source_namespace": manifest["namespace"],
        }

    if low_name.endswith((".db", ".sqlite", ".sqlite3")):
        isolated_art = temp_dir / "pack.db"
        actual_sha, art_size = _copy_regular_file_to_temp_with_sha256(
            local_p, isolated_art, max_bytes=MAX_MERGE_DB_BYTES, label="local_db"
        )
        if pinned_sha and actual_sha != pinned_sha:
            raise PackSecurityError(
                f"Local .db SHA-256 mismatch (expected {pinned_sha[:16]}..., got {actual_sha[:16]}...)"
            )
        if not allow_raw_db:
            _assert_is_knowledge_pack_sqlite(isolated_art)
        bare_access = _read_sqlite_pack_access_mode(isolated_art)
        return {
            "source_mode": "local_db",
            "source_path": str(local_p.resolve()),
            "manifest": None,
            "access_mode": bare_access,
            "artifact_format": "sqlite",
            "artifact_path": isolated_art,
            "artifact_sha256": actual_sha,
            "artifact_size_bytes": art_size,
            "default_pack_name": _normalize_source_pack(local_p.stem, fallback="local-pack"),
            "source_namespace": "default",
        }

    if low_name.endswith(".json"):
        isolated_art = temp_dir / "pack.bundle.json"
        actual_sha, art_size = _copy_regular_file_to_temp_with_sha256(
            local_p, isolated_art, max_bytes=MAX_MERGE_DB_BYTES, label="local_json_bundle"
        )
        if pinned_sha and actual_sha != pinned_sha:
            raise PackSecurityError(
                f"Local JSON bundle SHA-256 mismatch (expected {pinned_sha[:16]}..., got {actual_sha[:16]}...)"
            )
        b_info = verify_bundle_integrity(json.loads(isolated_art.read_text(encoding="utf-8")))
        return {
            "source_mode": "local_json_bundle",
            "source_path": str(local_p.resolve()),
            "manifest": None,
            "artifact_format": "json_bundle",
            "artifact_path": isolated_art,
            "artifact_sha256": actual_sha,
            "artifact_size_bytes": art_size,
            "default_pack_name": _normalize_source_pack(local_p.stem, fallback="local-pack"),
            "source_namespace": b_info["namespace"],
        }

    raise PackSecurityError(f"Unsupported knowledge pack file: {local_p.name}")


def verify_knowledge_pack(
    source: str,
    *,
    expected_sha256: str = "",
    ca_bundle: str = "",
    key_file: Optional[str | os.PathLike[str]] = None,
    key_material: Optional[str] = None,
    allow_raw_db: bool = False,
    fetch_bytes_fn: Optional[Callable[[str, int], Tuple[bytes, str]]] = None,
) -> Dict[str, Any]:
    """Cryptographically verify a local or remote knowledge pack and preview its contents without writing."""
    with tempfile.TemporaryDirectory(prefix="mories_pack_verify_") as td:
        try:
            os.chmod(td, 0o700)
        except OSError:
            pass
        tmp_dir = Path(td)
        resolved = _resolve_pack_artifact_to_temp(
            source,
            tmp_dir,
            expected_sha256=expected_sha256,
            ca_bundle=ca_bundle,
            allow_raw_db=allow_raw_db,
            fetch_bytes_fn=fetch_bytes_fn,
        )
        resolved = _decrypt_resolved_artifact_if_needed(
            resolved,
            tmp_dir,
            key_file=key_file,
            key_material=key_material,
            allow_prompt=False,
            require_decrypt=False,
        )
        if resolved.get("encrypted") and not resolved.get("decrypted_verified"):
            m_stats = (resolved.get("manifest") or {}).get("stats") or {}
            return {
                "ok": True,
                "verified": True,
                "encrypted": True,
                "decrypted_verified": False,
                "access_mode": resolved.get("access_mode", "read_write"),
                "source_mode": resolved["source_mode"],
                "source_url": resolved.get("source_url"),
                "artifact_format": resolved["artifact_format"],
                "artifact_sha256": resolved["artifact_sha256"],
                "artifact_size_bytes": resolved["artifact_size_bytes"],
                "pack_name": resolved["default_pack_name"],
                "source_namespace": resolved["source_namespace"],
                "manifest": resolved["manifest"],
                "planned_items": int(m_stats.get("items_count") or 0),
                "planned_relations": int(m_stats.get("relations_count") or 0),
                "planned_working_states": int(m_stats.get("working_states_count") or 0),
            }

        probe_db = tmp_dir / "_probe_target.db"
        probe_store = MoriesPersonalLiteEngine(db_path=probe_db, crypto_enabled=False, local_ml_mode="off")
        try:
            if resolved["artifact_format"] == "sqlite":
                plan = merge_lite_db(
                    probe_store,
                    resolved["artifact_path"],
                    source_namespace=resolved["source_namespace"],
                    source_pack=resolved["default_pack_name"],
                    dry_run=True,
                )
            else:
                plan = import_bundle_into_lite(
                    probe_store,
                    resolved["artifact_path"],
                    source_pack=resolved["default_pack_name"],
                    dry_run=True,
                )
        finally:
            probe_store.close()

        return {
            "ok": True,
            "verified": True,
            "encrypted": bool(resolved.get("encrypted", False)),
            "decrypted_verified": bool(resolved.get("decrypted_verified", True)),
            "access_mode": resolved.get("access_mode", "read_write"),
            "source_mode": resolved["source_mode"],
            "source_url": resolved.get("source_url"),
            "artifact_format": resolved["artifact_format"],
            "artifact_sha256": resolved["artifact_sha256"],
            "artifact_size_bytes": resolved["artifact_size_bytes"],
            "pack_name": resolved["default_pack_name"],
            "source_namespace": resolved["source_namespace"],
            "manifest": resolved["manifest"],
            "planned_items": int(plan.get("planned_items") or 0),
            "planned_relations": int(plan.get("planned_relations") or 0),
            "planned_working_states": int(plan.get("planned_working_states") or 0),
        }


def install_knowledge_pack(
    target_store: Any,
    source: str,
    *,
    pack_name: Optional[str] = None,
    target_namespace: Optional[str] = None,
    expected_sha256: str = "",
    include_working_states: bool = True,
    run_audit: bool = True,
    dry_run: bool = False,
    ca_bundle: str = "",
    key_file: Optional[str | os.PathLike[str]] = None,
    key_material: Optional[str] = None,
    allow_prompt: bool = False,
    allow_raw_db: bool = False,
    allow_merge_read_only: bool = False,
    target_is_isolated_pack_project: bool = False,
    fetch_bytes_fn: Optional[Callable[[str, int], Tuple[bytes, str]]] = None,
) -> Dict[str, Any]:
    """Verify and idempotently install a local or remote HTTPS/GitHub knowledge pack into `target_store`."""
    if not dry_run and getattr(target_store, "read_only", False):
        raise PackSecurityError(
            "Target store is read-only; refuse installing into a read-only DB "
            "(install into a new isolated project via `--as-project <slug>` or unlock the target project first)"
        )
    with tempfile.TemporaryDirectory(prefix="mories_pack_install_") as td:
        try:
            os.chmod(td, 0o700)
        except OSError:
            pass
        tmp_dir = Path(td)
        resolved = _resolve_pack_artifact_to_temp(
            source,
            tmp_dir,
            expected_sha256=expected_sha256,
            ca_bundle=ca_bundle,
            allow_raw_db=allow_raw_db,
            fetch_bytes_fn=fetch_bytes_fn,
        )
        access_mode = str(
            (resolved.get("manifest") or {}).get("access_mode")
            or resolved.get("access_mode")
            or "read_write"
        )
        if access_mode == "read_only" and not target_is_isolated_pack_project and not allow_merge_read_only:
            pname_hint = resolved["default_pack_name"]
            raise PackSecurityError(
                f"Pack {pname_hint!r} has access_mode='read_only'. "
                "Omit --project to auto-install as an isolated read-only project DB, "
                "use `--as-project <slug>`, or pass `--allow-merge` to copy its records into a writable DB."
            )
        resolved = _decrypt_resolved_artifact_if_needed(
            resolved,
            tmp_dir,
            key_file=key_file,
            key_material=key_material,
            allow_prompt=allow_prompt,
            require_decrypt=True,
        )
        eff_pack = _normalize_source_pack(pack_name, fallback=resolved["default_pack_name"])
        assert eff_pack is not None
        src_ns = resolved["source_namespace"]
        tgt_ns = _validate_namespace(target_namespace or src_ns)

        if resolved["artifact_format"] == "sqlite":
            result = merge_lite_db(
                target_store,
                resolved["artifact_path"],
                source_namespace=src_ns,
                target_namespace=tgt_ns,
                source_pack=eff_pack,
                include_working_states=include_working_states,
                run_audit=run_audit,
                dry_run=dry_run,
            )
        else:
            result = import_bundle_into_lite(
                target_store,
                resolved["artifact_path"],
                namespace=tgt_ns,
                source_pack=eff_pack,
                include_working_states=include_working_states,
                run_audit=run_audit,
                dry_run=dry_run,
            )

        if not dry_run:
            # Record initial revision entry in `pack_history:<eff_pack>` (before locking read_only)
            m_ver = str((resolved.get("manifest") or {}).get("version") or "0.0.0")
            _append_pack_history_entry(
                target_store,
                pack_name=eff_pack,
                version=m_ver,
                artifact_sha256=str(resolved["artifact_sha256"]),
                action="install",
                access_mode=access_mode,
                namespace=tgt_ns,
                counts={
                    "added": int(result.get("items_imported", 0)),
                    "modified": 0,
                    "revoked": 0,
                    "unchanged": int(result.get("items_replayed", 0)),
                },
                backup_path="",
            )

        locked_read_only = False
        if target_is_isolated_pack_project and not dry_run:
            # Mark isolated installed pack DB metadata & enforce read_only if requested by pack
            try:
                conn = target_store._require_conn()
                with target_store._lock:
                    with target_store._write_tx(conn, allow_read_only=True):
                        conn.execute(
                            "INSERT INTO lite_meta(k, v) VALUES ('pack_kind', 'knowledge_pack') "
                            "ON CONFLICT(k) DO UPDATE SET v = excluded.v"
                        )
                        conn.execute(
                            "INSERT INTO lite_meta(k, v) VALUES ('pack_access_mode', ?) "
                            "ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                            (access_mode,),
                        )
                if access_mode == "read_only":
                    target_store.set_read_only(True)
                    locked_read_only = True
            except Exception as exc:
                raise PackSecurityError(f"Failed applying pack access_mode to isolated project DB: {exc}") from None

        out = dict(result)
        out["pack_source_mode"] = resolved["source_mode"]
        out["pack_source_url"] = resolved.get("source_url")
        out["artifact_format"] = resolved["artifact_format"]
        out["artifact_sha256"] = resolved["artifact_sha256"]
        out["artifact_size_bytes"] = resolved["artifact_size_bytes"]
        out["encrypted"] = bool(resolved.get("encrypted", False))
        out["access_mode"] = access_mode
        out["read_only_applied"] = locked_read_only
        out["manifest"] = resolved["manifest"]
        return out


MAX_PACK_HISTORY_ENTRIES = 50
DEFAULT_MAX_PACK_BACKUPS = 5


def _read_pack_history_list(store: Any, pack_name: str) -> List[Dict[str, Any]]:
    conn = store._require_conn()
    with store._lock:
        row = conn.execute(
            "SELECT v FROM lite_meta WHERE k = ?",
            (f"pack_history:{pack_name}",),
        ).fetchone()
    if row is None:
        return []
    try:
        arr = json.loads(str(row["v"]))
        return [dict(x) for x in arr if isinstance(x, dict)] if isinstance(arr, list) else []
    except json.JSONDecodeError:
        return []


def _append_pack_history_entry(
    store: Any,
    *,
    pack_name: str,
    version: str,
    artifact_sha256: str,
    action: str,
    access_mode: str,
    namespace: str,
    counts: Mapping[str, int],
    backup_path: str = "",
) -> Dict[str, Any]:
    hist = _read_pack_history_list(store, pack_name)
    next_rev = (max((int(h.get("revision") or 0) for h in hist), default=0)) + 1
    entry: Dict[str, Any] = {
        "revision": next_rev,
        "pack_name": pack_name,
        "version": str(version or "0.0.0")[:64],
        "artifact_sha256": str(artifact_sha256 or ""),
        "installed_at": _now_utc_iso(),
        "action": str(action or "install"),
        "access_mode": str(access_mode or "read_write"),
        "namespace": str(namespace or "default"),
        "counts": {k: int(v) for k, v in counts.items()},
    }
    if backup_path:
        entry["backup_filename"] = Path(str(backup_path)).name
    hist.append(entry)
    if len(hist) > MAX_PACK_HISTORY_ENTRIES:
        hist = hist[-MAX_PACK_HISTORY_ENTRIES:]
    raw = json.dumps(hist, ensure_ascii=False, separators=(",", ":"))
    conn = store._require_conn()
    with store._lock:
        with store._write_tx(conn, allow_read_only=True):
            conn.execute(
                "INSERT INTO lite_meta(k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                (f"pack_history:{pack_name}", raw),
            )
    return entry


def _create_rollback_backup(
    target_store: Any,
    *,
    backup_dir: Path,
    prev_version: str = "prev",
    max_backups: int = DEFAULT_MAX_PACK_BACKUPS,
) -> Path:
    """Create a WAL-consistent single-file SQLite online backup (`0o600`) from `target_store` and prune old copies."""
    from .projects import _reject_symlinks_in_path

    db_path = Path(target_store.db_path)
    if not db_path.is_file() or db_path.is_symlink():
        raise PackSecurityError(f"Cannot back up non-regular DB path: {db_path}")
    _reject_symlinks_in_path(backup_dir, label="backup_dir")
    backup_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    try:
        os.chmod(backup_dir, 0o700)
    except OSError:
        pass
    safe_ver = re.sub(r"[^A-Za-z0-9._-]+", "_", str(prev_version or "prev").strip())[:32].strip("._") or "prev"
    ts_tag = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    target = backup_dir / f"{ts_tag}_v{safe_ver}.db"
    suffix_idx = 1
    while target.exists():
        target = backup_dir / f"{ts_tag}_v{safe_ver}_{suffix_idx}.db"
        suffix_idx += 1
    _reject_symlinks_in_path(target, label="backup_target")

    fd, tmp_name = tempfile.mkstemp(prefix=".pack_bak_", suffix=".tmp", dir=str(backup_dir))
    os.close(fd)
    try:
        os.chmod(tmp_name, 0o600)
    except OSError:
        pass

    src_conn = target_store._require_conn()
    dst_conn = sqlite3.connect(tmp_name, timeout=5.0)
    try:
        with target_store._lock:
            src_conn.backup(dst_conn)
        dst_conn.commit()
    except Exception:
        dst_conn.close()
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    else:
        dst_conn.close()
    _reject_symlinks_in_path(target, label="backup_target")
    os.replace(tmp_name, target)
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass

    # Prune oldest backups beyond `max_backups`
    keep = max(1, min(int(max_backups), 50))
    existing = sorted(
        (p for p in backup_dir.glob("*.db") if p.is_file() and not p.is_symlink()),
        key=lambda p: (p.stat().st_mtime_ns, p.name),
    )
    if len(existing) > keep:
        for old_p in existing[: len(existing) - keep]:
            try:
                old_p.unlink()
            except OSError:
                pass
    return target


def _extract_pack_records_readonly(
    artifact_path: Path,
    *,
    artifact_format: str,
    source_namespace: str,
    include_working_states: bool,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Read `(items, relations, working_states)` strictly read-only from a verified temp pack artifact."""
    if artifact_format == "json_bundle":
        bundle = json.loads(artifact_path.read_text(encoding="utf-8"))
        verify_bundle_integrity(bundle)
        raw_items = [
            dict(it)
            for it in (bundle.get("items") or [])
            if str(it.get("state") or "active") == "active"
            and str(it.get("visibility") or "shared_local") == "shared_local"
        ]
        raw_rels = [dict(r) for r in (bundle.get("relations") or [])]
        raw_ws = [dict(w) for w in (bundle.get("working_states") or [])] if include_working_states else []
        return raw_items, raw_rels, raw_ws

    quoted = urllib.parse.quote(str(artifact_path.resolve()), safe="/:")
    conn = sqlite3.connect(f"file:{quoted}?mode=ro", uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA query_only = ON")
        conn.execute("PRAGMA trusted_schema = OFF")
        tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "lite_items" not in tables:
            raise PackSecurityError("Pack SQLite artifact missing lite_items table")
        item_rows = conn.execute(
            """
            SELECT item_id, memory_kind, content, valid_time, metadata_json, created_at
            FROM lite_items
            WHERE namespace = ? AND state = 'active' AND visibility = 'shared_local'
            ORDER BY created_at ASC, item_id ASC
            """,
            (source_namespace,),
        ).fetchall()
        items: List[Dict[str, Any]] = []
        active_ids: set[str] = set()
        for r in item_rows:
            content = str(r["content"] or "").strip()
            if not content or content.startswith(_ENC_PREFIX):
                continue
            raw_meta_s = str(r["metadata_json"] or "{}")
            if raw_meta_s.startswith(_ENC_PREFIX):
                raise PackSecurityError("Refusing encrypted metadata ciphertext inside plaintext pack artifact")
            try:
                meta = json.loads(raw_meta_s)
                if not isinstance(meta, dict):
                    meta = {}
            except json.JSONDecodeError:
                meta = {}
            iid = str(r["item_id"])
            active_ids.add(iid)
            items.append({
                "item_id": iid,
                "memory_kind": str(r["memory_kind"] or "fact"),
                "content": content,
                "valid_time": str(r["valid_time"] or ""),
                "created_at": str(r["created_at"] or ""),
                "metadata": meta,
            })

        rels: List[Dict[str, Any]] = []
        if "lite_relations" in tables:
            for r in conn.execute(
                """
                SELECT rel_type, source_id, target_id, reason
                FROM lite_relations
                WHERE namespace = ? AND state = 'active'
                ORDER BY created_at ASC, rel_id ASC
                """,
                (source_namespace,),
            ).fetchall():
                if str(r["source_id"]) in active_ids and str(r["target_id"]) in active_ids:
                    rels.append({
                        "rel_type": str(r["rel_type"]),
                        "source_id": str(r["source_id"]),
                        "target_id": str(r["target_id"]),
                        "reason": r["reason"],
                    })

        ws_list: List[Dict[str, Any]] = []
        if include_working_states and "lite_working_state" in tables:
            for r in conn.execute(
                """
                SELECT topic, summary_markdown, working_state_json, evidence_ids_json
                FROM lite_working_state
                WHERE namespace = ?
                ORDER BY updated_at DESC
                """,
                (source_namespace,),
            ).fetchall():
                try:
                    ws_obj = json.loads(str(r["working_state_json"])) if r["working_state_json"] else None
                except json.JSONDecodeError:
                    ws_obj = None
                try:
                    eids = json.loads(str(r["evidence_ids_json"] or "[]"))
                except json.JSONDecodeError:
                    eids = []
                ws_list.append({
                    "topic": str(r["topic"] or ""),
                    "summary_markdown": str(r["summary_markdown"] or ""),
                    "working_state": ws_obj,
                    "evidence_ids": eids if isinstance(eids, list) else [],
                })
        return items, rels, ws_list
    finally:
        conn.close()


def upgrade_knowledge_pack(
    target_store: Any,
    source: str,
    *,
    pack_name: Optional[str] = None,
    target_namespace: Optional[str] = None,
    expected_sha256: str = "",
    include_working_states: bool = True,
    run_audit: bool = True,
    dry_run: bool = False,
    force: bool = False,
    ca_bundle: str = "",
    key_file: Optional[str | os.PathLike[str]] = None,
    key_material: Optional[str] = None,
    allow_prompt: bool = False,
    allow_raw_db: bool = False,
    allow_merge_read_only: bool = False,
    target_is_isolated_pack_project: bool = False,
    target_is_personal: bool = False,
    backup_dir: Optional[str | os.PathLike[str]] = None,
    max_backups: int = DEFAULT_MAX_PACK_BACKUPS,
    fetch_bytes_fn: Optional[Callable[[str, int], Tuple[bytes, str]]] = None,
) -> Dict[str, Any]:
    """Bi-temporally upgrade an installed knowledge pack in-place inside `target_store`.

    - Unchanged clauses stay untouched (0 DB writes).
    - Modified clauses link `new --SUPERSEDES--> old` (strictly linear O(N), `v1->v2->v1` rollback safe).
    - Abolished clauses are revoked (`revoke_item`, hidden from current recall yet preserved for `as_of`).
    - Automatically snapshots the pre-upgrade DB via SQLite online backup into `backup_dir` (pruned to `max_backups`)
      and records revision history in `lite_meta["pack_history:<pack_name>"]`.
    - Safely unlocks and restores `read_only` in `finally:` for read-only reference pack DBs.
    """
    from collections import deque

    with tempfile.TemporaryDirectory(prefix="mories_pack_upgrade_") as td:
        try:
            os.chmod(td, 0o700)
        except OSError:
            pass
        tmp_dir = Path(td)
        resolved = _resolve_pack_artifact_to_temp(
            source,
            tmp_dir,
            expected_sha256=expected_sha256,
            ca_bundle=ca_bundle,
            allow_raw_db=allow_raw_db,
            fetch_bytes_fn=fetch_bytes_fn,
        )
        access_mode = str(
            (resolved.get("manifest") or {}).get("access_mode")
            or resolved.get("access_mode")
            or "read_write"
        )
        was_read_only = bool(getattr(target_store, "read_only", False))
        # Fail-closed guard: upgrading a read_only pack into a writable DB requires --allow-merge
        if (
            not was_read_only
            and access_mode == "read_only"
            and not target_is_isolated_pack_project
            and not allow_merge_read_only
        ):
            raise PackSecurityError(
                f"Pack {resolved['default_pack_name']!r} has access_mode='read_only'. "
                "Omit --project to upgrade its isolated read-only project DB, or pass `--allow-merge` "
                "to upgrade its records inside a writable DB without locking the target DB."
            )
        resolved = _decrypt_resolved_artifact_if_needed(
            resolved,
            tmp_dir,
            key_file=key_file,
            key_material=key_material,
            allow_prompt=allow_prompt,
            require_decrypt=True,
        )
        eff_pack = _normalize_source_pack(pack_name, fallback=resolved["default_pack_name"])
        assert eff_pack is not None
        src_ns = resolved["source_namespace"]
        tgt_ns = _validate_namespace(target_namespace or src_ns)
        new_sha = str(resolved["artifact_sha256"])
        new_ver = str((resolved.get("manifest") or {}).get("version") or "0.0.0")

        hist = _read_pack_history_list(target_store, eff_pack)
        prev_entry = hist[-1] if hist else None
        prev_ver = str(prev_entry.get("version") or "prev") if prev_entry else "initial"
        next_rev = (max((int(h.get("revision") or 0) for h in hist), default=0)) + 1

        if not force and prev_entry and str(prev_entry.get("artifact_sha256") or "") == new_sha:
            return {
                "ok": True,
                "already_up_to_date": True,
                "dry_run": bool(dry_run),
                "pack_name": eff_pack,
                "version": new_ver,
                "revision": int(prev_entry.get("revision") or 1),
                "artifact_sha256": new_sha,
                "added": 0,
                "modified": 0,
                "revoked": 0,
                "unchanged": 0,
                "backup_path": "",
            }

        incoming_items, incoming_rels, incoming_ws = _extract_pack_records_readonly(
            resolved["artifact_path"],
            artifact_format=resolved["artifact_format"],
            source_namespace=src_ns,
            include_working_states=include_working_states,
        )

        # Fetch existing active non-superseded items belonging ONLY to `eff_pack`
        conn = target_store._require_conn()
        with target_store._lock:
            sup_targets = {
                str(r["target_id"])
                for r in conn.execute(
                    """
                    SELECT r.target_id
                    FROM lite_relations r
                    JOIN lite_items s ON s.item_id = r.source_id
                    WHERE r.namespace = ? AND r.rel_type = 'SUPERSEDES' AND r.state = 'active'
                      AND s.namespace = ? AND s.state = 'active'
                    """,
                    (tgt_ns, tgt_ns),
                ).fetchall()
            }
            visible_all = target_store._fetch_visible_items_locked(
                conn, tgt_ns, viewer_agent_id=None, include_all_visibilities=False
            )
        old_pack_items: List[Dict[str, Any]] = []
        for it in visible_all:
            iid = str(it.get("item_id") or "")
            if not iid or iid in sup_targets:
                continue
            meta = it.get("metadata") if isinstance(it.get("metadata"), Mapping) else {}
            if str(meta.get("source_pack") or "").strip() != eff_pack:
                continue
            old_pack_items.append({
                "item_id": iid,
                "content_sha256": _sha256_text(str(it.get("content") or "").strip()),
                "orig_id": str(meta.get("imported_from_lite_item_id") or meta.get("imported_from_item_id") or "").strip(),
                "source_file": str(meta.get("source_file") or "").strip(),
                "heading": str(meta.get("heading") or "").strip().lower(),
            })

        # Fail-closed guard: refuse using --upgrade to inject an unrelated pack into an existing read_only DB
        if was_read_only and not hist and not old_pack_items and not force:
            raise PackSecurityError(
                f"Target DB is read-only and does not contain pack {eff_pack!r}; "
                "refusing to inject an unrelated pack via --upgrade (pass --force only if intentionally replacing)"
            )

        # Tier 1: exact content match (unchanged clauses stay untouched -> 0 DB writes!)
        old_by_sha: Dict[str, deque[Dict[str, Any]]] = {}
        for oi in old_pack_items:
            old_by_sha.setdefault(oi["content_sha256"], deque()).append(oi)

        id_map: Dict[str, str] = {}
        kept_old_ids: set[str] = set()
        unmatched_incoming: List[Tuple[Dict[str, Any], str]] = []
        unchanged_cnt = 0

        for inc in incoming_items:
            orig_id = str(inc.get("item_id") or "").strip()
            content = str(inc.get("content") or "").strip()[:MAX_CONTENT_CHARS]
            if not orig_id or not content:
                continue
            csha = _sha256_text(content)
            q = old_by_sha.get(csha)
            if q:
                matched = q.popleft()
                kept_old_ids.add(matched["item_id"])
                id_map[orig_id] = matched["item_id"]
                unchanged_cnt += 1
            else:
                unmatched_incoming.append((inc, csha))

        unmatched_old = [oi for oi in old_pack_items if oi["item_id"] not in kept_old_ids]

        # Tier 2: match modified clauses (Pass A: orig_id, Pass B: (source_file, heading), Pass C: source_file)
        inc_supersedes_map: Dict[int, List[str]] = {}
        claimed_old_ids: set[str] = set()
        claimed_inc_pos: set[int] = set()

        def _inc_meta(idx: int) -> Tuple[str, str, str]:
            it_d = unmatched_incoming[idx][0]
            m = it_d.get("metadata") if isinstance(it_d.get("metadata"), Mapping) else {}
            return (
                str(it_d.get("item_id") or "").strip(),
                str(m.get("source_file") or "").strip(),
                str(m.get("heading") or "").strip().lower(),
            )

        # Pass A: exact imported_from_item_id match
        for oi in unmatched_old:
            if not oi["orig_id"]:
                continue
            for idx in range(len(unmatched_incoming)):
                if idx in claimed_inc_pos:
                    continue
                inc_oid, _sf, _hd = _inc_meta(idx)
                if inc_oid == oi["orig_id"]:
                    inc_supersedes_map.setdefault(idx, []).append(oi["item_id"])
                    claimed_old_ids.add(oi["item_id"])
                    claimed_inc_pos.add(idx)
                    break

        # Pass B: exact (source_file, heading) match
        for oi in unmatched_old:
            if oi["item_id"] in claimed_old_ids or not oi["source_file"]:
                continue
            for idx in range(len(unmatched_incoming)):
                if idx in claimed_inc_pos:
                    continue
                _oid, inc_sf, inc_hd = _inc_meta(idx)
                if inc_sf == oi["source_file"] and inc_hd and inc_hd == oi["heading"]:
                    inc_supersedes_map.setdefault(idx, []).append(oi["item_id"])
                    claimed_old_ids.add(oi["item_id"])
                    claimed_inc_pos.add(idx)
                    break

        # Pass C: same source_file fallback (handles shrunk/rewritten sections strictly O(N))
        for oi in unmatched_old:
            if oi["item_id"] in claimed_old_ids or not oi["source_file"]:
                continue
            for idx in range(len(unmatched_incoming)):
                _oid, inc_sf, _hd = _inc_meta(idx)
                if inc_sf == oi["source_file"]:
                    inc_supersedes_map.setdefault(idx, []).append(oi["item_id"])
                    claimed_old_ids.add(oi["item_id"])
                    break

        # Tier 3: abolished clauses (no match in incoming pack -> revoke)
        revoke_old_ids = [oi["item_id"] for oi in unmatched_old if oi["item_id"] not in claimed_old_ids]
        modified_cnt = sum(1 for v in inc_supersedes_map.values() if v)
        added_cnt = len(unmatched_incoming) - modified_cnt

        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "already_up_to_date": False,
                "pack_name": eff_pack,
                "previous_version": prev_ver,
                "version": new_ver,
                "planned_revision": next_rev,
                "artifact_sha256": new_sha,
                "access_mode": access_mode,
                "planned_added": added_cnt,
                "planned_modified": modified_cnt,
                "planned_superseded": len(claimed_old_ids),
                "planned_revoked": len(revoke_old_ids),
                "planned_unchanged": unchanged_cnt,
            }

        # Live upgrade: 1) Create WAL-consistent SQLite online backup BEFORE mutating target DB
        backup_path_str = ""
        if backup_dir is not None and Path(target_store.db_path).is_file():
            bak_p = _create_rollback_backup(
                target_store,
                backup_dir=Path(backup_dir),
                prev_version=prev_ver,
                max_backups=max_backups,
            )
            backup_path_str = str(bak_p)

        should_lock_after = bool(
            (was_read_only or (target_is_isolated_pack_project and access_mode == "read_only"))
            and not target_is_personal
        )
        if was_read_only:
            target_store.set_read_only(False)

        superseded_linked = 0
        revoked_done = 0
        relations_linked = 0
        ws_restored = 0
        try:
            # 2) Mint new/modified clauses with revision-scoped request_id (v1->v2->v1 rollback safe!)
            for idx, (inc, csha) in enumerate(unmatched_incoming):
                orig_id = str(inc.get("item_id") or "").strip()
                content = str(inc.get("content") or "").strip()[:MAX_CONTENT_CHARS]
                meta = _sanitize_imported_metadata(
                    inc.get("metadata"),
                    orig_id=orig_id,
                    source_pack=eff_pack,
                    source_db_sha256=new_sha,
                    strict_untrusted=True,
                )
                meta["pack_revision"] = next_rev
                meta["pack_version"] = new_ver[:64]
                kind = str(inc.get("memory_kind") or "fact").strip().lower()
                if kind not in ALLOWED_MEMORY_KINDS:
                    kind = "fact"
                req_id = _bounded_import_req_id(f"pack_upg_r{next_rev}", eff_pack, f"{orig_id}:{csha[:12]}")
                res = target_store.remember(
                    content,
                    namespace=tgt_ns,
                    memory_kind=kind,
                    valid_time=_safe_valid_time(inc.get("valid_time")),
                    subject_id=None,
                    agent_id=f"pack:{eff_pack}",
                    session_id=None,
                    conversation_id=None,
                    visibility="shared_local",
                    metadata=meta,
                    request_id=req_id,
                    detect_lineage_hints=False,
                )
                new_iid = str(res["item_id"])
                id_map[orig_id] = new_iid

                for old_id in inc_supersedes_map.get(idx, ()):
                    try:
                        lr = target_store.link_relation(
                            source_id=new_iid,
                            target_id=old_id,
                            rel_type="SUPERSEDES",
                            namespace=tgt_ns,
                            reason=f"pack_upgrade:{eff_pack}:{prev_ver}->{new_ver}",
                        )
                        if not lr.get("already_active"):
                            superseded_linked += 1
                    except PersonalLiteValidationError:
                        continue

            # 3) Revoke abolished clauses (preserves `as_of` historical queries!)
            for old_id in revoke_old_ids:
                r_rev = target_store.revoke_item(
                    old_id,
                    namespace=tgt_ns,
                    reason=f"pack_removed:{eff_pack}:{new_ver}",
                )
                if r_rev.get("ok"):
                    revoked_done += 1

            # 4) Link incoming pack's internal relations
            for rel in incoming_rels:
                src = id_map.get(str(rel.get("source_id") or ""))
                tgt = id_map.get(str(rel.get("target_id") or ""))
                rtype = str(rel.get("rel_type") or "")
                if not src or not tgt or rtype not in ALLOWED_REL_TYPES:
                    continue
                try:
                    clean_reason = _strip_ctrl(str(rel.get("reason") or ""))[:200] or None
                    if clean_reason and _SENSITIVE_VALUE_RE.search(clean_reason):
                        clean_reason = None
                    lr = target_store.link_relation(
                        source_id=src,
                        target_id=tgt,
                        rel_type=rtype,
                        namespace=tgt_ns,
                        reason=clean_reason,
                    )
                    if not lr.get("already_active"):
                        relations_linked += 1
                except Exception:
                    continue

            # 5) Upsert incoming working states
            for ws in incoming_ws:
                raw_topic = _strip_ctrl(str(ws.get("topic") or ""))
                if not raw_topic:
                    continue
                raw_summary = str(ws.get("summary_markdown") or "")
                if raw_summary.startswith(_ENC_PREFIX):
                    continue
                clean_summary = _strip_ctrl(raw_summary)[:4000] or f"Imported topic ({raw_topic[:64]})"
                clean_ws = _sanitize_working_state_payload(ws.get("working_state"))
                raw_eids = ws.get("evidence_ids")
                mapped_eids = [id_map[e] for e in raw_eids if isinstance(e, str) and e in id_map] if isinstance(raw_eids, list) else []
                target_store.memory_index(
                    action="upsert_synthesis",
                    namespace=tgt_ns,
                    topic=f"pack/{eff_pack}/{raw_topic}"[:128],
                    summary_markdown=clean_summary,
                    working_state=clean_ws,
                    evidence_ids=mapped_eids,
                )
                ws_restored += 1

            # 6) Record revision history in `lite_meta` & update pack_access_mode on isolated DBs
            if target_is_isolated_pack_project:
                with target_store._lock:
                    with target_store._write_tx(conn, allow_read_only=True):
                        conn.execute(
                            "INSERT INTO lite_meta(k, v) VALUES ('pack_access_mode', ?) "
                            "ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                            (access_mode,),
                        )
            hist_entry = _append_pack_history_entry(
                target_store,
                pack_name=eff_pack,
                version=new_ver,
                artifact_sha256=new_sha,
                action="upgrade",
                access_mode=access_mode,
                namespace=tgt_ns,
                counts={
                    "added": added_cnt,
                    "modified": modified_cnt,
                    "superseded": superseded_linked,
                    "revoked": revoked_done,
                    "unchanged": unchanged_cnt,
                },
                backup_path=backup_path_str,
            )
            audit_obj = None
            if run_audit and not getattr(target_store, "crypto_enabled", False):
                audit_obj = audit_store_conflicts(target_store, namespace=tgt_ns, auto_link_contradicts=False)
        except Exception as exc:
            if backup_path_str:
                raise PackSecurityError(
                    f"Pack upgrade failed mid-apply ({type(exc).__name__}: {exc}); "
                    f"pre-upgrade rollback backup is preserved at {backup_path_str}"
                ) from exc
            raise
        finally:
            if should_lock_after:
                target_store.set_read_only(True)

        out_u: Dict[str, Any] = {
            "ok": True,
            "dry_run": False,
            "already_up_to_date": False,
            "upgraded": True,
            "pack_name": eff_pack,
            "previous_version": prev_ver,
            "version": new_ver,
            "revision": int(hist_entry["revision"]),
            "artifact_sha256": new_sha,
            "access_mode": access_mode,
            "read_only_applied": should_lock_after,
            "added": added_cnt,
            "modified": modified_cnt,
            "superseded": superseded_linked,
            "revoked": revoked_done,
            "unchanged": unchanged_cnt,
            "relations_linked": relations_linked,
            "working_states_restored": ws_restored,
            "backup_path": backup_path_str,
            "manifest": resolved["manifest"],
        }
        if audit_obj is not None:
            out_u["audit"] = audit_obj
        return out_u


def get_pack_history(
    store: Any,
    *,
    pack_name: Optional[str] = None,
    backup_dir: Optional[str | os.PathLike[str]] = None,
) -> Dict[str, Any]:
    """Return recorded pack install/upgrade revision history from `lite_meta` and optional rollback backup list."""
    conn = store._require_conn()
    histories: Dict[str, List[Dict[str, Any]]] = {}
    with store._lock:
        if pack_name:
            norm_p = _normalize_source_pack(pack_name)
            rows = conn.execute(
                "SELECT k, v FROM lite_meta WHERE k = ?",
                (f"pack_history:{norm_p}",),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT k, v FROM lite_meta WHERE k LIKE 'pack_history:%' ORDER BY k ASC"
            ).fetchall()
    for r in rows:
        pname = str(r["k"])[len("pack_history:"):]
        try:
            arr = json.loads(str(r["v"]))
            if isinstance(arr, list):
                histories[pname] = [dict(x) for x in arr if isinstance(x, dict)]
        except json.JSONDecodeError:
            continue

    backups: List[Dict[str, Any]] = []
    if backup_dir is not None:
        bdir = Path(backup_dir)
        if bdir.is_dir() and not bdir.is_symlink():
            for p in sorted(bdir.glob("*.db"), key=lambda x: x.name, reverse=True):
                if p.is_file() and not p.is_symlink():
                    backups.append({
                        "filename": p.name,
                        "path": str(p),
                        "size_bytes": int(p.stat().st_size),
                    })
    return {
        "ok": True,
        "packs": histories,
        "backups": backups,
    }


def list_installed_packs(
    store: Any,
    *,
    namespace: str = "default",
    allow_plaintext_list: bool = False,
) -> Dict[str, Any]:
    """O(1)-memory streaming summary of installed external knowledge packs (never reads/decrypts item content)."""
    ns = _validate_namespace(namespace)
    crypto_on = bool(getattr(store, "crypto_enabled", False))
    if crypto_on and not allow_plaintext_list:
        raise PackSecurityError(
            "Refusing to list decrypted pack metadata from crypto_enabled=True store "
            "without explicit allow_plaintext_list=True"
        )
    conn = store._require_conn()
    packs: Dict[str, Dict[str, Any]] = {}
    with store._lock:
        if crypto_on:
            cur = conn.execute(
                """
                SELECT item_id, metadata_json FROM lite_items
                WHERE namespace = ? AND state = 'active' AND visibility = 'shared_local'
                """,
                (ns,),
            )
        else:
            cur = conn.execute(
                """
                SELECT item_id, metadata_json FROM lite_items
                WHERE namespace = ? AND state = 'active' AND visibility = 'shared_local'
                  AND metadata_json LIKE '%"source_pack"%'
                """,
                (ns,),
            )
        while True:
            rows = cur.fetchmany(500)
            if not rows:
                break
            for row in rows:
                iid = str(row["item_id"] or "")
                raw_meta_s = str(row["metadata_json"] or "{}")
                if crypto_on and raw_meta_s.startswith(_ENC_PREFIX):
                    try:
                        aad = store._aad_for(ns, iid, "meta")
                        raw_meta_s = store._decrypt_text(conn, raw_meta_s, aad=aad)
                    except Exception as exc:
                        raise PackSecurityError(
                            f"Unable to decrypt pack metadata in encrypted DB: {type(exc).__name__}"
                        ) from None
                try:
                    meta = json.loads(raw_meta_s)
                except Exception:
                    continue
                if not isinstance(meta, Mapping):
                    continue
                pname = str(meta.get("source_pack") or "").strip()
                if not pname:
                    continue
                entry = packs.setdefault(
                    pname,
                    {
                        "pack_name": pname,
                        "tag": f"pack:{pname}",
                        "items_count": 0,
                        "doc_types": {},
                        "artifact_sha256_prefixes": set(),
                    },
                )
                entry["items_count"] += 1
                dt = str(meta.get("doc_type") or "").strip()
                if dt:
                    entry["doc_types"][dt] = int(entry["doc_types"].get(dt, 0)) + 1
                sha = str(meta.get("imported_from_db_sha256") or meta.get("imported_from_bundle_sha256") or "").strip()
                if sha:
                    entry["artifact_sha256_prefixes"].add(sha[:16])

    pack_list = []
    for pname in sorted(packs.keys()):
        e = packs[pname]
        prefixes = sorted(e["artifact_sha256_prefixes"])
        pack_list.append(
            {
                "pack_name": e["pack_name"],
                "tag": e["tag"],
                "items_count": e["items_count"],
                "doc_types": dict(sorted(e["doc_types"].items())),
                "artifact_sha256_prefixes": prefixes,
                "db_sha256_prefixes": prefixes,
            }
        )
    return {
        "ok": True,
        "namespace": ns,
        "packs_count": len(pack_list),
        "packs": pack_list,
    }


__all__ = [
    "ALLOWED_ACCESS_MODES",
    "MAX_MANIFEST_BYTES",
    "MAX_REMOTE_PACK_BYTES",
    "PACK_SCHEMA_VERSION",
    "PackCryptoError",
    "PackSecurityError",
    "create_knowledge_pack",
    "generate_pack_keyfile",
    "get_pack_history",
    "install_knowledge_pack",
    "list_installed_packs",
    "normalize_pack_url",
    "upgrade_knowledge_pack",
    "validate_pack_manifest",
    "validate_remote_https_url",
    "verify_knowledge_pack",
]
