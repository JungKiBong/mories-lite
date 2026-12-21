"""Mories Lite — Zero-Docker Certified Bi-Temporal Memory Engine (SQLite WAL).

Single-process / multi-process local-only SQLite WAL memory System of Record preserving
bi-temporal belief revision, Anti-Pink-Elephant retrieval hygiene, conformal grounding,
and optional AES-256-GCM cryptographic erasure without Docker, Neo4j, PostgreSQL, or Redis.
"""
from __future__ import annotations

from array import array
import base64
from collections import Counter, OrderedDict
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import heapq
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
import urllib.parse
import urllib.request
import uuid
from typing import Any, Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

LITE_ENGINE_VERSION = "0.10.4"
LITE_SCHEMA_VERSION = "mories.personal_lite.v2"

ALLOWED_MEMORY_KINDS: frozenset[str] = frozenset({"fact", "decision", "experience", "synthesis"})
ALLOWED_REL_TYPES: frozenset[str] = frozenset({"SUPERSEDES", "CONTRADICTS", "RELATED_TO"})
ALLOWED_DOC_TYPES: frozenset[str] = frozenset(
    {"paper", "patent", "report", "decision", "knowledge", "history", "log"}
)
ALLOWED_RECALL_MODES: frozenset[str] = frozenset({"standard", "fast_kv"})
ALLOWED_RETRIEVAL_LANES: frozenset[str] = frozenset({"memory", "corpus", "auto", "ephemeral"})
ALLOWED_RERANK_MODES: frozenset[str] = frozenset({"none", "auto", "cross_encoder"})
ALLOWED_C3_MODES: frozenset[str] = frozenset({"off", "prune", "prune_and_hydrate"})
ALLOWED_EPISTEMIC_PHASES: frozenset[str] = frozenset({"exhale_verify", "inhale_explore"})
ALLOWED_VISIBILITIES: frozenset[str] = frozenset({"shared_local", "agent_private", "conversation_private"})
ALLOWED_SESSION_STATUSES: frozenset[str] = frozenset({"active", "closed"})
ALLOWED_LOCAL_ML_MODES: frozenset[str] = frozenset({"off", "auto", "embedded"})

MAX_CONTENT_CHARS = 100_000
MAX_QUERY_CHARS = 8_192
MAX_LIMIT = 64
MAX_DAG_NODES = 200
MAX_WORKING_STATE_BYTES = 2_048
MAX_TOPIC_SUMMARY_CHARS = 16_384
MAX_METADATA_BYTES = 8_192
MAX_HANDOFF_SUMMARY_CHARS = 4_096
MAX_HTTP_RESPONSE_BYTES = 2 * 1024 * 1024

STAGE1_PREFILTER_THRESHOLD = 96
STAGE1_LEXICAL_QUOTA = 36
STAGE1_DENSE_QUOTA = 28
STAGE1_RECENT_WINDOW = 12
STAGE1_TOTAL_CAP = STAGE1_LEXICAL_QUOTA + STAGE1_DENSE_QUOTA + STAGE1_RECENT_WINDOW
ENGINE_CACHE_MAX_ENTRIES = 8
LEX_CACHE_MAX_ENTRIES = 8
LINEAGE_HINT_MIN_OVERLAP = 0.35
LINEAGE_HINT_MIN_SHARED_TOKENS = 2
LINEAGE_HINT_MAX_CANDIDATES = 3
LINEAGE_UNCACHED_SCAN_LIMIT = 500
LINEAGE_POSTING_EXACT_LIMIT = 128
LINEAGE_POSTING_TAIL_LIMIT = 64
LINEAGE_CANDIDATE_CAP = 256

# Aligned strictly with Track-3 namespace SSOT: `default` or isolated `exp/<name>`
_NAMESPACE_RE = re.compile(r"\A(?:default|exp/[A-Za-z0-9._-]{1,64})\Z")
_ID_RE = re.compile(r"\A[A-Za-z0-9_.:-]{1,128}\Z")
_ENC_PREFIX = "ENC_V1:"

_STOPWORDS: frozenset[str] = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "were", "has", "have",
    "had", "not", "but", "use", "uses", "using", "into", "onto", "when", "what", "which",
    "where", "does", "did", "can", "will", "should", "must", "only", "all", "any", "now",
    "is", "to", "of", "in", "on", "at", "by", "an", "as", "or", "be", "it",
    "현재", "기준", "사용", "적용", "완료", "진행", "확인", "대한", "위해", "통해", "에서", "으로",
})


class PersonalLiteError(RuntimeError):
    """Base error for fail-closed Personal Lite operations."""


class PersonalLiteValidationError(ValueError):
    """Validation error for invalid arguments, paths, or contracts."""


class PersonalLiteKeyDestroyedError(PersonalLiteError):
    """Raised fail-closed if a shredded DEK is ever referenced."""


def _now_utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse_iso_utc(raw: Optional[str], *, field_name: str = "timestamp") -> str:
    if raw is None or not str(raw).strip():
        return _now_utc_iso()
    text = str(raw).strip()
    if len(text) > 64 or any(ord(ch) < 32 for ch in text):
        raise PersonalLiteValidationError(f"Invalid {field_name}")
    candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise PersonalLiteValidationError(f"Invalid ISO-8601 {field_name}: {text!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _validate_strict_int(value: Any, *, field_name: str, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < lo or value > hi:
        raise PersonalLiteValidationError(f"{field_name} must be an integer in [{lo}, {hi}]")
    return value


def _validate_namespace(namespace: Optional[str]) -> str:
    ns = "default" if namespace is None else str(namespace).strip()
    if not ns:
        ns = "default"
    if ".." in ns or not _NAMESPACE_RE.fullmatch(ns):
        raise PersonalLiteValidationError(
            f"Invalid namespace {namespace!r}; expected 'default' or 'exp/<name>'"
        )
    return ns


def _validate_id(value: Any, *, field_name: str = "item_id") -> str:
    if not isinstance(value, str):
        raise PersonalLiteValidationError(f"Invalid {field_name}: expected string")
    clean = value.strip()
    if not clean or ".." in clean or not _ID_RE.fullmatch(clean):
        raise PersonalLiteValidationError(f"Invalid {field_name}: {value!r}")
    return clean


def _validate_optional_id(value: Any, *, field_name: str) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, str) and not value.strip():
        return None
    return _validate_id(value, field_name=field_name)


def _validate_memory_kind(kind: Optional[str]) -> str:
    clean = "fact" if kind is None else str(kind).strip().lower()
    if clean not in ALLOWED_MEMORY_KINDS:
        raise PersonalLiteValidationError(
            f"Invalid memory_kind {kind!r}; expected one of {sorted(ALLOWED_MEMORY_KINDS)}"
        )
    return clean


def _validate_rel_type(rel_type: Any) -> str:
    clean = str(rel_type or "").strip().upper()
    if clean not in ALLOWED_REL_TYPES:
        raise PersonalLiteValidationError(
            f"Invalid rel_type {rel_type!r}; expected one of {sorted(ALLOWED_REL_TYPES)}"
        )
    return clean


def _validate_visibility(visibility: Optional[str]) -> str:
    clean = "shared_local" if visibility is None else str(visibility).strip().lower()
    if not clean:
        clean = "shared_local"
    if clean not in ALLOWED_VISIBILITIES:
        raise PersonalLiteValidationError(
            f"Invalid visibility {visibility!r}; expected one of {sorted(ALLOWED_VISIBILITIES)}"
        )
    return clean


def _is_loopback_host(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _validate_loopback_url(
    url: Optional[str], *, allow_non_loopback: bool = False, label: str = "url"
) -> Optional[str]:
    if url is None or not str(url).strip():
        return None
    raw = str(url).strip()
    if any(ord(ch) < 32 or ch in (" ", "\t") for ch in raw):
        raise PersonalLiteValidationError(f"{label} contains illegal whitespace or control characters")
    raw = raw.rstrip("/")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        raise PersonalLiteValidationError(f"{label} must use http or https scheme")
    if parsed.username or parsed.password:
        raise PersonalLiteValidationError(f"{label} must not embed credentials")
    if parsed.query or parsed.fragment:
        raise PersonalLiteValidationError(f"{label} must not contain query parameters or fragments")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise PersonalLiteValidationError(f"{label} missing hostname")
    if not allow_non_loopback and not _is_loopback_host(host):
        raise PersonalLiteValidationError(
            f"{label} host {host!r} rejected (loopback-only by default; set allow_non_loopback=True to override)"
        )
    return raw


_OS_SYSTEM_ROOT_SYMLINKS: frozenset[str] = frozenset({"/var", "/tmp", "/etc"})


def _validate_db_path(raw_path: str | Path) -> Path:
    s = str(raw_path or "").strip()
    if not s or "\x00" in s or s == ":memory:":
        raise PersonalLiteValidationError("db_path must be a concrete filesystem path")
    p = Path(s).expanduser()
    if ".." in p.parts:
        raise PersonalLiteValidationError("db_path must not contain '..' traversal segments")
    if p.is_symlink():
        raise PersonalLiteValidationError("db_path must not be a symlink")
    for anc in p.parents:
        if str(anc) in _OS_SYSTEM_ROOT_SYMLINKS:
            continue
        if anc.is_symlink():
            raise PersonalLiteValidationError(f"db_path ancestor directory must not be a symlink: {anc}")
    for suffix in ("-wal", "-shm"):
        if Path(f"{p}{suffix}").is_symlink():
            raise PersonalLiteValidationError(f"db sidecar {suffix} must not be a symlink")
    resolved = p.resolve()
    if resolved.exists() and resolved.is_dir():
        raise PersonalLiteValidationError("db_path must not be a directory")
    for suffix in ("-wal", "-shm"):
        if Path(f"{resolved}{suffix}").is_symlink():
            raise PersonalLiteValidationError(f"resolved db sidecar {suffix} must not be a symlink")
    return resolved


def _chmod_0600_best_effort(path: Path) -> None:
    try:
        if path.exists() and not path.is_symlink():
            os.chmod(path, 0o600)
    except OSError:
        pass


def _load_kek_from_file(raw_path: str | Path) -> bytes:
    """Safely load a 32-byte AES-256 KEK (raw 32B or base64-encoded 32B) via single-fd O_NOFOLLOW."""
    import stat as _stat

    s = str(raw_path or "").strip()
    if not s or "\x00" in s or any(ord(c) < 32 or ord(c) == 127 for c in s):
        raise PersonalLiteValidationError("MORIES_LITE_KEK_FILE contains invalid path characters")
    p = Path(s).expanduser()
    if ".." in p.parts:
        raise PersonalLiteValidationError("MORIES_LITE_KEK_FILE must not contain '..' traversal segments")
    if p.is_symlink():
        raise PersonalLiteValidationError("MORIES_LITE_KEK_FILE must not be a symlink")
    for anc in p.parents:
        if str(anc) in _OS_SYSTEM_ROOT_SYMLINKS:
            continue
        if anc.is_symlink():
            raise PersonalLiteValidationError(f"MORIES_LITE_KEK_FILE ancestor must not be a symlink: {anc}")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    try:
        fd = os.open(str(p), flags)
    except FileNotFoundError:
        raise PersonalLiteValidationError(f"MORIES_LITE_KEK_FILE not found: {p}") from None
    except OSError as exc:
        raise PersonalLiteValidationError(f"MORIES_LITE_KEK_FILE rejected (symlink or unreadable): {p}") from exc
    try:
        st = os.fstat(fd)
        if not _stat.S_ISREG(st.st_mode):
            raise PersonalLiteValidationError(f"MORIES_LITE_KEK_FILE must be a regular file: {p}")
        if os.name == "posix" and (st.st_mode & 0o077):
            raise PersonalLiteValidationError(
                f"MORIES_LITE_KEK_FILE {p} has overly permissive permissions "
                f"(mode {oct(st.st_mode & 0o777)}; run `chmod 600`)"
            )
        if st.st_size > 256:
            raise PersonalLiteValidationError("MORIES_LITE_KEK_FILE exceeds maximum size (256 bytes)")
        raw = os.read(fd, 257)
    finally:
        os.close(fd)
    if len(raw) > 256:
        raise PersonalLiteValidationError("MORIES_LITE_KEK_FILE exceeds maximum size (256 bytes)")
    if len(raw) == 32:
        return raw
    try:
        txt = raw.decode("ascii", errors="strict").strip()
        decoded = base64.b64decode(txt.encode("ascii"), validate=True)
    except Exception as exc:
        raise PersonalLiteValidationError("MORIES_LITE_KEK_FILE must contain 32 raw bytes or valid base64") from exc
    if len(decoded) != 32:
        raise PersonalLiteValidationError("MORIES_LITE_KEK_FILE must decode to exactly 32 bytes (AES-256)")
    return decoded


def generate_kek_file(out_path: str | Path, *, overwrite: bool = False) -> Dict[str, Any]:
    """Atomically generate a random 32-byte AES-256 KEK stored as base64 in a 0600 non-symlink file."""
    import tempfile as _tempfile

    s = str(out_path or "").strip()
    if not s or "\x00" in s or any(ord(c) < 32 or ord(c) == 127 for c in s):
        raise PersonalLiteValidationError("KEK output path contains invalid characters")
    p = Path(s).expanduser()
    if ".." in p.parts:
        raise PersonalLiteValidationError("KEK output path must not contain '..'")
    if p.is_symlink():
        raise PersonalLiteValidationError("KEK output path must not be a symlink")
    for anc in p.parents:
        if str(anc) in _OS_SYSTEM_ROOT_SYMLINKS:
            continue
        if anc.is_symlink():
            raise PersonalLiteValidationError(f"KEK output ancestor must not be a symlink: {anc}")
    if p.exists() and not overwrite:
        raise PersonalLiteValidationError(f"KEK file already exists: {p} (pass overwrite=True to replace)")
    p.parent.mkdir(parents=True, exist_ok=True)
    key_b64 = (base64.b64encode(secrets.token_bytes(32)).decode("ascii") + "\n").encode("ascii")
    if overwrite:
        # Atomic 0600 temp file + replace eliminates any world-readable overwrite window
        fd, tmp_name = _tempfile.mkstemp(prefix=".mories_kek_", suffix=".tmp", dir=str(p.parent))
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            os.write(fd, key_b64)
            os.fsync(fd)
            os.close(fd)
            fd = -1
            if p.is_symlink():
                raise PersonalLiteValidationError("KEK output path must not be a symlink")
            os.replace(tmp_name, p)
        except Exception:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
    else:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(p), flags, 0o600)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            os.write(fd, key_b64)
            os.fsync(fd)
        finally:
            os.close(fd)
    _chmod_0600_best_effort(p)
    return {
        "ok": True,
        "kek_file": str(p.resolve()),
        "algorithm": "aes-256-gcm-kek",
        "key_bytes": 32,
        "permissions": "0600",
    }


def _validate_working_state_local(value: Any) -> Optional[Dict[str, Any]]:
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise PersonalLiteValidationError("working_state must be a JSON object")
    allowed = {"current_state", "discovered_rules", "blocked_paths", "next_actions"}
    unknown = set(value.keys()) - allowed
    if unknown:
        raise PersonalLiteValidationError(f"Unsupported working_state keys: {sorted(unknown)}")
    out: Dict[str, Any] = {}
    if "current_state" in value and value["current_state"] is not None:
        cs = str(value["current_state"]).strip()
        if any(ord(ch) < 32 and ch not in ("\n", "\t") for ch in cs):
            raise PersonalLiteValidationError("working_state.current_state contains control characters")
        out["current_state"] = cs
    for list_key in ("discovered_rules", "blocked_paths", "next_actions"):
        if list_key in value and value[list_key] is not None:
            raw_list = value[list_key]
            if not isinstance(raw_list, list):
                raise PersonalLiteValidationError(f"working_state.{list_key} must be a list of strings")
            cleaned = [str(item).strip() for item in raw_list if str(item).strip()]
            out[list_key] = cleaned
    encoded = json.dumps(out, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_WORKING_STATE_BYTES:
        raise PersonalLiteValidationError(
            f"working_state exceeds {MAX_WORKING_STATE_BYTES} byte budget ({len(encoded)} bytes)"
        )
    return out


def _topic_key(topic: str) -> str:
    norm = re.sub(r"\s+", " ", str(topic or "").strip().lower())
    if not norm:
        raise PersonalLiteValidationError("topic must be non-empty")
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:32]


def _pack_f32_vector(vec: Sequence[float]) -> bytes:
    arr = array("f", [float(x) for x in vec])
    if len(arr) == 0:
        raise PersonalLiteValidationError("embedding vector must be non-empty")
    for x in arr:
        if not math.isfinite(x):
            raise PersonalLiteValidationError("embedding vector contains non-finite value")
    return arr.tobytes()


def _unpack_f32_vector(blob: bytes) -> array:
    arr = array("f")
    arr.frombytes(blob)
    return arr


def _cosine_scores(query_vec: Sequence[float], doc_vecs: Sequence[bytes]) -> List[float]:
    if not doc_vecs:
        return []
    try:
        import sys as _sys

        np = _sys.modules.get("numpy")
        if np is None:
            if threading.current_thread() is not threading.main_thread():
                # Avoid first-time numpy C-extension import on a worker thread (Windows Py3.13 DLL deadlock)
                raise ImportError("deferring numpy import on worker thread")
            import numpy as np  # type: ignore[import-not-found]

        q = np.asarray(query_vec, dtype=np.float32)
        q_norm = float(np.linalg.norm(q))
        if q_norm <= 0.0 or not math.isfinite(q_norm):
            return [0.0] * len(doc_vecs)
        q = q / q_norm
        dim = q.shape[0]
        mat = np.vstack([np.frombuffer(b, dtype=np.float32) for b in doc_vecs])
        if mat.shape[1] != dim:
            return [0.0] * len(doc_vecs)
        norms = np.linalg.norm(mat, axis=1)
        safe_norms = np.where(norms > 0.0, norms, 1.0)
        sims = (mat @ q) / safe_norms
        sims = np.where(norms > 0.0, sims, 0.0)
        return [float(x) for x in sims.tolist()]
    except Exception:
        q_arr = [float(x) for x in query_vec]
        q_norm = math.sqrt(sum(x * x for x in q_arr))
        if q_norm <= 0.0:
            return [0.0] * len(doc_vecs)
        out: List[float] = []
        for blob in doc_vecs:
            d_arr = _unpack_f32_vector(blob)
            if len(d_arr) != len(q_arr):
                out.append(0.0)
                continue
            d_norm = math.sqrt(sum(x * x for x in d_arr))
            if d_norm <= 0.0:
                out.append(0.0)
                continue
            dot = sum(a * b for a, b in zip(q_arr, d_arr))
            out.append(float(dot / (q_norm * d_norm)))
        return out


_KO_JOSA_SUFFIXES: Tuple[str, ...] = (
    "에서는", "으로는", "부터는", "까지는", "인가요", "입니까", "입니다", "이라는",
    "에서", "으로", "에게", "한테", "까지", "부터", "보다", "처럼", "같이", "인가", "인지", "이란",
    "은", "는", "이", "가", "을", "를", "의", "에", "로", "와", "과", "도", "만", "요",
)
_KO_PRIMARY_1CHAR_JOSA: frozenset[str] = frozenset({
    "은", "는", "이", "가", "을", "를", "의", "에", "로", "와", "과", "도", "만",
})
# State vs Episode canonical priority (all <= 1.0 so final scores remain cleanly in [0, 1])
_CANONICAL_KIND_WEIGHTS: Mapping[str, float] = {
    "decision": 1.00,
    "fact": 0.96,
    "synthesis": 0.93,
    "experience": 0.72,
}
_SUPERSEDED_SOFT_DEMOTION = 0.35


def _strip_ko_josa(tok: str, *, allow_1char_stem: bool = False) -> Optional[str]:
    """Strip one trailing Korean particle/ending when present, returning the stem or None."""
    tlen = len(tok)
    if tlen < 2:
        return None
    for suf in _KO_JOSA_SUFFIXES:
        slen = len(suf)
        if tlen <= slen or not tok.endswith(suf):
            continue
        stem = tok[:-slen]
        if len(stem) >= 2:
            return stem
        if allow_1char_stem and len(stem) == 1 and suf in _KO_PRIMARY_1CHAR_JOSA:
            return stem
    return None


_SENSITIVE_ATTR_KEY_RE = re.compile(
    r"(?:password|passwd|passphrase|pwd|secret|token|api[_ -]?key|private[_ -]?key|credential|"
    r"access[_ -]?key|auth[_ -]?key|authorization|bearer|jwt|cookie|dsn|database[_ -]?url|"
    r"connection[_ -]?string|webhook|ssh[_ -]?key|signing[_ -]?key|encryption[_ -]?key|"
    r"master[_ -]?key|\bpat\b|\bkek\b|\bdek\b|비밀번호|토큰|시크릿|인증키|암호키)",
    re.IGNORECASE,
)
_SENSITIVE_VALUE_RE = re.compile(
    r"(?:"
    r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"
    r"|[a-zA-Z][a-zA-Z0-9+.-]{1,15}://[^/\s:@]{1,64}:[^/\s@]{1,128}@"
    r"|(?<![A-Za-z0-9])sk-(?:live-|test-)?[A-Za-z0-9_-]{16,}"
    r"|(?<![A-Za-z0-9])sk_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{20,}"
    r"|(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,}"
    r"|(?<![A-Za-z0-9])glpat-[A-Za-z0-9_-]{16,}"
    r"|(?<![A-Za-z0-9])hf_[A-Za-z0-9]{20,}"
    r"|(?<![A-Za-z0-9])pypi-[A-Za-z0-9_-]{24,}"
    r"|(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r"|-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END\s+[A-Z0-9 ]*PRIVATE KEY-----|$)"
    r"|(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{20,}"
    r")"
)


def _is_sensitive_attr(key: str, val: str) -> bool:
    return bool(_SENSITIVE_ATTR_KEY_RE.search(key) or _SENSITIVE_VALUE_RE.search(val))


def _extract_searchable_meta_text(meta: Any, *, max_chars: int = 1536) -> str:
    """Flatten searchable R&D metadata (doc_type, tags, identifiers, measurements, tables, formulas, figures, attributes) without altering content."""
    if not isinstance(meta, Mapping) or not meta:
        return ""
    parts: List[str] = []
    dt = meta.get("doc_type")
    if isinstance(dt, str) and dt.strip():
        parts.append(dt.strip())
    tags = meta.get("tags")
    if isinstance(tags, list):
        for t in tags[:24]:
            ts = str(t or "").strip().lstrip("#")
            if ts and not _SENSITIVE_VALUE_RE.search(ts):
                parts.append(ts)
    idents = meta.get("identifiers")
    if isinstance(idents, list):
        for ident in idents[:16]:
            is_str = str(ident or "").strip()
            if is_str and not _SENSITIVE_VALUE_RE.search(is_str):
                parts.append(is_str)
    # Place high-signal R&D artifacts ahead of verbose attributes so dense attributes never starve tables/formulas/figures
    measurements = meta.get("measurements")
    if isinstance(measurements, list):
        for mval in measurements[:16]:
            ms = str(mval or "").strip()
            if ms and not _SENSITIVE_VALUE_RE.search(ms):
                parts.append(ms)
    tables = meta.get("tables")
    if isinstance(tables, list):
        for tbl in tables[:4]:
            if not isinstance(tbl, Mapping):
                continue
            cap = str(tbl.get("caption") or "").strip()
            if cap and not _SENSITIVE_VALUE_RE.search(cap):
                parts.append(cap)
            hdrs = tbl.get("headers")
            if isinstance(hdrs, list):
                for h in hdrs[:8]:
                    hs = str(h or "").strip()
                    if hs and not _SENSITIVE_VALUE_RE.search(hs):
                        parts.append(hs)
    formulas = meta.get("formulas")
    if isinstance(formulas, list):
        for fexpr in formulas[:8]:
            fs = str(fexpr or "").strip()
            if fs and not _SENSITIVE_VALUE_RE.search(fs):
                # Expose LaTeX command names & identifiers (e.g., \sigma -> sigma, E_a -> E_a) for lexical matching
                cleaned = re.sub(r"[\\{}^$]", " ", fs)
                parts.append(re.sub(r"\s+", " ", cleaned).strip())
    figures = meta.get("figures")
    if isinstance(figures, list):
        for fig in figures[:8]:
            if not isinstance(fig, Mapping):
                continue
            cap = str(fig.get("caption") or "").strip()
            fpath = str(fig.get("path") or "").strip()
            if cap and not _SENSITIVE_VALUE_RE.search(cap):
                parts.append(cap)
            if fpath and not _SENSITIVE_VALUE_RE.search(fpath) and not _SENSITIVE_ATTR_KEY_RE.search(fpath):
                stem = Path(fpath).stem
                if stem and stem not in (".", ".."):
                    parts.append(stem)
    attrs = meta.get("attributes")
    if isinstance(attrs, Mapping):
        attr_parts: List[str] = []
        for k, v in list(attrs.items())[:24]:
            ks = str(k or "").strip()
            vs = str(v or "").strip()
            if _is_sensitive_attr(ks, vs):
                continue
            if ks and vs:
                attr_parts.append(f"{ks} {vs}")
            elif vs:
                attr_parts.append(vs)
        if attr_parts:
            parts.append(" ".join(attr_parts)[:512])
    if not parts:
        return ""
    joined = " ".join(parts)
    return joined[:max_chars]


def _item_searchable_text(item: Mapping[str, Any]) -> str:
    content = str(item.get("content") or "")
    meta_txt = _extract_searchable_meta_text(item.get("metadata"))
    return f"{content}\n{meta_txt}" if meta_txt else content


def _item_matches_meta_filters(
    item: Mapping[str, Any],
    *,
    tag_norm: Optional[str],
    doc_type_norm: Optional[str],
) -> bool:
    if tag_norm is None and doc_type_norm is None:
        return True
    meta = item.get("metadata")
    if not isinstance(meta, Mapping):
        return False
    if doc_type_norm is not None:
        if str(meta.get("doc_type") or "").strip().lower() != doc_type_norm:
            return False
    if tag_norm is not None:
        raw_tags = meta.get("tags")
        if not isinstance(raw_tags, list):
            return False
        norm_tags = {str(t or "").strip().lstrip("#").lower() for t in raw_tags if str(t or "").strip()}
        if tag_norm not in norm_tags:
            return False
    return True


def _expand_related_items(
    *,
    seed_items: Sequence[Mapping[str, Any]],
    all_visible_by_id: Mapping[str, Dict[str, Any]],
    rels: Sequence[Mapping[str, Any]],
    sup_set: Set[str],
    con_set: Set[str],
    max_hops: int,
    prune_superseded: bool,
    max_related: int = 8,
) -> List[Dict[str, Any]]:
    """Visibility-safe bounded BFS over RELATED_TO / CONTRADICTS / SUPERSEDES edges from recalled seeds."""
    if max_hops <= 0 or not seed_items or not rels:
        return []
    seed_ids = [str(it["item_id"]) for it in seed_items if it.get("item_id")]
    if not seed_ids:
        return []
    adj: Dict[str, List[Tuple[str, str, str]]] = {}
    for r in rels:
        s = str(r["source_id"])
        t = str(r["target_id"])
        if s not in all_visible_by_id or t not in all_visible_by_id:
            continue
        rtype = str(r.get("rel_type") or "RELATED_TO")
        reason = str(r.get("reason") or "")
        adj.setdefault(s, []).append((t, rtype, reason))
        adj.setdefault(t, []).append((s, rtype, reason))
    for k in adj:
        adj[k].sort(key=lambda x: (0 if x[1] == "RELATED_TO" else 1, x[0]))

    visited: Set[str] = set(seed_ids)
    frontier: List[str] = list(seed_ids)
    out: List[Dict[str, Any]] = []
    for hop in range(1, max_hops + 1):
        if len(out) >= max_related or not frontier:
            break
        next_frontier: List[str] = []
        for cur in frontier:
            for nb, rtype, reason in adj.get(cur, ()):
                if nb in visited:
                    continue
                visited.add(nb)
                if prune_superseded and nb in sup_set:
                    continue
                nb_item = all_visible_by_id.get(nb)
                if nb_item is None:
                    continue
                entry = dict(nb_item)
                entry["superseded_by_edge"] = nb in sup_set
                entry["has_active_contradiction"] = nb in con_set
                entry["relation_hop"] = hop
                entry["relation_type"] = rtype
                entry["via_item_id"] = cur
                if reason:
                    entry["relation_reason"] = reason
                out.append(entry)
                next_frontier.append(nb)
                if len(out) >= max_related:
                    break
            if len(out) >= max_related:
                break
        frontier = next_frontier
    return out


_CAMEL_SPLIT_STORE_RE = re.compile(r"([a-z0-9])([A-Z])|([A-Z]+)([A-Z][a-z])")
_HEX_HASH_STORE_RE = re.compile(r"^[0-9a-fA-F]{16,}$")


def _fts5_augment_camel_tokens(text: str) -> str:
    """Append lowercase camelCase/PascalCase split parts for SQLite FTS5 unicode61 recall."""
    raw_s = str(text or "")
    if not raw_s:
        return ""
    extras: List[str] = []
    seen: Set[str] = set()
    for ident in re.findall(r"[A-Za-z0-9]{4,64}", raw_s):
        if _HEX_HASH_STORE_RE.match(ident):
            continue
        expanded = _CAMEL_SPLIT_STORE_RE.sub(r"\1\3 \2\4", ident)
        if " " not in expanded:
            continue
        for part in expanded.split():
            pl = part.lower()
            if len(pl) >= 2 and pl not in _STOPWORDS and pl not in seen:
                seen.add(pl)
                extras.append(pl)
                if len(extras) >= 128:
                    break
        if len(extras) >= 128:
            break
    if not extras:
        return raw_s
    return f"{raw_s}\n{' '.join(extras)}"


def _tokenize_simple(text: str) -> Set[str]:
    # Preserve 1-char alphanumeric identifiers (e.g. A, B, X, 0, 1) and split camelCase/snake_case cleanly
    raw_s = str(text or "")
    out: Set[str] = set()
    for ident in re.findall(r"[A-Za-z0-9_]+|[가-힣]{2,}", raw_s):
        cleaned = ident.strip("_")
        if not cleaned:
            continue
        low = cleaned.lower()
        if low not in _STOPWORDS:
            out.add(low)
        if "가" <= low[0] <= "힣":
            stem = _strip_ko_josa(low, allow_1char_stem=False)
            if stem and stem not in _STOPWORDS:
                out.add(stem)
            continue
        parts = [p for p in cleaned.split("_") if p] if "_" in cleaned else [cleaned]
        for part in parts:
            pl = part.lower()
            if pl and pl not in _STOPWORDS:
                out.add(pl)
            if len(part) <= 64 and not _HEX_HASH_STORE_RE.match(part):
                expanded = _CAMEL_SPLIT_STORE_RE.sub(r"\1\3 \2\4", part)
                if " " in expanded:
                    for cp in expanded.split():
                        cpl = cp.lower()
                        if len(cpl) >= 2 and cpl not in _STOPWORDS:
                            out.add(cpl)
    return out


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # pragma: no cover
        raise PersonalLiteError(f"HTTP redirect blocked ({code})")


def _http_post_json_no_redirect(
    url: str,
    payload: Mapping[str, Any],
    *,
    timeout_sec: float = 5.0,
    bearer_token: Optional[str] = None,
) -> Dict[str, Any]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())
    with opener.open(req, timeout=timeout_sec) as resp:
        raw = resp.read(MAX_HTTP_RESPONSE_BYTES + 1)
        if len(raw) > MAX_HTTP_RESPONSE_BYTES:
            raise PersonalLiteError("HTTP response exceeded size cap")
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise PersonalLiteError("HTTP response JSON must be an object")
        return parsed


def _validate_certify_verdict(verdict: Any, expected_claim_count: int) -> Optional[Dict[str, Any]]:
    if not isinstance(verdict, Mapping):
        return None
    raw_cert = verdict.get("certified")
    if not isinstance(raw_cert, bool):
        return None
    raw_results = verdict.get("results")
    if raw_results is not None:
        if not isinstance(raw_results, list) or len(raw_results) != expected_claim_count:
            return None
        for r in raw_results:
            if not isinstance(r, Mapping) or not isinstance(r.get("certified"), bool):
                return None
        effective_cert = bool(raw_cert) and all(r["certified"] is True for r in raw_results)
    else:
        effective_cert = bool(raw_cert)
    sanitized = dict(verdict)
    sanitized["certified"] = effective_cert
    return sanitized


def _is_item_visible_to_viewer(
    item: Mapping[str, Any],
    *,
    viewer_agent_id: Optional[str] = None,
    conversation_id: Optional[str] = None,
) -> bool:
    vis = str(item.get("visibility") or "shared_local")
    if vis == "shared_local":
        return True
    if vis == "agent_private":
        return viewer_agent_id is not None and str(item.get("agent_id") or "") == viewer_agent_id
    if vis == "conversation_private":
        item_conv = item.get("conversation_id")
        return bool(conversation_id and item_conv and str(item_conv) == conversation_id)
    return False


def _validate_relation_visibility_compatibility(
    src_vis: str,
    src_agent: str,
    src_conv: Optional[str],
    tgt_vis: str,
    tgt_agent: str,
    tgt_conv: Optional[str],
) -> None:
    """Prevent private items from mutating/superseding/contradicting shared_local truth or other scopes."""
    if src_vis != tgt_vis:
        raise PersonalLiteValidationError(
            f"Relation endpoints must share identical visibility scope ({src_vis!r} != {tgt_vis!r})"
        )
    if src_vis == "agent_private" and src_agent != tgt_agent:
        raise PersonalLiteValidationError("agent_private relations must belong to the same agent")
    if src_vis == "conversation_private" and (not src_conv or src_conv != tgt_conv):
        raise PersonalLiteValidationError("conversation_private relations must belong to the same conversation")


def _filter_relations_for_visible(
    relations: Sequence[Mapping[str, Any]], visible_ids: Set[str]
) -> List[Dict[str, Any]]:
    return [
        dict(r)
        for r in relations
        if str(r["source_id"]) in visible_ids and str(r["target_id"]) in visible_ids
    ]


class _LexicalNamespaceIndex:
    """In-memory inverted index + epoch snapshot for O(1) incremental writes & sub-2ms prefiltering."""

    __slots__ = ("epoch", "items", "items_by_id", "doc_tokens", "postings", "doc_count", "_items_dirty")

    def __init__(self, epoch: int, items: Sequence[Mapping[str, Any]]) -> None:
        self.epoch = epoch
        self.items: List[Dict[str, Any]] = [dict(it) for it in items]
        self.items_by_id: Dict[str, Dict[str, Any]] = {}
        self.doc_tokens: Dict[str, Set[str]] = {}
        self.postings: Dict[str, List[str]] = {}
        self.doc_count = 0
        self._items_dirty = False
        # Index oldest->newest so posting list tails always hold the newest items.
        for it in reversed(self.items):
            self._index_one(it)

    def _index_one(self, item: Dict[str, Any]) -> None:
        iid = str(item["item_id"])
        self.items_by_id[iid] = item
        toks = _tokenize_simple(_item_searchable_text(item))
        self.doc_tokens[iid] = toks
        for tok in toks:
            self.postings.setdefault(tok, []).append(iid)
        self.doc_count += 1

    def add_item_incremental(self, item: Mapping[str, Any], new_epoch: int) -> None:
        """O(1) incremental update on remember(); defers DESC ordering until ordered_items()."""
        copy = dict(item)
        self.items.append(copy)
        self._items_dirty = True
        self._index_one(copy)
        self.epoch = new_epoch

    def ordered_items(self) -> List[Dict[str, Any]]:
        """Return items in (valid_time DESC, created_at DESC) order, sorting lazily at most once after writes."""
        if self._items_dirty:
            self.items.sort(
                key=lambda x: (str(x.get("valid_time") or ""), str(x.get("created_at") or "")),
                reverse=True,
            )
            self._items_dirty = False
        return self.items

    def prefilter_ids(
        self,
        query: str,
        *,
        allowed_ids: Set[str],
        top_k: int = STAGE1_LEXICAL_QUOTA,
    ) -> List[str]:
        q_toks = _tokenize_simple(query)
        if not q_toks or not allowed_ids:
            return []
        scores: Counter[str] = Counter()
        # Scope corpus statistics (N, df) strictly to allowed_ids so hidden/private items
        # can never shift Stage-1 prefilter IDF or candidate selection across viewers.
        n_docs = max(1, len(allowed_ids))
        for tok in q_toks:
            plist = self.postings.get(tok)
            if not plist:
                continue
            visible_hits = [iid for iid in plist if iid in allowed_ids]
            if not visible_hits:
                continue
            idf = math.log(1.0 + (n_docs + 1.0) / (len(visible_hits) + 1.0))
            for iid in visible_hits:
                scores[iid] += idf
        if not scores:
            return []
        return [iid for iid, _ in scores.most_common(top_k)]

    def lineage_candidates(
        self,
        text: str,
        *,
        exclude_ids: Set[str],
        superseded_ids: Set[str],
        viewer_agent_id: Optional[str],
        conversation_id: Optional[str],
        preferred_kind: str,
        max_candidates: int = LINEAGE_HINT_MAX_CANDIDATES,
    ) -> List[Dict[str, Any]]:
        q_toks = _tokenize_simple(text)
        q_len = len(q_toks)
        if q_len < LINEAGE_HINT_MIN_SHARED_TOKENS:
            return []
        # Rarest-first candidate seeding bounds work to O(1) even when boilerplate tokens
        # have postings of length N, while preserving 100% exact recall on specific rare terms.
        ordered_toks = sorted(q_toks, key=lambda t: (len(self.postings.get(t, ())), t))
        candidates: Set[str] = set()
        for tok in ordered_toks:
            plist = self.postings.get(tok)
            if not plist:
                continue
            plen = len(plist)
            if plen <= LINEAGE_POSTING_EXACT_LIMIT:
                candidates.update(plist)
            elif len(candidates) >= LINEAGE_CANDIDATE_CAP:
                continue
            else:
                candidates.update(plist[-LINEAGE_POSTING_TAIL_LIMIT:])
        if exclude_ids:
            candidates.difference_update(exclude_ids)
        if superseded_ids:
            candidates.difference_update(superseded_ids)
        scored: List[Tuple[float, str, str, Dict[str, Any]]] = []
        for iid in candidates:
            d_toks = self.doc_tokens.get(iid)
            if not d_toks:
                continue
            shared = len(q_toks & d_toks)
            if shared < LINEAGE_HINT_MIN_SHARED_TOKENS:
                continue
            item = self.items_by_id.get(iid)
            if item is None:
                continue
            if not _is_item_visible_to_viewer(
                item, viewer_agent_id=viewer_agent_id, conversation_id=conversation_id
            ):
                continue
            d_len = len(d_toks)
            containment = shared / (q_len if q_len < d_len else d_len)
            jaccard = shared / (q_len + d_len - shared)
            score = 0.6 * containment + 0.4 * jaccard
            if item.get("memory_kind") == preferred_kind:
                score += 0.05
            if conversation_id and item.get("conversation_id") == conversation_id:
                score += 0.05
            if score >= LINEAGE_HINT_MIN_OVERLAP:
                scored.append((min(1.0, score), str(item.get("valid_time") or ""), iid, item))
        top_scored = heapq.nlargest(max_candidates, scored)
        out: List[Dict[str, Any]] = []
        for sc, _, _, item in top_scored:
            out.append({
                "item_id": item["item_id"],
                "overlap_score": round(sc, 3),
                "memory_kind": item["memory_kind"],
                "valid_time": item["valid_time"],
                "agent_id": item.get("agent_id"),
                "conversation_id": item.get("conversation_id"),
                "preview": re.sub(r"\s+", " ", str(item.get("content") or ""))[:110],
            })
        return out


class MoriesPersonalLiteEngine:
    """Zero-Docker local multi-agent/multi-session bi-temporal memory engine (SQLite WAL)."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        crypto_enabled: bool = False,
        kek_bytes: Optional[bytes] = None,
        kek_file: Optional[str | Path] = None,
        require_kek: bool = False,
        embedding_base_url: Optional[str] = None,
        embedding_model: str = "BAAI/bge-m3",
        embedding_api_key: Optional[str] = None,
        conformal_sidecar_url: Optional[str] = None,
        conformal_model: Optional[str] = None,
        conformal_thresholds: Optional[Mapping[float, float]] = None,
        conformal_calibration_path: Optional[str | Path] = None,
        allow_non_loopback_sidecars: bool = False,
        local_ml_mode: str = "off",
        onnx_embed_dir: Optional[str | Path] = None,
        embed_fn: Optional[Callable[[Sequence[str]], List[List[float]]]] = None,
        certify_fn: Optional[Callable[[str, List[Dict[str, Any]], Dict[str, str]], Dict[str, Any]]] = None,
        score_pairs_fn: Optional[Callable[[Sequence[Tuple[str, str]]], Sequence[float]]] = None,
    ) -> None:
        self.db_path = _validate_db_path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.crypto_enabled = bool(crypto_enabled)
        resolved_kek: Optional[bytes] = None
        if kek_bytes is not None:
            if not isinstance(kek_bytes, (bytes, bytearray)) or len(kek_bytes) != 32:
                raise PersonalLiteValidationError("kek_bytes must be exactly 32 raw bytes (AES-256)")
            resolved_kek = bytes(kek_bytes)
        else:
            env_kek = os.environ.get("MORIES_LITE_KEK_B64", "").strip()
            eff_kek_file = str(kek_file or "").strip() or os.environ.get("MORIES_LITE_KEK_FILE", "").strip()
            if env_kek:
                try:
                    raw_kek = base64.b64decode(env_kek.encode("ascii"), validate=True)
                except Exception as exc:
                    raise PersonalLiteValidationError("MORIES_LITE_KEK_B64 must be valid base64") from exc
                if len(raw_kek) != 32:
                    raise PersonalLiteValidationError("MORIES_LITE_KEK_B64 must decode to exactly 32 bytes")
                resolved_kek = raw_kek
            elif eff_kek_file:
                resolved_kek = _load_kek_from_file(eff_kek_file)
        if resolved_kek is not None and not self.crypto_enabled:
            raise PersonalLiteValidationError(
                "kek_bytes / MORIES_LITE_KEK_B64 / MORIES_LITE_KEK_FILE requires crypto_enabled=True "
                "(refusing plaintext DB with KEK)"
            )
        env_req_kek = os.environ.get("MORIES_LITE_REQUIRE_KEK", "0").strip().lower() in ("1", "true", "yes")
        self.require_kek = bool(require_kek) or env_req_kek
        if self.crypto_enabled and resolved_kek is None and self.require_kek:
            raise PersonalLiteValidationError(
                "crypto_enabled=True with require_kek=True requires kek_bytes, MORIES_LITE_KEK_B64, "
                "or MORIES_LITE_KEK_FILE (refusing plaintext DEK storage inside DB)"
            )
        self._kek_bytes: Optional[bytes] = resolved_kek
        self.embedding_base_url = _validate_loopback_url(
            embedding_base_url, allow_non_loopback=allow_non_loopback_sidecars, label="embedding_base_url"
        )
        self.embedding_model = str(embedding_model or "BAAI/bge-m3").strip()
        self._embedding_api_key = embedding_api_key
        self.conformal_sidecar_url = _validate_loopback_url(
            conformal_sidecar_url, allow_non_loopback=allow_non_loopback_sidecars, label="conformal_sidecar_url"
        )
        ml_norm = str(local_ml_mode or "off").strip().lower()
        if ml_norm not in ALLOWED_LOCAL_ML_MODES:
            raise PersonalLiteValidationError(
                f"Invalid local_ml_mode {local_ml_mode!r}; expected {sorted(ALLOWED_LOCAL_ML_MODES)}"
            )
        self.local_ml_mode = ml_norm
        self.onnx_embed_dir = str(onnx_embed_dir).strip() if onnx_embed_dir else None
        self._local_embedder: Any = None
        self._local_conformal: Any = None
        cal_path_raw = conformal_calibration_path or os.environ.get("MORIES_LITE_CALIBRATION_FILE", "").strip()
        if cal_path_raw and self.local_ml_mode == "off" and not conformal_thresholds:
            raise PersonalLiteValidationError(
                "conformal_calibration_path / MORIES_LITE_CALIBRATION_FILE requires local_ml_mode='auto' or 'embedded'"
            )
        if self.local_ml_mode in ("auto", "embedded"):
            from . import local_ml as _ml_mod
            try:
                self._local_embedder = _ml_mod.LocalEmbeddedEmbedder(
                    model_name=self.embedding_model,
                    onnx_model_dir=self.onnx_embed_dir,
                )
            except ValueError as exc:
                raise PersonalLiteValidationError(str(exc)) from exc
            eff_conf_model = str(conformal_model).strip() if conformal_model else None
            eff_conf_thresholds = dict(conformal_thresholds) if conformal_thresholds else None
            eff_pair_order = "auto"
            if cal_path_raw and not eff_conf_thresholds:
                from .conformal import load_calibration_file

                try:
                    cal_data = load_calibration_file(cal_path_raw)
                except (ValueError, FileNotFoundError, OSError) as exc:
                    raise PersonalLiteValidationError(f"Invalid conformal calibration file: {exc}") from exc
                cal_model = str(cal_data.get("model_name") or "").strip()
                if eff_conf_model and cal_model and eff_conf_model != cal_model:
                    raise PersonalLiteValidationError(
                        f"conformal_model {eff_conf_model!r} does not match calibration file model {cal_model!r}"
                    )
                eff_conf_thresholds = cal_data["thresholds"]
                eff_pair_order = str(cal_data.get("pair_order") or "auto")
                if not eff_conf_model and cal_model:
                    eff_conf_model = cal_model
            self._local_conformal = _ml_mod.LocalEmbeddedConformalCertifier(
                model_name=eff_conf_model or _ml_mod.DEFAULT_CONFORMAL_MODEL,
                thresholds=eff_conf_thresholds,
                pair_order=eff_pair_order,
            )
        self._fts5_enabled = False
        self._read_only = False
        self._embed_fn = embed_fn
        self._certify_fn = certify_fn
        self._score_pairs_fn = score_pairs_fn
        self._lock = threading.RLock()
        # DB-epoch-checked in-memory caches (strictly disabled when crypto_enabled=True)
        self._lex_cache: "OrderedDict[str, _LexicalNamespaceIndex]" = OrderedDict()
        self._bm25_cache: "OrderedDict[str, Tuple[int, Any]]" = OrderedDict()

        if self.crypto_enabled:
            try:
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401
            except Exception as exc:
                raise PersonalLiteError("cryptography package is required when crypto_enabled=True") from exc

        self._precreate_db_file_0600()
        self._conn: Optional[sqlite3.Connection] = self._open_connection()
        try:
            self._init_schema()
            self._chmod_db_family_0600()
        except Exception:
            self.close()
            raise

    def _precreate_db_file_0600(self) -> None:
        flags = os.O_CREAT | os.O_RDWR
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(self.db_path), flags, 0o600)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
        except OSError:
            pass
        finally:
            os.close(fd)

    def _chmod_db_family_0600(self) -> None:
        _chmod_0600_best_effort(self.db_path)
        _chmod_0600_best_effort(Path(f"{self.db_path}-wal"))
        _chmod_0600_best_effort(Path(f"{self.db_path}-shm"))

    def _open_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self.db_path), timeout=15.0, isolation_level=None, check_same_thread=False
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA secure_delete=ON")
        conn.execute("PRAGMA busy_timeout=15000")
        return conn

    def _read_only_flag_locked(self, conn: sqlite3.Connection) -> bool:
        try:
            row = conn.execute("SELECT v FROM lite_meta WHERE k = 'read_only'").fetchone()
            val = row is not None and str(row["v"]).strip().lower() in ("1", "true", "yes")
        except sqlite3.Error:
            val = False
        self._read_only = val
        return val

    @property
    def read_only(self) -> bool:
        conn = self._conn
        if conn is None:
            return self._read_only
        with self._lock:
            return self._read_only_flag_locked(conn)

    def _require_writable(self, action: str = "write") -> None:
        if self.read_only:
            raise PersonalLiteValidationError(
                f"Store is read-only (shared knowledge pack); cannot perform '{action}'. "
                "Switch to 'personal' or a writable project, or run `mories-lite project unlock <slug>`."
            )

    def set_read_only(self, enabled: bool) -> Dict[str, Any]:
        """Toggle DB-level read-only guardrail in `lite_meta` (local owner control)."""
        conn = self._require_conn()
        flag_val = "1" if enabled else "0"
        with self._lock:
            with self._write_tx(conn, allow_read_only=True):
                conn.execute(
                    "INSERT INTO lite_meta(k, v) VALUES ('read_only', ?) "
                    "ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                    (flag_val,),
                )
            self._read_only = bool(enabled)
        return {"ok": True, "db_path": str(self.db_path), "read_only": bool(enabled)}

    @contextmanager
    def _write_tx(self, conn: sqlite3.Connection, *, allow_read_only: bool = False) -> Iterator[None]:
        if not allow_read_only and self._read_only_flag_locked(conn):
            raise PersonalLiteValidationError(
                "Store is read-only (shared knowledge pack); mutations are forbidden. "
                "Switch to 'personal' or a writable project, or run `mories-lite project unlock <slug>`."
            )
        conn.execute("BEGIN IMMEDIATE")
        try:
            if not allow_read_only and self._read_only_flag_locked(conn):
                raise PersonalLiteValidationError(
                    "Store is read-only (shared knowledge pack); mutations are forbidden. "
                    "Switch to 'personal' or a writable project, or run `mories-lite project unlock <slug>`."
                )
            yield
            conn.execute("COMMIT")
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise

    def _clear_memory_caches_locked(self, namespace: Optional[str] = None) -> None:
        if namespace is None:
            self._lex_cache.clear()
            self._bm25_cache.clear()
        else:
            self._lex_cache.pop(namespace, None)
            self._bm25_cache.pop(namespace, None)

    def close(self) -> None:
        with self._lock:
            self._clear_memory_caches_locked()
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise PersonalLiteError("MoriesPersonalLiteEngine is closed")
        return self._conn

    def _init_schema(self) -> None:
        conn = self._require_conn()
        with self._lock:
            with self._write_tx(conn, allow_read_only=True):
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS lite_meta (
                        k TEXT PRIMARY KEY,
                        v TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS lite_deks (
                        dek_id TEXT PRIMARY KEY,
                        scope_type TEXT NOT NULL,
                        scope_ref TEXT NOT NULL,
                        key_bytes BLOB,
                        destroyed INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL,
                        destroyed_at TEXT
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS lite_items (
                        item_id TEXT PRIMARY KEY,
                        namespace TEXT NOT NULL DEFAULT 'default',
                        memory_kind TEXT NOT NULL DEFAULT 'fact',
                        state TEXT NOT NULL DEFAULT 'active',
                        content TEXT NOT NULL,
                        content_sha256 TEXT NOT NULL,
                        valid_time TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        revoked_at TEXT,
                        revision INTEGER NOT NULL DEFAULT 1,
                        subject_id TEXT,
                        dek_id TEXT,
                        metadata_json TEXT NOT NULL DEFAULT '{}',
                        request_id TEXT,
                        agent_id TEXT NOT NULL DEFAULT 'default',
                        session_id TEXT,
                        conversation_id TEXT,
                        visibility TEXT NOT NULL DEFAULT 'shared_local',
                        UNIQUE(namespace, request_id)
                    )
                    """
                )
                existing_cols = {
                    str(r["name"]) for r in conn.execute("PRAGMA table_info(lite_items)").fetchall()
                }
                for col_name, col_ddl in (
                    ("agent_id", "TEXT NOT NULL DEFAULT 'default'"),
                    ("session_id", "TEXT"),
                    ("conversation_id", "TEXT"),
                    ("visibility", "TEXT NOT NULL DEFAULT 'shared_local'"),
                ):
                    if col_name not in existing_cols:
                        conn.execute(f"ALTER TABLE lite_items ADD COLUMN {col_name} {col_ddl}")

                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_lite_items_ns_state ON lite_items(namespace, state, valid_time DESC)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_lite_items_subject ON lite_items(namespace, subject_id)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_lite_items_agent ON lite_items(namespace, agent_id, state)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_lite_items_session ON lite_items(namespace, session_id, state)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_lite_items_conv ON lite_items(namespace, conversation_id, state)"
                )

                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS lite_relations (
                        rel_id TEXT PRIMARY KEY,
                        namespace TEXT NOT NULL,
                        rel_type TEXT NOT NULL,
                        source_id TEXT NOT NULL,
                        target_id TEXT NOT NULL,
                        state TEXT NOT NULL DEFAULT 'active',
                        reason TEXT,
                        created_at TEXT NOT NULL,
                        unlinked_at TEXT
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_lite_rel_ns_type_state ON lite_relations(namespace, rel_type, state)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_lite_rel_src ON lite_relations(namespace, source_id, state)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_lite_rel_tgt ON lite_relations(namespace, target_id, state)"
                )

                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS lite_vectors (
                        item_id TEXT PRIMARY KEY,
                        namespace TEXT NOT NULL,
                        model_id TEXT NOT NULL,
                        dim INTEGER NOT NULL,
                        vec_blob BLOB NOT NULL,
                        updated_at TEXT NOT NULL,
                        FOREIGN KEY (item_id) REFERENCES lite_items(item_id) ON DELETE CASCADE
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_lite_vectors_ns_model ON lite_vectors(namespace, model_id)"
                )

                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS lite_working_state (
                        namespace TEXT NOT NULL,
                        topic_key TEXT NOT NULL,
                        topic TEXT NOT NULL,
                        summary_markdown TEXT NOT NULL,
                        working_state_json TEXT,
                        evidence_ids_json TEXT NOT NULL DEFAULT '[]',
                        source_epoch INTEGER NOT NULL DEFAULT 0,
                        updated_at TEXT NOT NULL,
                        PRIMARY KEY (namespace, topic_key)
                    )
                    """
                )

                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS lite_namespace_epochs (
                        namespace TEXT PRIMARY KEY,
                        epoch INTEGER NOT NULL DEFAULT 0,
                        head_sha256 TEXT NOT NULL DEFAULT '',
                        updated_at_ns INTEGER NOT NULL DEFAULT 0
                    )
                    """
                )

                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS lite_sessions (
                        session_id TEXT PRIMARY KEY,
                        namespace TEXT NOT NULL DEFAULT 'default',
                        agent_id TEXT NOT NULL DEFAULT 'default',
                        conversation_id TEXT NOT NULL,
                        title TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL DEFAULT 'active',
                        working_state_json TEXT,
                        source_epoch INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL,
                        last_seen_at TEXT NOT NULL,
                        closed_at TEXT
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_lite_sessions_conv ON lite_sessions(namespace, conversation_id, status)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_lite_sessions_agent ON lite_sessions(namespace, agent_id, status)"
                )

                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS lite_agent_inbox (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        namespace TEXT NOT NULL DEFAULT 'default',
                        from_agent TEXT NOT NULL,
                        to_agent TEXT NOT NULL,
                        conversation_id TEXT,
                        session_id TEXT,
                        topic TEXT NOT NULL,
                        summary TEXT NOT NULL,
                        summary_sha256 TEXT NOT NULL,
                        item_ids_json TEXT NOT NULL DEFAULT '[]',
                        state TEXT NOT NULL DEFAULT 'unread',
                        created_at TEXT NOT NULL,
                        acked_at TEXT
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_lite_inbox_to ON lite_agent_inbox(namespace, to_agent, seq)"
                )

                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS lite_sync_files (
                        namespace TEXT NOT NULL DEFAULT 'default',
                        source_id TEXT NOT NULL,
                        rel_path_hash TEXT NOT NULL,
                        rel_path TEXT NOT NULL,
                        remote_etag TEXT NOT NULL DEFAULT '',
                        content_sha256 TEXT NOT NULL,
                        size_bytes INTEGER NOT NULL DEFAULT 0,
                        file_rev INTEGER NOT NULL DEFAULT 1,
                        chunks_json TEXT NOT NULL DEFAULT '[]',
                        state TEXT NOT NULL DEFAULT 'synced',
                        dek_id TEXT,
                        updated_at TEXT NOT NULL,
                        PRIMARY KEY (namespace, source_id, rel_path_hash)
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_lite_sync_files_ns_src ON lite_sync_files(namespace, source_id, state)"
                )

                conn.execute(
                    "INSERT INTO lite_meta(k, v) VALUES ('schema_version', ?) "
                    "ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                    (LITE_SCHEMA_VERSION,),
                )
                mode_row = conn.execute(
                    "SELECT v FROM lite_meta WHERE k = 'crypto_enabled'"
                ).fetchone()
                desired = "1" if self.crypto_enabled else "0"
                if mode_row is None:
                    conn.execute(
                        "INSERT INTO lite_meta(k, v) VALUES ('crypto_enabled', ?)",
                        (desired,),
                    )
                elif str(mode_row["v"]) != desired:
                    raise PersonalLiteError(
                        f"DB crypto_enabled mode mismatch (db={mode_row['v']!r}, requested={desired!r}); "
                        "refusing silent mode switch fail-closed"
                    )
                if self.db_path.name.lower() in ("personal.db", "mories_lite.db"):
                    conn.execute(
                        "INSERT OR IGNORE INTO lite_meta(k, v) VALUES ('store_role', 'personal')"
                    )
                rk_row = conn.execute(
                    "SELECT v FROM lite_meta WHERE k = 'require_kek'"
                ).fetchone()
                if rk_row is not None and str(rk_row["v"]).strip().lower() in ("1", "true", "yes"):
                    self.require_kek = True
                    if self.crypto_enabled and self._kek_bytes is None:
                        raise PersonalLiteError(
                            "DB requires external KEK (lite_meta.require_kek=1); "
                            "supply kek_bytes, MORIES_LITE_KEK_B64, or MORIES_LITE_KEK_FILE"
                        )
                elif self.crypto_enabled and self.require_kek:
                    conn.execute(
                        "INSERT INTO lite_meta(k, v) VALUES ('require_kek', '1') "
                        "ON CONFLICT(k) DO UPDATE SET v = '1'"
                    )
                self._db_has_kek_wrapped_deks = False
                if self.crypto_enabled:
                    has_kek_row = conn.execute(
                        "SELECT 1 FROM lite_deks WHERE substr(key_bytes, 1, 5) = CAST('KEK1:' AS BLOB) LIMIT 1"
                    ).fetchone()
                    self._db_has_kek_wrapped_deks = (has_kek_row is not None) or (self._kek_bytes is not None)
                self._read_only_flag_locked(conn)

                # Built-in SQLite FTS5 index (strictly disabled in crypto_enabled=True mode to prevent plaintext leaks)
                self._fts5_enabled = False
                if not self.crypto_enabled:
                    try:
                        conn.execute(
                            """
                            CREATE VIRTUAL TABLE IF NOT EXISTS lite_items_fts USING fts5(
                                item_id UNINDEXED,
                                namespace UNINDEXED,
                                content,
                                tokenize='unicode61'
                            )
                            """
                        )
                        # Never store private items in global lite_items_fts (eliminates cross-viewer FTS5 IDF/slot oracles)
                        conn.execute(
                            "DELETE FROM lite_items_fts WHERE item_id IN ("
                            "SELECT item_id FROM lite_items WHERE visibility != 'shared_local')"
                        )
                        fts_count = int(conn.execute("SELECT COUNT(*) FROM lite_items_fts").fetchone()[0])
                        act_count = int(
                            conn.execute(
                                "SELECT COUNT(*) FROM lite_items WHERE state = 'active' AND visibility = 'shared_local'"
                            ).fetchone()[0]
                        )
                        fts_ver_row = conn.execute(
                            "SELECT v FROM lite_meta WHERE k = 'fts5_tokenizer_version'"
                        ).fetchone()
                        fts_ver = str(fts_ver_row[0]) if fts_ver_row is not None else ""
                        need_fts_rebuild = (fts_count == 0 and act_count > 0) or (
                            fts_ver != "v2_camel" and not self._read_only
                        )
                        if need_fts_rebuild:
                            if fts_count > 0:
                                conn.execute("DELETE FROM lite_items_fts")
                            if act_count > 0:
                                active_rows = conn.execute(
                                    "SELECT item_id, namespace, content, metadata_json FROM lite_items "
                                    "WHERE state = 'active' AND visibility = 'shared_local'"
                                ).fetchall()
                                for ar in active_rows:
                                    fts_txt = str(ar["content"] or "")
                                    try:
                                        m_obj = json.loads(str(ar["metadata_json"] or "{}"))
                                    except Exception:
                                        m_obj = {}
                                    m_txt = _extract_searchable_meta_text(m_obj)
                                    if m_txt:
                                        fts_txt = f"{fts_txt}\n{m_txt}"
                                    conn.execute(
                                        "INSERT INTO lite_items_fts(item_id, namespace, content) VALUES (?, ?, ?)",
                                        (str(ar["item_id"]), str(ar["namespace"]), _fts5_augment_camel_tokens(fts_txt)),
                                    )
                            if not self._read_only:
                                conn.execute(
                                    "INSERT INTO lite_meta(k, v) VALUES ('fts5_tokenizer_version', 'v2_camel') "
                                    "ON CONFLICT(k) DO UPDATE SET v = excluded.v"
                                )
                        self._fts5_enabled = True
                    except sqlite3.OperationalError:
                        self._fts5_enabled = False

    # ------------------------------------------------------------------
    # Encryption / Crypto-Shredding helpers
    # ------------------------------------------------------------------
    def _wrap_dek_bytes(self, dek_id: str, raw_key: bytes) -> bytes:
        if self._kek_bytes is None:
            if self.require_kek or getattr(self, "_db_has_kek_wrapped_deks", False):
                raise PersonalLiteError(
                    f"Refusing to store unwrapped plaintext DEK {dek_id} in a KEK-protected DB; "
                    "supply kek_bytes, MORIES_LITE_KEK_B64, or MORIES_LITE_KEK_FILE"
                )
            return raw_key
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        nonce = secrets.token_bytes(12)
        ct = AESGCM(self._kek_bytes).encrypt(nonce, raw_key, f"dek-wrap:{dek_id}".encode("utf-8"))
        return b"KEK1:" + nonce + ct

    def _unwrap_dek_bytes(self, dek_id: str, stored_bytes: bytes) -> bytes:
        if stored_bytes.startswith(b"KEK1:"):
            if self._kek_bytes is None:
                raise PersonalLiteError(
                    f"DEK {dek_id} is KEK-wrapped; supply kek_bytes or MORIES_LITE_KEK_B64 to decrypt"
                )
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            body = stored_bytes[5:]
            if len(body) < 28:
                raise PersonalLiteError(f"Corrupted KEK-wrapped DEK {dek_id}")
            nonce, ct = body[:12], body[12:]
            try:
                return AESGCM(self._kek_bytes).decrypt(nonce, ct, f"dek-wrap:{dek_id}".encode("utf-8"))
            except Exception as exc:
                raise PersonalLiteError(f"KEK failed to unwrap DEK {dek_id}") from exc
        if self.require_kek:
            raise PersonalLiteError(
                f"Unwrapped plaintext DEK {dek_id} rejected in require_kek=True mode"
            )
        return stored_bytes

    def _ensure_dek(self, conn: sqlite3.Connection, *, scope_type: str, scope_ref: str) -> Tuple[str, bytes]:
        dek_id = f"dek:{scope_type}:{hashlib.sha256(scope_ref.encode('utf-8')).hexdigest()[:24]}"
        row = conn.execute(
            "SELECT key_bytes, destroyed FROM lite_deks WHERE dek_id = ?",
            (dek_id,),
        ).fetchone()
        if row is not None:
            if int(row["destroyed"]) != 0 or not row["key_bytes"]:
                raise PersonalLiteKeyDestroyedError(f"DEK {dek_id} has been cryptographically shredded")
            return dek_id, self._unwrap_dek_bytes(dek_id, bytes(row["key_bytes"]))
        key = secrets.token_bytes(32)
        stored_key = self._wrap_dek_bytes(dek_id, key)
        conn.execute(
            """
            INSERT INTO lite_deks(dek_id, scope_type, scope_ref, key_bytes, destroyed, created_at)
            VALUES (?, ?, ?, ?, 0, ?)
            """,
            (dek_id, scope_type, scope_ref, sqlite3.Binary(stored_key), _now_utc_iso()),
        )
        return dek_id, key

    def _encrypt_text(self, plaintext: str, *, dek_id: str, key: bytes, aad: str) -> str:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        nonce = secrets.token_bytes(12)
        ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad.encode("utf-8"))
        token = base64.b64encode(nonce + ct).decode("ascii")
        return f"{_ENC_PREFIX}{dek_id}:{token}"

    def _decrypt_text(self, conn: sqlite3.Connection, stored: str, *, aad: str) -> str:
        if not stored.startswith(_ENC_PREFIX):
            return stored
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        rest = stored[len(_ENC_PREFIX):]
        sep = rest.rfind(":")
        if sep <= 0:
            raise PersonalLiteError("Malformed encrypted payload")
        dek_id = rest[:sep]
        token = rest[sep + 1:]
        row = conn.execute(
            "SELECT key_bytes, destroyed FROM lite_deks WHERE dek_id = ?",
            (dek_id,),
        ).fetchone()
        if row is None or int(row["destroyed"]) != 0 or not row["key_bytes"]:
            raise PersonalLiteKeyDestroyedError(f"DEK {dek_id} destroyed or missing")
        raw = base64.b64decode(token.encode("ascii"))
        if len(raw) < 28:
            raise PersonalLiteError("Corrupted AES-GCM ciphertext")
        nonce, ct = raw[:12], raw[12:]
        dek = self._unwrap_dek_bytes(dek_id, bytes(row["key_bytes"]))
        pt = AESGCM(dek).decrypt(nonce, ct, aad.encode("utf-8"))
        return pt.decode("utf-8")

    def _aad_for(self, namespace: str, entity_id: str, field: str = "content") -> str:
        return f"mories.lite.v1|{namespace}|{entity_id}|{field}"

    # ------------------------------------------------------------------
    # Namespace epoch bookkeeping (always called inside self._lock)
    # ------------------------------------------------------------------
    def _bump_epoch_locked(
        self, conn: sqlite3.Connection, namespace: str, event_tag: str, *, clear_lex: bool = True
    ) -> Dict[str, Any]:
        row = conn.execute(
            "SELECT epoch, head_sha256 FROM lite_namespace_epochs WHERE namespace = ?",
            (namespace,),
        ).fetchone()
        prev_epoch = int(row["epoch"]) if row else 0
        prev_head = str(row["head_sha256"]) if row else ""
        new_epoch = prev_epoch + 1
        now_ns = time.time_ns()
        new_head = hashlib.sha256(f"{prev_head}|{new_epoch}|{event_tag}".encode("utf-8")).hexdigest()
        conn.execute(
            """
            INSERT INTO lite_namespace_epochs(namespace, epoch, head_sha256, updated_at_ns)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(namespace) DO UPDATE SET
                epoch = excluded.epoch,
                head_sha256 = excluded.head_sha256,
                updated_at_ns = excluded.updated_at_ns
            """,
            (namespace, new_epoch, new_head, now_ns),
        )
        if clear_lex:
            self._lex_cache.pop(namespace, None)
            self._bm25_cache.pop(namespace, None)
        return {"prev_epoch": prev_epoch, "epoch": new_epoch, "head_sha256": new_head, "updated_at_ns": now_ns}

    def _get_namespace_epoch_locked(self, conn: sqlite3.Connection, ns: str) -> Dict[str, Any]:
        row = conn.execute(
            "SELECT epoch, head_sha256, updated_at_ns FROM lite_namespace_epochs WHERE namespace = ?",
            (ns,),
        ).fetchone()
        cnt_row = conn.execute(
            "SELECT COUNT(*) AS c FROM lite_items WHERE namespace = ? AND state = 'active'",
            (ns,),
        ).fetchone()
        return {
            "namespace": ns,
            "epoch": int(row["epoch"]) if row else 0,
            "head_sha256": str(row["head_sha256"]) if row else "",
            "updated_at_ns": int(row["updated_at_ns"]) if row else 0,
            "active_count": int(cnt_row["c"]) if cnt_row else 0,
            "available": True,
        }

    def get_namespace_epoch(self, namespace: str = "default") -> Dict[str, Any]:
        ns = _validate_namespace(namespace)
        conn = self._require_conn()
        with self._lock:
            return self._get_namespace_epoch_locked(conn, ns)

    def _store_namespace_lex_cache_locked(
        self, ns: str, epoch: int, all_active_items: Sequence[Mapping[str, Any]]
    ) -> _LexicalNamespaceIndex:
        """Store ONLY full-namespace active snapshot (never as_of or filtered subsets) and refuse stale overwrite."""
        existing = self._lex_cache.get(ns)
        if existing is not None and existing.epoch >= epoch:
            self._lex_cache.move_to_end(ns)
            return existing
        idx = _LexicalNamespaceIndex(epoch, all_active_items)
        if not self.crypto_enabled:
            self._lex_cache[ns] = idx
            self._lex_cache.move_to_end(ns)
            while len(self._lex_cache) > LEX_CACHE_MAX_ENTRIES:
                self._lex_cache.popitem(last=False)
        return idx

    # ------------------------------------------------------------------
    # Optional Embedding helper (disabled when crypto_enabled=True)
    # ------------------------------------------------------------------
    def _compute_embeddings(self, texts: Sequence[str]) -> Optional[Tuple[str, List[List[float]]]]:
        if not texts or self.crypto_enabled:
            return None
        if self._embed_fn is not None:
            vecs = self._embed_fn(list(texts))
            if len(vecs) != len(texts):
                raise PersonalLiteError("embed_fn returned mismatched vector count")
            return (self.embedding_model, vecs)
        if self.embedding_base_url and self.local_ml_mode != "embedded":
            url = (
                f"{self.embedding_base_url}/embeddings"
                if self.embedding_base_url.endswith("/v1")
                else f"{self.embedding_base_url}/v1/embeddings"
            )
            try:
                resp = _http_post_json_no_redirect(
                    url,
                    {"model": self.embedding_model, "input": list(texts)},
                    timeout_sec=8.0,
                    bearer_token=self._embedding_api_key,
                )
                data = resp.get("data")
                if isinstance(data, list) and len(data) == len(texts):
                    sorted_data = sorted(data, key=lambda d: int(d.get("index", 0)))
                    vecs = [list(map(float, entry["embedding"])) for entry in sorted_data]
                    model_id = str(resp.get("model") or self.embedding_model)
                    return (model_id, vecs)
            except Exception:
                if self.local_ml_mode == "off":
                    return None
        if self._local_embedder is not None:
            try:
                vecs = self._local_embedder.embed(list(texts))
                if vecs is not None and len(vecs) == len(texts):
                    tag = f"{self.embedding_model}:{self._local_embedder.backend_kind or 'local'}"
                    return (tag, vecs)
            except Exception:
                return None
        return None

    # ------------------------------------------------------------------
    # Write path: 1-step personal remember + multi-agent scoping + O(1) lineage hints
    # ------------------------------------------------------------------
    def remember(
        self,
        content: str,
        *,
        namespace: str = "default",
        memory_kind: str = "fact",
        valid_time: Optional[str] = None,
        subject_id: Optional[str] = None,
        agent_id: str = "default",
        session_id: Optional[str] = None,
        conversation_id: Optional[str] = None,
        visibility: str = "shared_local",
        metadata: Optional[Mapping[str, Any]] = None,
        supersedes_item_id: Optional[str] = None,
        contradicts_item_id: Optional[str] = None,
        request_id: Optional[str] = None,
        item_id: Optional[str] = None,
        detect_lineage_hints: bool = True,
    ) -> Dict[str, Any]:
        self._require_writable("remember")
        ns = _validate_namespace(namespace)
        kind = _validate_memory_kind(memory_kind)
        if not isinstance(content, str) or not content.strip():
            raise PersonalLiteValidationError("content must be a non-empty string")
        text = content.strip()
        if len(text) > MAX_CONTENT_CHARS:
            raise PersonalLiteValidationError(f"content exceeds {MAX_CONTENT_CHARS} chars")
        if text.startswith(_ENC_PREFIX):
            raise PersonalLiteValidationError("content must not start with internal encryption marker")

        if metadata is not None and not isinstance(metadata, Mapping):
            raise PersonalLiteValidationError("metadata must be a JSON object")
        meta_obj = dict(metadata or {})
        meta_json = json.dumps(meta_obj, ensure_ascii=False, sort_keys=True)
        if len(meta_json.encode("utf-8")) > MAX_METADATA_BYTES:
            raise PersonalLiteValidationError(f"metadata exceeds {MAX_METADATA_BYTES} bytes")

        vt = _parse_iso_utc(valid_time, field_name="valid_time")
        subj = _validate_optional_id(subject_id, field_name="subject_id")
        ag_id = _validate_id(agent_id, field_name="agent_id")
        sess_id = _validate_optional_id(session_id, field_name="session_id")
        conv_id = _validate_optional_id(conversation_id, field_name="conversation_id")
        vis = _validate_visibility(visibility)
        if vis == "conversation_private" and not conv_id:
            raise PersonalLiteValidationError("visibility='conversation_private' requires conversation_id")

        req_id = _validate_optional_id(request_id, field_name="request_id")
        sup_target = _validate_optional_id(supersedes_item_id, field_name="supersedes_item_id")
        con_target = _validate_optional_id(contradicts_item_id, field_name="contradicts_item_id")

        conn = self._require_conn()
        lineage_hints: List[Dict[str, Any]] = []
        with self._lock:
            iid = _validate_id(item_id, field_name="item_id") if item_id else str(uuid.uuid4())
            now = _now_utc_iso()
            digest = _sha256_text(text)

            # Fast pre-check before lineage hints computation (re-checked atomically inside BEGIN IMMEDIATE below)
            if req_id is not None:
                existing_pre = conn.execute(
                    "SELECT item_id, content_sha256, state, revision, visibility, agent_id, conversation_id "
                    "FROM lite_items WHERE namespace = ? AND request_id = ?",
                    (ns, req_id),
                ).fetchone()
                if existing_pre is not None:
                    if not _is_item_visible_to_viewer(
                        dict(existing_pre), viewer_agent_id=ag_id, conversation_id=conv_id
                    ):
                        raise PersonalLiteValidationError("request_id conflict")
                    return {
                        "ok": True,
                        "idempotent_replay": True,
                        "item_id": str(existing_pre["item_id"]),
                        "namespace": ns,
                        "state": str(existing_pre["state"]),
                        "revision": int(existing_pre["revision"]),
                        "content_sha256": str(existing_pre["content_sha256"]),
                    }

            # Compute advisory lineage hints (O(1) when _lex_cache warm; bounded scan when crypto/cold)
            if detect_lineage_hints and not sup_target and not con_target:
                pre_ep = self._get_namespace_epoch_locked(conn, ns)["epoch"]
                cached_lex = None if self.crypto_enabled else self._lex_cache.get(ns)
                if cached_lex is not None and cached_lex.epoch == pre_ep:
                    lex_idx = cached_lex
                elif not self.crypto_enabled:
                    prior_all = self._fetch_visible_items_locked(conn, ns, include_all_visibilities=True)
                    lex_idx = self._store_namespace_lex_cache_locked(ns, pre_ep, prior_all) if prior_all else None
                else:
                    # Bounded recent scan in crypto mode (never cached in RAM)
                    prior_bounded = self._fetch_visible_items_locked(
                        conn, ns, include_all_visibilities=True, max_rows=LINEAGE_UNCACHED_SCAN_LIMIT
                    )
                    lex_idx = _LexicalNamespaceIndex(pre_ep, prior_bounded) if prior_bounded else None

                if lex_idx is not None and lex_idx.doc_count > 0:
                    prior_rels = self._active_relations_snapshot(conn, ns)
                    if prior_rels:
                        rel_endpoints = {str(r["source_id"]) for r in prior_rels} | {
                            str(r["target_id"]) for r in prior_rels
                        }
                        vis_rel_ids = {
                            rid
                            for rid in rel_endpoints
                            if (it := lex_idx.items_by_id.get(rid)) is not None
                            and _is_item_visible_to_viewer(
                                it, viewer_agent_id=ag_id, conversation_id=conv_id
                            )
                        }
                        sup_ids, _, _ = self._compute_c1_flags(
                            _filter_relations_for_visible(prior_rels, vis_rel_ids)
                        )
                    else:
                        sup_ids = set()
                    lineage_hints = lex_idx.lineage_candidates(
                        text,
                        exclude_ids={iid},
                        superseded_ids=sup_ids,
                        viewer_agent_id=ag_id,
                        conversation_id=conv_id,
                        preferred_kind=kind,
                    )

            with self._write_tx(conn):
                if req_id is not None:
                    existing_tx = conn.execute(
                        "SELECT item_id, content_sha256, state, revision, visibility, agent_id, conversation_id "
                        "FROM lite_items WHERE namespace = ? AND request_id = ?",
                        (ns, req_id),
                    ).fetchone()
                    if existing_tx is not None:
                        if not _is_item_visible_to_viewer(
                            dict(existing_tx), viewer_agent_id=ag_id, conversation_id=conv_id
                        ):
                            raise PersonalLiteValidationError("request_id conflict")
                        return {
                            "ok": True,
                            "idempotent_replay": True,
                            "item_id": str(existing_tx["item_id"]),
                            "namespace": ns,
                            "state": str(existing_tx["state"]),
                            "revision": int(existing_tx["revision"]),
                            "content_sha256": str(existing_tx["content_sha256"]),
                        }
                if conn.execute("SELECT 1 FROM lite_items WHERE item_id = ?", (iid,)).fetchone() is not None:
                    raise PersonalLiteValidationError(f"Duplicate item_id: {iid}")

                for target_id in (sup_target, con_target):
                    if target_id is None:
                        continue
                    if target_id == iid:
                        raise PersonalLiteValidationError("Self-referential relation is forbidden")
                    trow = conn.execute(
                        "SELECT namespace, state, visibility, agent_id, conversation_id FROM lite_items WHERE item_id = ?",
                        (target_id,),
                    ).fetchone()
                    if trow is None:
                        raise PersonalLiteValidationError(f"Relation target not found: {target_id}")
                    if str(trow["namespace"]) != ns:
                        raise PersonalLiteValidationError("Cross-namespace relations are forbidden")
                    if str(trow["state"]) != "active":
                        raise PersonalLiteValidationError(f"Relation target is not active: {target_id}")
                    if not _is_item_visible_to_viewer(dict(trow), viewer_agent_id=ag_id, conversation_id=conv_id):
                        raise PersonalLiteValidationError(f"Relation target not found: {target_id}")
                    _validate_relation_visibility_compatibility(
                        vis, ag_id, conv_id,
                        str(trow["visibility"] or "shared_local"),
                        str(trow["agent_id"] or "default"),
                        trow["conversation_id"],
                    )

                dek_id: Optional[str] = None
                stored_content = text
                stored_meta = meta_json
                if self.crypto_enabled:
                    dek_id, key = self._ensure_dek(conn, scope_type="item", scope_ref=f"{ns}:{iid}")
                    stored_content = self._encrypt_text(
                        text, dek_id=dek_id, key=key, aad=self._aad_for(ns, iid, "content")
                    )
                    stored_meta = self._encrypt_text(
                        meta_json, dek_id=dek_id, key=key, aad=self._aad_for(ns, iid, "meta")
                    )

                conn.execute(
                    """
                    INSERT INTO lite_items(
                        item_id, namespace, memory_kind, state, content, content_sha256,
                        valid_time, created_at, updated_at, revision, subject_id, dek_id,
                        metadata_json, request_id, agent_id, session_id, conversation_id, visibility
                    ) VALUES (?, ?, ?, 'active', ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        iid, ns, kind, stored_content, digest, vt, now, now, subj, dek_id,
                        stored_meta, req_id, ag_id, sess_id, conv_id, vis,
                    ),
                )
                if self._fts5_enabled and not self.crypto_enabled and vis == "shared_local":
                    meta_fts = _extract_searchable_meta_text(meta_obj)
                    fts_text = f"{text}\n{meta_fts}" if meta_fts else text
                    conn.execute(
                        "INSERT INTO lite_items_fts(item_id, namespace, content) VALUES (?, ?, ?)",
                        (iid, ns, _fts5_augment_camel_tokens(fts_text)),
                    )

                created_relations: List[Dict[str, Any]] = []
                if sup_target:
                    rel = self._insert_relation_locked(conn, ns, "SUPERSEDES", iid, sup_target, now=now)
                    created_relations.append(rel)
                if con_target:
                    rel = self._insert_relation_locked(conn, ns, "CONTRADICTS", iid, con_target, now=now)
                    created_relations.append(rel)

                if sess_id:
                    conn.execute(
                        "UPDATE lite_sessions SET last_seen_at = ? WHERE session_id = ? AND namespace = ? AND agent_id = ?",
                        (now, sess_id, ns, ag_id),
                    )

                # Keep _lex_cache & _bm25_cache warm incrementally when unencrypted and contiguous (O(1) write!)
                existing_lex = None if self.crypto_enabled else self._lex_cache.get(ns)
                existing_bm25 = None if self.crypto_enabled else self._bm25_cache.get(ns)
                epoch_info = self._bump_epoch_locked(conn, ns, f"remember:{iid}:{digest[:12]}", clear_lex=False)

            # Update _lex_cache & _bm25_cache ONLY after COMMIT succeeds (still inside self._lock)
            if existing_lex is not None and existing_lex.epoch == epoch_info["prev_epoch"]:
                existing_lex.add_item_incremental(
                    {
                        "item_id": iid,
                        "doc_id": iid,
                        "namespace": ns,
                        "memory_kind": kind,
                        "agent_id": ag_id,
                        "session_id": sess_id,
                        "conversation_id": conv_id,
                        "visibility": vis,
                        "state": "active",
                        "content": text,
                        "content_sha256": digest,
                        "valid_time": vt,
                        "created_at": now,
                        "updated_at": now,
                        "revision": 1,
                        "subject_id": subj,
                        "metadata": meta_obj,
                    },
                    epoch_info["epoch"],
                )
            else:
                self._lex_cache.pop(ns, None)
            if existing_bm25 is not None and existing_bm25[0] == epoch_info["prev_epoch"]:
                meta_bm25 = _extract_searchable_meta_text(meta_obj)
                existing_bm25[1].upsert(iid, f"{text}\n{meta_bm25}" if meta_bm25 else text)
                self._bm25_cache[ns] = (epoch_info["epoch"], existing_bm25[1])
                self._bm25_cache.move_to_end(ns)
            else:
                self._bm25_cache.pop(ns, None)

        embedded = False
        emb_result = self._compute_embeddings([text])
        if emb_result is not None:
            model_id, vecs = emb_result
            if vecs and vecs[0]:
                blob = _pack_f32_vector(vecs[0])
                with self._lock:
                    if self._conn is not None:
                        with self._write_tx(self._conn):
                            cur_row = self._conn.execute(
                                "SELECT state FROM lite_items WHERE item_id = ?", (iid,)
                            ).fetchone()
                            if cur_row is not None and str(cur_row["state"]) == "active":
                                self._conn.execute(
                                    """
                                    INSERT INTO lite_vectors(item_id, namespace, model_id, dim, vec_blob, updated_at)
                                    VALUES (?, ?, ?, ?, ?, ?)
                                    ON CONFLICT(item_id) DO UPDATE SET
                                        model_id = excluded.model_id,
                                        dim = excluded.dim,
                                        vec_blob = excluded.vec_blob,
                                        updated_at = excluded.updated_at
                                    """,
                                    (iid, ns, model_id, len(vecs[0]), sqlite3.Binary(blob), _now_utc_iso()),
                                )
                                embedded = True

        return {
            "ok": True,
            "idempotent_replay": False,
            "item_id": iid,
            "namespace": ns,
            "memory_kind": kind,
            "agent_id": ag_id,
            "session_id": sess_id,
            "conversation_id": conv_id,
            "visibility": vis,
            "state": "active",
            "revision": 1,
            "valid_time": vt,
            "content_sha256": digest,
            "encrypted": self.crypto_enabled,
            "embedded": embedded,
            "relations": created_relations,
            "possible_supersedes_candidates": lineage_hints,
            "namespace_epoch": epoch_info["epoch"],
        }

    def ingest_document(
        self,
        text: str,
        *,
        doc_id: str,
        title: str,
        doc_type: str = "document",
        namespace: str = "default",
        valid_time: Optional[str] = None,
        subject_id: Optional[str] = None,
        agent_id: str = "default",
        session_id: Optional[str] = None,
        conversation_id: Optional[str] = None,
        visibility: str = "shared_local",
        chunk_words: int = 250,
        overlap_words: int = 50,
        include_overview: bool = True,
        supersedes_item_ids: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        """Contextual + Hierarchical R&D document ingestor (papers, patents, wikis, simulations).

        Chunks `text` with contextual headers (`Doc`, `Type`, `Section`, `Chunk`, `Entities`)
        plus an extractive `synthesis` overview node, storing structural metadata for 1-2 hop expansion.
        """
        corpus_mod = self._load_corpus_rag_module()
        records = corpus_mod.build_contextual_document_chunks(
            text,
            doc_id=doc_id,
            title=title,
            doc_type=doc_type,
            chunk_words=chunk_words,
            overlap_words=overlap_words,
            include_overview=include_overview,
        )
        if not records:
            raise PersonalLiteValidationError("text produced zero non-empty chunks")

        chunk_ids: List[str] = []
        overview_id: Optional[str] = None
        for rec in records:
            res = self.remember(
                rec["content"],
                namespace=namespace,
                memory_kind=rec["memory_kind"],
                valid_time=valid_time,
                subject_id=subject_id,
                agent_id=agent_id,
                session_id=session_id,
                conversation_id=conversation_id,
                visibility=visibility,
                metadata=rec["metadata"],
                detect_lineage_hints=False,
            )
            if rec["metadata"].get("is_overview"):
                overview_id = res["item_id"]
            else:
                chunk_ids.append(res["item_id"])

        anchor_id = overview_id or (chunk_ids[0] if chunk_ids else None)
        superseded_links: List[str] = []
        if anchor_id and supersedes_item_ids:
            for old_id in supersedes_item_ids:
                oid = str(old_id or "").strip()
                if oid and oid != anchor_id:
                    self.link_relation(
                        source_id=anchor_id,
                        target_id=oid,
                        rel_type="SUPERSEDES",
                        namespace=namespace,
                        viewer_agent_id=agent_id,
                        conversation_id=conversation_id,
                    )
                    superseded_links.append(oid)

        return {
            "ok": True,
            "doc_id": doc_id,
            "title": title,
            "doc_type": doc_type,
            "namespace": namespace,
            "chunk_count": len(chunk_ids),
            "chunk_item_ids": chunk_ids,
            "overview_item_id": overview_id,
            "superseded_links": superseded_links,
        }

    # ------------------------------------------------------------------
    # Local Multi-Session & Multi-Conversation Registry (strict ownership)
    # ------------------------------------------------------------------
    def upsert_session(
        self,
        *,
        session_id: str,
        conversation_id: str,
        agent_id: str = "default",
        namespace: str = "default",
        title: str = "",
        working_state: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        sid = _validate_id(session_id, field_name="session_id")
        cid = _validate_id(conversation_id, field_name="conversation_id")
        aid = _validate_id(agent_id, field_name="agent_id")
        ns = _validate_namespace(namespace)
        clean_title = str(title or "").strip()[:200]
        if clean_title.startswith(_ENC_PREFIX):
            raise PersonalLiteValidationError("title must not start with internal encryption marker")
        ws_norm = _validate_working_state_local(working_state)

        conn = self._require_conn()
        with self._lock:
            with self._write_tx(conn):
                existing = conn.execute(
                    "SELECT namespace, agent_id FROM lite_sessions WHERE session_id = ?",
                    (sid,),
                ).fetchone()
                if existing is not None:
                    if str(existing["namespace"]) != ns or str(existing["agent_id"]) != aid:
                        raise PersonalLiteValidationError(
                            "session_id belongs to another namespace or agent"
                        )

                now = _now_utc_iso()
                ep = self._get_namespace_epoch_locked(conn, ns)["epoch"]
                stored_title = clean_title
                raw_ws = json.dumps(ws_norm, ensure_ascii=False, sort_keys=True) if ws_norm is not None else None
                stored_ws = raw_ws
                if self.crypto_enabled:
                    dek_id, key = self._ensure_dek(conn, scope_type="session", scope_ref=f"{ns}:{sid}")
                    if clean_title:
                        stored_title = self._encrypt_text(
                            clean_title, dek_id=dek_id, key=key, aad=self._aad_for(ns, f"session:{sid}", "title")
                        )
                    if raw_ws is not None:
                        stored_ws = self._encrypt_text(
                            raw_ws, dek_id=dek_id, key=key, aad=self._aad_for(ns, f"session:{sid}", "ws")
                        )
                conn.execute(
                    """
                    INSERT INTO lite_sessions(
                        session_id, namespace, agent_id, conversation_id, title, status,
                        working_state_json, source_epoch, created_at, last_seen_at
                    ) VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)
                    ON CONFLICT(session_id) DO UPDATE SET
                        conversation_id = excluded.conversation_id,
                        title = excluded.title,
                        status = 'active',
                        working_state_json = COALESCE(excluded.working_state_json, lite_sessions.working_state_json),
                        source_epoch = excluded.source_epoch,
                        last_seen_at = excluded.last_seen_at,
                        closed_at = NULL
                    """,
                    (sid, ns, aid, cid, stored_title, stored_ws, ep, now, now),
                )
        return {
            "ok": True,
            "action": "upsert_session",
            "session_id": sid,
            "conversation_id": cid,
            "agent_id": aid,
            "namespace": ns,
            "title": clean_title,
            "status": "active",
            "working_state": ws_norm,
            "source_epoch": ep,
            "last_seen_at": now,
        }

    def close_session(
        self, *, session_id: str, namespace: str = "default", viewer_agent_id: Optional[str] = None
    ) -> Dict[str, Any]:
        sid = _validate_id(session_id, field_name="session_id")
        ns = _validate_namespace(namespace)
        viewer = _validate_optional_id(viewer_agent_id, field_name="viewer_agent_id")
        conn = self._require_conn()
        with self._lock:
            with self._write_tx(conn):
                now = _now_utc_iso()
                if viewer is not None:
                    cur = conn.execute(
                        "UPDATE lite_sessions SET status = 'closed', closed_at = ?, last_seen_at = ? "
                        "WHERE session_id = ? AND namespace = ? AND agent_id = ?",
                        (now, now, sid, ns, viewer),
                    )
                else:
                    cur = conn.execute(
                        "UPDATE lite_sessions SET status = 'closed', closed_at = ?, last_seen_at = ? "
                        "WHERE session_id = ? AND namespace = ?",
                        (now, now, sid, ns),
                    )
                updated = int(cur.rowcount)
        return {
            "ok": updated > 0,
            "action": "close_session",
            "session_id": sid,
            "namespace": ns,
            "status": "closed" if updated > 0 else "not_found",
        }

    def list_sessions(
        self,
        *,
        namespace: str = "default",
        agent_id: Optional[str] = None,
        conversation_id: Optional[str] = None,
        viewer_agent_id: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 50,
    ) -> Dict[str, Any]:
        ns = _validate_namespace(namespace)
        ag = _validate_optional_id(agent_id, field_name="agent_id")
        conv = _validate_optional_id(conversation_id, field_name="conversation_id")
        viewer = _validate_optional_id(viewer_agent_id, field_name="viewer_agent_id")
        cap = _validate_strict_int(limit, field_name="limit", lo=1, hi=200)

        # Enforce agent isolation when viewer_agent_id is specified
        if viewer is not None:
            if ag is not None and ag != viewer:
                return {
                    "ok": True,
                    "action": "sessions",
                    "namespace": ns,
                    "count": 0,
                    "current_epoch": self.get_namespace_epoch(ns)["epoch"],
                    "sessions": [],
                }
            eff_agent = viewer
        else:
            eff_agent = ag

        clauses = ["namespace = ?"]
        params: List[Any] = [ns]
        if eff_agent is not None:
            clauses.append("agent_id = ?")
            params.append(eff_agent)
        if conv is not None:
            clauses.append("conversation_id = ?")
            params.append(conv)
        if status is not None:
            st = str(status).strip().lower()
            if st not in ALLOWED_SESSION_STATUSES:
                raise PersonalLiteValidationError(f"Invalid session status {status!r}")
            clauses.append("status = ?")
            params.append(st)

        conn = self._require_conn()
        with self._lock:
            rows = conn.execute(
                f"SELECT * FROM lite_sessions WHERE {' AND '.join(clauses)} ORDER BY last_seen_at DESC LIMIT ?",
                (*params, cap),
            ).fetchall()
            ep_now = self._get_namespace_epoch_locked(conn, ns)["epoch"]
            sessions: List[Dict[str, Any]] = []
            for r in rows:
                sid = str(r["session_id"])
                try:
                    title = self._decrypt_text(
                        conn, str(r["title"] or ""), aad=self._aad_for(ns, f"session:{sid}", "title")
                    )
                    ws_val = None
                    if r["working_state_json"]:
                        dec_ws = self._decrypt_text(
                            conn, str(r["working_state_json"]), aad=self._aad_for(ns, f"session:{sid}", "ws")
                        )
                        ws_val = json.loads(dec_ws)
                except PersonalLiteKeyDestroyedError:
                    continue
                src_ep = int(r["source_epoch"])
                sessions.append({
                    "session_id": sid,
                    "namespace": ns,
                    "agent_id": str(r["agent_id"]),
                    "conversation_id": str(r["conversation_id"]),
                    "title": title,
                    "status": str(r["status"]),
                    "working_state": ws_val,
                    "source_epoch": src_ep,
                    "freshness": "fresh" if src_ep == ep_now else "stale",
                    "created_at": str(r["created_at"]),
                    "last_seen_at": str(r["last_seen_at"]),
                    "closed_at": r["closed_at"],
                })
        return {
            "ok": True,
            "action": "sessions",
            "namespace": ns,
            "count": len(sessions),
            "current_epoch": ep_now,
            "sessions": sessions,
        }

    # ------------------------------------------------------------------
    # Local Multi-Agent Pull Handoff Inbox (Zero-Socket SQLite WAL)
    # ------------------------------------------------------------------
    def post_handoff(
        self,
        *,
        from_agent: str,
        to_agent: str,
        topic: str,
        summary: str,
        namespace: str = "default",
        conversation_id: Optional[str] = None,
        session_id: Optional[str] = None,
        item_ids: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        ns = _validate_namespace(namespace)
        fa = _validate_id(from_agent, field_name="from_agent")
        ta = _validate_id(to_agent, field_name="to_agent")
        if ta == "*":
            raise PersonalLiteValidationError("Wildcard to_agent='*' is forbidden")
        clean_topic = str(topic or "").strip()[:160]
        if not clean_topic:
            raise PersonalLiteValidationError("topic must be non-empty")
        if clean_topic.startswith(_ENC_PREFIX):
            raise PersonalLiteValidationError("topic must not start with internal encryption marker")
        clean_summary = str(summary or "").strip()
        if not clean_summary:
            raise PersonalLiteValidationError("summary must be non-empty")
        if len(clean_summary) > MAX_HANDOFF_SUMMARY_CHARS:
            raise PersonalLiteValidationError(f"summary exceeds {MAX_HANDOFF_SUMMARY_CHARS} chars")
        if clean_summary.startswith(_ENC_PREFIX):
            raise PersonalLiteValidationError("summary must not start with internal encryption marker")
        conv = _validate_optional_id(conversation_id, field_name="conversation_id")
        sess = _validate_optional_id(session_id, field_name="session_id")
        if item_ids is not None and not isinstance(item_ids, list):
            raise PersonalLiteValidationError("item_ids must be a list of active item_id strings")
        validated_ids = [_validate_id(x, field_name="item_id") for x in (item_ids or [])]
        summary_sha = _sha256_text(clean_summary)

        conn = self._require_conn()
        with self._lock:
            with self._write_tx(conn):
                for iid in validated_ids:
                    row = conn.execute(
                        "SELECT namespace, state, visibility, agent_id, conversation_id FROM lite_items WHERE item_id = ?",
                        (iid,),
                    ).fetchone()
                    if row is None or str(row["namespace"]) != ns or str(row["state"]) != "active":
                        raise PersonalLiteValidationError(f"Handoff item_id must be active in {ns}: {iid}")
                    row_d = dict(row)
                    # BOTH sender (fa) and recipient (ta) must be permitted to view referenced item
                    if not _is_item_visible_to_viewer(row_d, viewer_agent_id=fa, conversation_id=conv):
                        raise PersonalLiteValidationError(f"Handoff item_id not accessible to sender: {iid}")
                    if not _is_item_visible_to_viewer(row_d, viewer_agent_id=ta, conversation_id=conv):
                        raise PersonalLiteValidationError(
                            f"Cannot reference private item {iid} in handoff to {ta}"
                        )
                now = _now_utc_iso()
                stored_topic = clean_topic
                stored_summary = clean_summary
                if self.crypto_enabled:
                    dek_id, key = self._ensure_dek(conn, scope_type="handoff", scope_ref=f"{ns}:{fa}:{ta}")
                    stored_topic = self._encrypt_text(
                        clean_topic,
                        dek_id=dek_id,
                        key=key,
                        aad=self._aad_for(ns, f"handoff_topic:{fa}->{ta}", summary_sha[:16]),
                    )
                    stored_summary = self._encrypt_text(
                        clean_summary,
                        dek_id=dek_id,
                        key=key,
                        aad=self._aad_for(ns, f"handoff:{fa}->{ta}", summary_sha[:16]),
                    )
                cur = conn.execute(
                    """
                    INSERT INTO lite_agent_inbox(
                        namespace, from_agent, to_agent, conversation_id, session_id,
                        topic, summary, summary_sha256, item_ids_json, state, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'unread', ?)
                    """,
                    (
                        ns, fa, ta, conv, sess, stored_topic, stored_summary,
                        summary_sha, json.dumps(validated_ids, ensure_ascii=False), now,
                    ),
                )
                seq = int(cur.lastrowid)
        return {
            "ok": True,
            "action": "post_handoff",
            "seq": seq,
            "namespace": ns,
            "from_agent": fa,
            "to_agent": ta,
            "conversation_id": conv,
            "session_id": sess,
            "topic": clean_topic,
            "summary_sha256": summary_sha,
            "item_ids": validated_ids,
            "created_at": now,
        }

    def poll_handoffs(
        self,
        *,
        to_agent: str,
        namespace: str = "default",
        after_seq: int = 0,
        from_agent: Optional[str] = None,
        conversation_id: Optional[str] = None,
        ack_up_to_seq: Optional[int] = None,
        limit: int = 20,
    ) -> Dict[str, Any]:
        ns = _validate_namespace(namespace)
        ta = _validate_id(to_agent, field_name="to_agent")
        after = _validate_strict_int(after_seq, field_name="after_seq", lo=0, hi=2_000_000_000)
        cap = _validate_strict_int(limit, field_name="limit", lo=1, hi=100)
        fa = _validate_optional_id(from_agent, field_name="from_agent")
        conv = _validate_optional_id(conversation_id, field_name="conversation_id")
        ack_seq = (
            _validate_strict_int(ack_up_to_seq, field_name="ack_up_to_seq", lo=0, hi=2_000_000_000)
            if ack_up_to_seq is not None
            else None
        )

        conn = self._require_conn()
        with self._lock:
            acked_count = 0
            if ack_seq is not None and ack_seq > 0:
                ack_clauses = ["namespace = ?", "to_agent = ?", "seq <= ?", "state = 'unread'"]
                ack_params: List[Any] = [_now_utc_iso(), ns, ta, ack_seq]
                if fa is not None:
                    ack_clauses.append("from_agent = ?")
                    ack_params.append(fa)
                if conv is not None:
                    ack_clauses.append("conversation_id = ?")
                    ack_params.append(conv)
                with self._write_tx(conn):
                    cur = conn.execute(
                        f"UPDATE lite_agent_inbox SET state = 'acked', acked_at = ? "
                        f"WHERE {' AND '.join(ack_clauses)}",
                        tuple(ack_params),
                    )
                    acked_count = int(cur.rowcount)

            clauses = ["namespace = ?", "to_agent = ?", "seq > ?"]
            params: List[Any] = [ns, ta, after]
            if fa is not None:
                clauses.append("from_agent = ?")
                params.append(fa)
            if conv is not None:
                clauses.append("conversation_id = ?")
                params.append(conv)

            rows = conn.execute(
                f"SELECT * FROM lite_agent_inbox WHERE {' AND '.join(clauses)} ORDER BY seq ASC LIMIT ?",
                (*params, cap),
            ).fetchall()
            events: List[Dict[str, Any]] = []
            max_seq = after
            for r in rows:
                seq_i = int(r["seq"])
                max_seq = max(max_seq, seq_i)
                sha_i = str(r["summary_sha256"])
                try:
                    dec_topic = self._decrypt_text(
                        conn,
                        str(r["topic"]),
                        aad=self._aad_for(ns, f"handoff_topic:{r['from_agent']}->{ta}", sha_i[:16]),
                    )
                    dec_summary = self._decrypt_text(
                        conn,
                        str(r["summary"]),
                        aad=self._aad_for(ns, f"handoff:{r['from_agent']}->{ta}", sha_i[:16]),
                    )
                except PersonalLiteKeyDestroyedError:
                    continue
                events.append({
                    "seq": seq_i,
                    "namespace": ns,
                    "from_agent": str(r["from_agent"]),
                    "to_agent": ta,
                    "conversation_id": r["conversation_id"],
                    "session_id": r["session_id"],
                    "topic": dec_topic,
                    "summary": dec_summary,
                    "summary_sha256": sha_i,
                    "item_ids": json.loads(r["item_ids_json"] or "[]"),
                    "state": str(r["state"]),
                    "created_at": str(r["created_at"]),
                    "acked_at": r["acked_at"],
                })
        return {
            "ok": True,
            "action": "poll_handoffs",
            "namespace": ns,
            "to_agent": ta,
            "after_seq": after,
            "next_seq": max_seq,
            "acked_count": acked_count,
            "count": len(events),
            "events": events,
        }

    # ------------------------------------------------------------------
    # Relations (SUPERSEDES / CONTRADICTS) — N-hop cycle-free, visibility-safe
    # ------------------------------------------------------------------
    def _insert_relation_locked(
        self,
        conn: sqlite3.Connection,
        namespace: str,
        rel_type: str,
        source_id: str,
        target_id: str,
        *,
        reason: Optional[str] = None,
        now: Optional[str] = None,
    ) -> Dict[str, Any]:
        ts = now or _now_utc_iso()
        if source_id == target_id:
            raise PersonalLiteValidationError("Self-referential relation is forbidden")
        if rel_type == "SUPERSEDES":
            cyc = conn.execute(
                """
                WITH RECURSIVE reach(node_id) AS (
                    SELECT target_id FROM lite_relations
                    WHERE namespace = ? AND rel_type = 'SUPERSEDES' AND state = 'active' AND source_id = ?
                    UNION
                    SELECT r.target_id FROM lite_relations r
                    JOIN reach ON r.source_id = reach.node_id
                    WHERE r.namespace = ? AND r.rel_type = 'SUPERSEDES' AND r.state = 'active'
                )
                SELECT 1 FROM reach WHERE node_id = ? LIMIT 1
                """,
                (namespace, target_id, namespace, source_id),
            ).fetchone()
            if cyc is not None:
                raise PersonalLiteValidationError("Cyclic SUPERSEDES relation is forbidden")

        existing = conn.execute(
            """
            SELECT rel_id FROM lite_relations
            WHERE namespace = ? AND rel_type = ? AND state = 'active'
              AND source_id = ? AND target_id = ?
            """,
            (namespace, rel_type, source_id, target_id),
        ).fetchone()
        if existing is not None:
            return {
                "rel_id": str(existing["rel_id"]),
                "rel_type": rel_type,
                "source_id": source_id,
                "target_id": target_id,
                "already_active": True,
            }
        rel_id = f"rel_{uuid.uuid4().hex[:16]}"
        stored_reason = None if self.crypto_enabled else reason
        conn.execute(
            """
            INSERT INTO lite_relations(rel_id, namespace, rel_type, source_id, target_id, state, reason, created_at)
            VALUES (?, ?, ?, ?, ?, 'active', ?, ?)
            """,
            (rel_id, namespace, rel_type, source_id, target_id, stored_reason, ts),
        )
        return {
            "rel_id": rel_id,
            "rel_type": rel_type,
            "source_id": source_id,
            "target_id": target_id,
            "already_active": False,
        }

    def link_relation(
        self,
        *,
        source_id: str,
        target_id: str,
        rel_type: str,
        namespace: str = "default",
        viewer_agent_id: Optional[str] = None,
        conversation_id: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> Dict[str, Any]:
        ns = _validate_namespace(namespace)
        src = _validate_id(source_id, field_name="source_id")
        tgt = _validate_id(target_id, field_name="target_id")
        rtype = _validate_rel_type(rel_type)
        viewer = _validate_optional_id(viewer_agent_id, field_name="viewer_agent_id")
        conv = _validate_optional_id(conversation_id, field_name="conversation_id")
        conn = self._require_conn()
        with self._lock:
            with self._write_tx(conn):
                rows_map: Dict[str, Dict[str, Any]] = {}
                for iid in (src, tgt):
                    row = conn.execute(
                        "SELECT namespace, state, visibility, agent_id, conversation_id FROM lite_items WHERE item_id = ?",
                        (iid,),
                    ).fetchone()
                    if row is None:
                        raise PersonalLiteValidationError(f"Item not found: {iid}")
                    row_d = dict(row)
                    if str(row_d["namespace"]) != ns:
                        raise PersonalLiteValidationError("Cross-namespace relation is forbidden")
                    if not _is_item_visible_to_viewer(row_d, viewer_agent_id=viewer, conversation_id=conv):
                        raise PersonalLiteValidationError(f"Item not found: {iid}")
                    if str(row_d["state"]) != "active":
                        raise PersonalLiteValidationError(f"Item must be active to link: {iid}")
                    rows_map[iid] = row_d
                _validate_relation_visibility_compatibility(
                    str(rows_map[src]["visibility"] or "shared_local"),
                    str(rows_map[src]["agent_id"] or "default"),
                    rows_map[src]["conversation_id"],
                    str(rows_map[tgt]["visibility"] or "shared_local"),
                    str(rows_map[tgt]["agent_id"] or "default"),
                    rows_map[tgt]["conversation_id"],
                )
                rel = self._insert_relation_locked(conn, ns, rtype, src, tgt, reason=reason)
                epoch_info = self._bump_epoch_locked(conn, ns, f"link:{rtype}:{src}:{tgt}")
        rel["ok"] = True
        rel["namespace"] = ns
        rel["namespace_epoch"] = epoch_info["epoch"]
        return rel

    def unlink_relation(
        self,
        *,
        source_id: str,
        target_id: str,
        rel_type: str,
        namespace: str = "default",
        viewer_agent_id: Optional[str] = None,
        conversation_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        ns = _validate_namespace(namespace)
        src = _validate_id(source_id, field_name="source_id")
        tgt = _validate_id(target_id, field_name="target_id")
        rtype = _validate_rel_type(rel_type)
        viewer = _validate_optional_id(viewer_agent_id, field_name="viewer_agent_id")
        conv = _validate_optional_id(conversation_id, field_name="conversation_id")
        conn = self._require_conn()
        with self._lock:
            with self._write_tx(conn):
                for iid in (src, tgt):
                    row = conn.execute(
                        "SELECT namespace, visibility, agent_id, conversation_id FROM lite_items WHERE item_id = ?",
                        (iid,),
                    ).fetchone()
                    if row is None or str(row["namespace"]) != ns or not _is_item_visible_to_viewer(
                        dict(row), viewer_agent_id=viewer, conversation_id=conv
                    ):
                        return {"ok": False, "error": "not_found", "unlinked_count": 0}
                now = _now_utc_iso()
                cur = conn.execute(
                    """
                    UPDATE lite_relations
                    SET state = 'unlinked', unlinked_at = ?
                    WHERE namespace = ? AND rel_type = ? AND source_id = ? AND target_id = ? AND state = 'active'
                    """,
                    (now, ns, rtype, src, tgt),
                )
                unlinked_count = int(cur.rowcount)
                if unlinked_count > 0:
                    epoch_info = self._bump_epoch_locked(conn, ns, f"unlink:{rtype}:{src}:{tgt}")
                else:
                    epoch_info = self._get_namespace_epoch_locked(conn, ns)
        return {
            "ok": True,
            "namespace": ns,
            "rel_type": rtype,
            "source_id": src,
            "target_id": tgt,
            "unlinked_count": unlinked_count,
            "namespace_epoch": epoch_info["epoch"],
        }

    # ------------------------------------------------------------------
    # Active relation flags (2-pass C1-Read) & State DAG projection
    # ------------------------------------------------------------------
    def _active_relations_snapshot(
        self,
        conn: sqlite3.Connection,
        namespace: str,
        *,
        as_of_iso: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        if as_of_iso is None:
            rows = conn.execute(
                """
                SELECT r.rel_id, r.rel_type, r.source_id, r.target_id, r.reason, r.created_at
                FROM lite_relations r
                JOIN lite_items s ON s.item_id = r.source_id
                JOIN lite_items t ON t.item_id = r.target_id
                WHERE r.namespace = ? AND r.state = 'active'
                  AND s.namespace = ? AND s.state = 'active'
                  AND t.namespace = ? AND t.state = 'active'
                ORDER BY r.created_at ASC, r.rel_id ASC
                """,
                (namespace, namespace, namespace),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT r.rel_id, r.rel_type, r.source_id, r.target_id, r.reason, r.created_at
                FROM lite_relations r
                JOIN lite_items s ON s.item_id = r.source_id
                JOIN lite_items t ON t.item_id = r.target_id
                WHERE r.namespace = ?
                  AND r.created_at <= ?
                  AND (r.unlinked_at IS NULL OR r.unlinked_at > ?)
                  AND s.namespace = ? AND s.created_at <= ? AND s.state != 'purged'
                  AND (s.revoked_at IS NULL OR s.revoked_at > ?)
                  AND t.namespace = ? AND t.created_at <= ? AND t.state != 'purged'
                  AND (t.revoked_at IS NULL OR t.revoked_at > ?)
                ORDER BY r.created_at ASC, r.rel_id ASC
                """,
                (
                    namespace,
                    as_of_iso,
                    as_of_iso,
                    namespace,
                    as_of_iso,
                    as_of_iso,
                    namespace,
                    as_of_iso,
                    as_of_iso,
                ),
            ).fetchall()
        return [dict(r) for r in rows]

    def _compute_c1_flags(
        self,
        relations: Sequence[Mapping[str, Any]],
    ) -> Tuple[Set[str], Set[str], Dict[str, Set[str]]]:
        superseded_targets: Set[str] = set()
        for rel in relations:
            if str(rel["rel_type"]) == "SUPERSEDES":
                superseded_targets.add(str(rel["target_id"]))
        contradicted_ids: Set[str] = set()
        contradiction_peers: Dict[str, Set[str]] = {}
        for rel in relations:
            if str(rel["rel_type"]) == "CONTRADICTS":
                src = str(rel["source_id"])
                tgt = str(rel["target_id"])
                if src in superseded_targets or tgt in superseded_targets:
                    continue
                contradicted_ids.add(src)
                contradicted_ids.add(tgt)
                contradiction_peers.setdefault(src, set()).add(tgt)
                contradiction_peers.setdefault(tgt, set()).add(src)
        return superseded_targets, contradicted_ids, contradiction_peers

    def _build_state_dag_locked(
        self,
        conn: sqlite3.Connection,
        ns: str,
        items_by_id: Mapping[str, Dict[str, Any]],
        rels: Sequence[Mapping[str, Any]],
        *,
        as_of_iso: Optional[str],
        seed_item_ids: Optional[Sequence[str]],
        max_hops: int,
        max_nodes: int,
        allow_extended_hops: bool = False,
    ) -> Dict[str, Any]:
        hops = _validate_strict_int(max_hops, field_name="max_hops", lo=0, hi=(16 if allow_extended_hops else 3))
        cap_nodes = _validate_strict_int(max_nodes, field_name="max_nodes", lo=1, hi=MAX_DAG_NODES)

        visible_rels = _filter_relations_for_visible(rels, set(items_by_id.keys()))
        if seed_item_ids:
            ordered_seeds: List[str] = []
            seen_seed: Set[str] = set()
            for x in seed_item_ids:
                sx = str(x)
                if sx in items_by_id and sx not in seen_seed:
                    ordered_seeds.append(sx)
                    seen_seed.add(sx)
            selected: List[str] = ordered_seeds[:cap_nodes]
            selected_set: Set[str] = set(selected)
            frontier: Set[str] = set(selected)
            adj: Dict[str, Set[str]] = {}
            for r in visible_rels:
                s, t = str(r["source_id"]), str(r["target_id"])
                adj.setdefault(s, set()).add(t)
                adj.setdefault(t, set()).add(s)
            for _ in range(hops):
                if len(selected) >= cap_nodes:
                    break
                nxt: Set[str] = set()
                for nid in sorted(frontier):
                    for nb in sorted(adj.get(nid, ())):
                        if nb in items_by_id and nb not in selected_set:
                            nxt.add(nb)
                if not nxt:
                    break
                for nb in sorted(nxt):
                    if len(selected) >= cap_nodes:
                        break
                    selected.append(nb)
                    selected_set.add(nb)
                frontier = nxt
            ordered_ids = sorted(selected_set)
        else:
            ordered_ids = sorted(items_by_id.keys())[:cap_nodes]

        ordered_set = set(ordered_ids)
        is_exp = ns.startswith("exp/")
        nodes = []
        for nid in ordered_ids:
            node: Dict[str, Any] = {
                "node_id": nid,
                "source_item_id": nid,
                "state": "active",
                "namespace": ns,
                "memory_kind": items_by_id[nid]["memory_kind"],
                "content_sha256": items_by_id[nid]["content_sha256"],
                "valid_time": items_by_id[nid]["valid_time"],
            }
            if is_exp:
                node["epistemic_origin"] = "exp_hypothesis"
            nodes.append(node)

        edges = []
        for r in visible_rels:
            src = str(r["source_id"])
            tgt = str(r["target_id"])
            if src not in ordered_set or tgt not in ordered_set or src == tgt:
                continue
            pol = str(r["rel_type"]).strip().lower()
            edge: Dict[str, Any] = {
                "edge_id": str(r["rel_id"]),
                "src": src,
                "dst": tgt,
                "polarity": pol,
                "weight": 1.0,
                "source_item_id": src,
                "content_sha256": items_by_id[src]["content_sha256"],
                "namespace": ns,
            }
            if is_exp:
                edge["epistemic_origin"] = "exp_hypothesis"
            edges.append(edge)
        edges.sort(key=lambda e: (e["src"], e["dst"], e["polarity"], e["edge_id"]))

        ep = self._get_namespace_epoch_locked(conn, ns)
        raw_projection: Dict[str, Any] = {
            "schema_version": "state_dag_projection.v1",
            "projection_hash_canonical": "json_utf8_sort_keys_compact_v1",
            "namespace": "default" if is_exp else ns,
            "include_exp_overlay": is_exp,
            "exp_namespace": ns if is_exp else None,
            "namespace_epoch": ep["epoch"],
            "as_of": as_of_iso or _now_utc_iso(),
            "max_nodes": max(1, min(MAX_DAG_NODES, cap_nodes)),
            "nodes": nodes,
            "edges": edges,
            "invariants": [],
        }
        canon = json.dumps(raw_projection, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        raw_projection["projection_sha256"] = _sha256_text(canon)
        return raw_projection

    def project_state_dag(
        self,
        *,
        namespace: str = "default",
        as_of: Optional[str] = None,
        seed_item_ids: Optional[Sequence[str]] = None,
        max_hops: int = 2,
        max_nodes: int = 128,
        viewer_agent_id: Optional[str] = None,
        conversation_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        ns = _validate_namespace(namespace)
        as_of_iso = _parse_iso_utc(as_of, field_name="as_of") if as_of else None
        viewer = _validate_optional_id(viewer_agent_id, field_name="viewer_agent_id")
        conv = _validate_optional_id(conversation_id, field_name="conversation_id")
        conn = self._require_conn()
        with self._lock:
            all_rels = self._active_relations_snapshot(conn, ns, as_of_iso=as_of_iso)
            # Keep state_dag_projection.v1 strictly scoped to epistemic state transitions (SUPERSEDES / CONTRADICTS)
            rels = [r for r in all_rels if str(r.get("rel_type") or "") in ("SUPERSEDES", "CONTRADICTS")]
            items = self._fetch_visible_items_locked(
                conn, ns, as_of_iso=as_of_iso, viewer_agent_id=viewer, viewer_conversation_id=conv
            )
            items_by_id = {it["item_id"]: it for it in items}
            return self._build_state_dag_locked(
                conn,
                ns,
                items_by_id,
                rels,
                as_of_iso=as_of_iso,
                seed_item_ids=seed_item_ids,
                max_hops=max_hops,
                max_nodes=max_nodes,
            )

    # ------------------------------------------------------------------
    # Item inspection, revocation, and GDPR crypto-shredding
    # ------------------------------------------------------------------
    def _row_to_item_dict(
        self,
        conn: sqlite3.Connection,
        row: sqlite3.Row,
        *,
        include_content: bool = True,
        historical_active: bool = False,
    ) -> Dict[str, Any]:
        ns = str(row["namespace"])
        iid = str(row["item_id"])
        db_state = str(row["state"])
        content_val = ""
        meta: Dict[str, Any] = {}
        if include_content and db_state != "purged":
            content_val = self._decrypt_text(
                conn, str(row["content"]), aad=self._aad_for(ns, iid, "content")
            )
            raw_meta = str(row["metadata_json"] or "{}")
            dec_meta = self._decrypt_text(conn, raw_meta, aad=self._aad_for(ns, iid, "meta"))
            try:
                parsed_meta = json.loads(dec_meta)
                if isinstance(parsed_meta, dict):
                    meta = parsed_meta
            except Exception:
                meta = {}
        out: Dict[str, Any] = {
            "item_id": iid,
            "doc_id": iid,
            "namespace": ns,
            "memory_kind": str(row["memory_kind"]),
            "agent_id": str(row["agent_id"] or "default"),
            "session_id": row["session_id"],
            "conversation_id": row["conversation_id"],
            "visibility": str(row["visibility"] or "shared_local"),
            "state": "active" if historical_active else db_state,
            "content": content_val,
            "content_sha256": str(row["content_sha256"]),
            "valid_time": str(row["valid_time"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "revision": int(row["revision"]),
            "subject_id": row["subject_id"],
            "metadata": meta,
        }
        if historical_active and db_state != "active":
            out["current_state"] = db_state
        return out

    def _fetch_visible_items_locked(
        self,
        conn: sqlite3.Connection,
        namespace: str,
        *,
        memory_kind: Optional[str] = None,
        agent_id: Optional[str] = None,
        session_id: Optional[str] = None,
        conversation_id: Optional[str] = None,
        viewer_agent_id: Optional[str] = None,
        viewer_conversation_id: Optional[str] = None,
        as_of_iso: Optional[str] = None,
        include_all_visibilities: bool = False,
        max_rows: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        params: List[Any] = [namespace]
        clauses = ["namespace = ?"]
        if as_of_iso is None:
            clauses.append("state = 'active'")
        else:
            clauses.append("state != 'purged'")
            clauses.append("created_at <= ?")
            params.append(as_of_iso)
            clauses.append("(revoked_at IS NULL OR revoked_at > ?)")
            params.append(as_of_iso)
        if memory_kind is not None:
            clauses.append("memory_kind = ?")
            params.append(_validate_memory_kind(memory_kind))
        if agent_id is not None:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        if session_id is not None:
            clauses.append("session_id = ?")
            params.append(session_id)
        if conversation_id is not None:
            clauses.append("conversation_id = ?")
            params.append(conversation_id)

        limit_sql = ""
        if max_rows is not None:
            limit_sql = " LIMIT ?"
            params.append(int(max_rows))
        sql = f"SELECT * FROM lite_items WHERE {' AND '.join(clauses)} ORDER BY valid_time DESC, created_at DESC{limit_sql}"
        rows = conn.execute(sql, params).fetchall()
        eff_conv = viewer_conversation_id if viewer_conversation_id is not None else conversation_id
        out: List[Dict[str, Any]] = []
        for r in rows:
            if not include_all_visibilities and not _is_item_visible_to_viewer(
                dict(r), viewer_agent_id=viewer_agent_id, conversation_id=eff_conv
            ):
                continue
            try:
                out.append(
                    self._row_to_item_dict(
                        conn, r, include_content=True, historical_active=(as_of_iso is not None)
                    )
                )
            except PersonalLiteKeyDestroyedError:
                continue
        return out

    def get_item(
        self,
        item_id: str,
        *,
        namespace: Optional[str] = None,
        viewer_agent_id: Optional[str] = None,
        conversation_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        iid = _validate_id(item_id, field_name="item_id")
        ns_filter = _validate_namespace(namespace) if namespace is not None else None
        viewer = _validate_optional_id(viewer_agent_id, field_name="viewer_agent_id")
        conv = _validate_optional_id(conversation_id, field_name="conversation_id")
        conn = self._require_conn()
        with self._lock:
            row = conn.execute("SELECT * FROM lite_items WHERE item_id = ?", (iid,)).fetchone()
            if row is None:
                return {"ok": False, "error": "not_found", "item_id": iid}
            if ns_filter is not None and str(row["namespace"]) != ns_filter:
                return {"ok": False, "error": "not_found", "item_id": iid}
            if not _is_item_visible_to_viewer(dict(row), viewer_agent_id=viewer, conversation_id=conv):
                return {"ok": False, "error": "not_found", "item_id": iid}
            if str(row["state"]) == "purged":
                return {
                    "ok": True,
                    "item_id": iid,
                    "namespace": str(row["namespace"]),
                    "state": "purged",
                    "content": "",
                    "content_sha256": "",
                }
            item = self._row_to_item_dict(conn, row, include_content=True)
            vis_items = self._fetch_visible_items_locked(
                conn, item["namespace"], viewer_agent_id=viewer, viewer_conversation_id=conv
            )
            vis_ids = {it["item_id"] for it in vis_items}
            rels = _filter_relations_for_visible(self._active_relations_snapshot(conn, item["namespace"]), vis_ids)
            sup_set, con_set, _ = self._compute_c1_flags(rels)
            item["superseded_by_edge"] = iid in sup_set
            item["has_active_contradiction"] = iid in con_set
            item["ok"] = True
            return item

    def revoke_item(
        self,
        item_id: str,
        *,
        namespace: str = "default",
        viewer_agent_id: Optional[str] = None,
        conversation_id: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> Dict[str, Any]:
        iid = _validate_id(item_id, field_name="item_id")
        ns = _validate_namespace(namespace)
        viewer = _validate_optional_id(viewer_agent_id, field_name="viewer_agent_id")
        conv = _validate_optional_id(conversation_id, field_name="conversation_id")
        conn = self._require_conn()
        with self._lock:
            with self._write_tx(conn):
                row = conn.execute(
                    "SELECT state, revision, visibility, agent_id, conversation_id "
                    "FROM lite_items WHERE item_id = ? AND namespace = ?",
                    (iid, ns),
                ).fetchone()
                if row is None or not _is_item_visible_to_viewer(
                    dict(row), viewer_agent_id=viewer, conversation_id=conv
                ):
                    return {"ok": False, "error": "not_found", "item_id": iid}
                if str(row["state"]) == "purged":
                    return {"ok": False, "error": "already_purged", "item_id": iid}
                now = _now_utc_iso()
                new_rev = int(row["revision"]) + 1
                conn.execute(
                    """
                    UPDATE lite_items
                    SET state = 'revoked', revoked_at = ?, updated_at = ?, revision = ?
                    WHERE item_id = ? AND namespace = ?
                    """,
                    (now, now, new_rev, iid, ns),
                )
                if self._fts5_enabled:
                    conn.execute("DELETE FROM lite_items_fts WHERE item_id = ?", (iid,))
                epoch_info = self._bump_epoch_locked(conn, ns, f"revoke:{iid}")
        return {
            "ok": True,
            "item_id": iid,
            "namespace": ns,
            "state": "revoked",
            "revision": new_rev,
            "reason": reason,
            "namespace_epoch": epoch_info["epoch"],
        }

    def get_sync_source_meta(self, source_id: str) -> Dict[str, Any]:
        """Read per-source sync cursor/telemetry stored in `lite_meta`."""
        sid = str(source_id or "").strip()
        if not sid:
            return {}
        conn = self._require_conn()
        with self._lock:
            row = conn.execute(
                "SELECT v FROM lite_meta WHERE k = ?",
                (f"sync_source:{sid}",),
            ).fetchone()
        if row is None:
            return {}
        try:
            obj = json.loads(str(row["v"]))
            return obj if isinstance(obj, dict) else {}
        except json.JSONDecodeError:
            return {}

    def set_sync_source_meta(self, source_id: str, payload: Mapping[str, Any]) -> None:
        """Persist sanitized per-source sync cursor/telemetry into `lite_meta` (fails closed on read_only)."""
        sid = str(source_id or "").strip()
        if not sid:
            raise PersonalLiteValidationError("source_id must be non-empty")
        raw = json.dumps(dict(payload), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        if len(raw.encode("utf-8")) > 16_384:
            raise PersonalLiteValidationError("sync_source metadata exceeds 16 KiB limit")
        conn = self._require_conn()
        with self._lock:
            with self._write_tx(conn):
                conn.execute(
                    "INSERT INTO lite_meta(k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                    (f"sync_source:{sid}", raw),
                )

    def get_sync_files(
        self,
        source_id: str,
        *,
        namespace: str = "default",
        include_deleted: bool = False,
    ) -> Dict[str, Dict[str, Any]]:
        """Return `{rel_path_hash: row_dict}` for tracked synced files of `source_id`."""
        ns = _validate_namespace(namespace)
        sid = str(source_id or "").strip()
        if not sid:
            return {}
        conn = self._require_conn()
        out: Dict[str, Dict[str, Any]] = {}
        with self._lock:
            sql = (
                "SELECT rel_path_hash, rel_path, remote_etag, content_sha256, size_bytes, "
                "file_rev, chunks_json, state, dek_id, updated_at "
                "FROM lite_sync_files WHERE namespace = ? AND source_id = ?"
            )
            params: List[Any] = [ns, sid]
            if not include_deleted:
                sql += " AND state = 'synced'"
            rows = conn.execute(sql, params).fetchall()
            for row in rows:
                ph = str(row["rel_path_hash"])
                raw_rp = str(row["rel_path"])
                raw_cj = str(row["chunks_json"] or "[]")
                dek_id = row["dek_id"]
                if self.crypto_enabled and dek_id:
                    raw_rp = self._decrypt_text(
                        conn, raw_rp, aad=self._aad_for(ns, f"sync:{sid}:{ph}", "rel_path")
                    )
                    raw_cj = self._decrypt_text(
                        conn, raw_cj, aad=self._aad_for(ns, f"sync:{sid}:{ph}", "chunks")
                    )
                try:
                    chunks = json.loads(raw_cj)
                    if not isinstance(chunks, list):
                        chunks = []
                except json.JSONDecodeError:
                    chunks = []
                out[ph] = {
                    "rel_path_hash": ph,
                    "rel_path": raw_rp,
                    "remote_etag": str(row["remote_etag"] or ""),
                    "content_sha256": str(row["content_sha256"] or ""),
                    "size_bytes": int(row["size_bytes"] or 0),
                    "file_rev": int(row["file_rev"] or 1),
                    "chunks": chunks,
                    "state": str(row["state"] or "synced"),
                    "updated_at": str(row["updated_at"] or ""),
                }
        return out

    def apply_sync_file_delta(
        self,
        *,
        source_id: str,
        rel_path: str,
        rel_path_hash: str,
        remote_etag: str,
        content_sha256: str,
        size_bytes: int,
        file_rev: int,
        state: str,
        new_chunks: Sequence[Mapping[str, Any]] = (),
        kept_chunks: Sequence[Mapping[str, Any]] = (),
        supersedes_pairs: Sequence[Tuple[int, str, str]] = (),
        revoke_item_ids: Sequence[str] = (),
        namespace: str = "default",
        agent_id: str = "sync",
    ) -> Dict[str, Any]:
        """Atomically commit a single synced file delta inside ONE short `_write_tx` (`BEGIN IMMEDIATE`).

        - `new_chunks`: sequence of dicts with keys `(chunk_index, content, memory_kind, valid_time, subject_id,
          metadata, request_id, heading, content_sha256)`.
        - `kept_chunks`: already-active chunk descriptors `{"chunk_index", "item_id", "content_sha256", "heading"}`.
        - `supersedes_pairs`: sequence of `(new_chunk_pos_in_new_chunks, old_item_id, reason)`.
        - `revoke_item_ids`: old item_ids to revoke (removed sections or deleted files).
        """
        ns = _validate_namespace(namespace)
        ag_id = _validate_id(agent_id, field_name="agent_id")
        sid = str(source_id or "").strip()
        st = str(state or "synced").strip().lower()
        if not sid or st not in ("synced", "deleted"):
            raise PersonalLiteValidationError("Invalid source_id or sync file state")
        now = _now_utc_iso()

        # Pre-validate & serialize chunk inputs BEFORE acquiring DB write lock
        prepared_new: List[Dict[str, Any]] = []
        for ch in new_chunks:
            raw_content = ch.get("content")
            if not isinstance(raw_content, str) or not raw_content.strip():
                raise PersonalLiteValidationError("content must be a non-empty string")
            text = raw_content.strip()
            if len(text) > MAX_CONTENT_CHARS:
                raise PersonalLiteValidationError(f"content exceeds {MAX_CONTENT_CHARS} chars")
            if text.startswith(_ENC_PREFIX):
                raise PersonalLiteValidationError("content must not start with internal encryption marker")
            kind = _validate_memory_kind(str(ch.get("memory_kind") or "fact"))
            vt = _parse_iso_utc(ch.get("valid_time"), field_name="valid_time")
            subj = _validate_optional_id(ch.get("subject_id"), field_name="subject_id")
            req_id = _validate_optional_id(ch.get("request_id"), field_name="request_id")
            raw_meta = ch.get("metadata")
            if raw_meta is not None and not isinstance(raw_meta, Mapping):
                raise PersonalLiteValidationError("metadata must be a JSON object")
            meta_obj = dict(raw_meta or {})
            meta_json = json.dumps(meta_obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            if len(meta_json.encode("utf-8")) > MAX_METADATA_BYTES:
                raise PersonalLiteValidationError(f"metadata exceeds {MAX_METADATA_BYTES} bytes")
            prepared_new.append({
                "chunk_index": int(ch.get("chunk_index", 0)),
                "text": text,
                "digest": _sha256_text(text),
                "kind": kind,
                "vt": vt,
                "subj": subj,
                "req_id": req_id,
                "meta_obj": meta_obj,
                "meta_json": meta_json,
                "heading": str(ch.get("heading") or "")[:200],
            })

        conn = self._require_conn()
        created_ids: List[str] = []
        replayed_count = 0
        superseded_count = 0
        revoked_count = 0

        with self._lock:
            with self._write_tx(conn):
                for item in prepared_new:
                    req_id = item["req_id"]
                    iid: Optional[str] = None
                    if req_id is not None:
                        ex = conn.execute(
                            "SELECT item_id FROM lite_items WHERE namespace = ? AND request_id = ?",
                            (ns, req_id),
                        ).fetchone()
                        if ex is not None:
                            iid = str(ex["item_id"])
                            replayed_count += 1
                    if iid is None:
                        iid = f"ml_{uuid.uuid4().hex[:16]}"
                        dek_id: Optional[str] = None
                        stored_content = item["text"]
                        stored_meta = item["meta_json"]
                        if self.crypto_enabled:
                            dek_id, key = self._ensure_dek(conn, scope_type="item", scope_ref=f"{ns}:{iid}")
                            stored_content = self._encrypt_text(
                                item["text"], dek_id=dek_id, key=key, aad=self._aad_for(ns, iid, "content")
                            )
                            stored_meta = self._encrypt_text(
                                item["meta_json"], dek_id=dek_id, key=key, aad=self._aad_for(ns, iid, "meta")
                            )
                        conn.execute(
                            """
                            INSERT INTO lite_items(
                                item_id, namespace, memory_kind, state, content, content_sha256,
                                valid_time, created_at, updated_at, revision, subject_id, dek_id,
                                metadata_json, request_id, agent_id, session_id, conversation_id, visibility
                            ) VALUES (?, ?, ?, 'active', ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, NULL, NULL, 'shared_local')
                            """,
                            (
                                iid, ns, item["kind"], stored_content, item["digest"], item["vt"],
                                now, now, item["subj"], dek_id, stored_meta, req_id, ag_id,
                            ),
                        )
                        if self._fts5_enabled and not self.crypto_enabled:
                            meta_fts = _extract_searchable_meta_text(item["meta_obj"])
                            fts_text = f"{item['text']}\n{meta_fts}" if meta_fts else item["text"]
                            conn.execute(
                                "INSERT INTO lite_items_fts(item_id, namespace, content) VALUES (?, ?, ?)",
                                (iid, ns, _fts5_augment_camel_tokens(fts_text)),
                            )
                    created_ids.append(iid)

                for new_pos, old_id, reason in supersedes_pairs:
                    if not (0 <= int(new_pos) < len(created_ids)):
                        continue
                    src_id = created_ids[int(new_pos)]
                    tgt_id = str(old_id or "").strip()
                    if not tgt_id or src_id == tgt_id:
                        continue
                    trow = conn.execute(
                        "SELECT state FROM lite_items WHERE item_id = ? AND namespace = ?",
                        (tgt_id, ns),
                    ).fetchone()
                    if trow is None or str(trow["state"]) != "active":
                        continue
                    self._insert_relation_locked(conn, ns, "SUPERSEDES", src_id, tgt_id, reason=reason, now=now)
                    superseded_count += 1

                for old_id in revoke_item_ids:
                    tgt_id = str(old_id or "").strip()
                    if not tgt_id:
                        continue
                    row = conn.execute(
                        "SELECT state, revision FROM lite_items WHERE item_id = ? AND namespace = ?",
                        (tgt_id, ns),
                    ).fetchone()
                    if row is None or str(row["state"]) != "active":
                        continue
                    conn.execute(
                        """
                        UPDATE lite_items
                        SET state = 'revoked', revoked_at = ?, updated_at = ?, revision = ?
                        WHERE item_id = ? AND namespace = ?
                        """,
                        (now, now, int(row["revision"]) + 1, tgt_id, ns),
                    )
                    if self._fts5_enabled:
                        conn.execute("DELETE FROM lite_items_fts WHERE item_id = ?", (tgt_id,))
                    revoked_count += 1

                final_chunks: List[Dict[str, Any]] = []
                if st == "synced":
                    for kc in kept_chunks:
                        final_chunks.append({
                            "chunk_index": int(kc.get("chunk_index", 0)),
                            "item_id": str(kc["item_id"]),
                            "content_sha256": str(kc.get("content_sha256") or ""),
                            "heading": str(kc.get("heading") or "")[:200],
                        })
                    for idx_pos, item in enumerate(prepared_new):
                        final_chunks.append({
                            "chunk_index": item["chunk_index"],
                            "item_id": created_ids[idx_pos],
                            "content_sha256": item["digest"],
                            "heading": item["heading"],
                        })
                    final_chunks.sort(key=lambda x: (int(x["chunk_index"]), str(x["item_id"])))

                chunks_raw = json.dumps(final_chunks, ensure_ascii=False, separators=(",", ":"))
                stored_rp = str(rel_path)
                stored_cj = chunks_raw
                sync_dek_id: Optional[str] = None
                if self.crypto_enabled:
                    sync_dek_id, skey = self._ensure_dek(
                        conn, scope_type="item", scope_ref=f"{ns}:sync:{sid}:{rel_path_hash}"
                    )
                    stored_rp = self._encrypt_text(
                        stored_rp, dek_id=sync_dek_id, key=skey, aad=self._aad_for(ns, f"sync:{sid}:{rel_path_hash}", "rel_path")
                    )
                    stored_cj = self._encrypt_text(
                        stored_cj, dek_id=sync_dek_id, key=skey, aad=self._aad_for(ns, f"sync:{sid}:{rel_path_hash}", "chunks")
                    )

                conn.execute(
                    """
                    INSERT INTO lite_sync_files(
                        namespace, source_id, rel_path_hash, rel_path, remote_etag,
                        content_sha256, size_bytes, file_rev, chunks_json, state, dek_id, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(namespace, source_id, rel_path_hash) DO UPDATE SET
                        rel_path = excluded.rel_path,
                        remote_etag = excluded.remote_etag,
                        content_sha256 = excluded.content_sha256,
                        size_bytes = excluded.size_bytes,
                        file_rev = excluded.file_rev,
                        chunks_json = excluded.chunks_json,
                        state = excluded.state,
                        dek_id = excluded.dek_id,
                        updated_at = excluded.updated_at
                    """,
                    (
                        ns, sid, rel_path_hash, stored_rp, str(remote_etag or ""),
                        str(content_sha256 or ""), int(size_bytes), int(file_rev),
                        stored_cj, st, sync_dek_id, now,
                    ),
                )
                epoch_info = self._bump_epoch_locked(conn, ns, f"sync:{sid}:{rel_path_hash[:12]}:{st}")

        return {
            "ok": True,
            "created_ids": created_ids,
            "replayed_count": replayed_count,
            "superseded_count": superseded_count,
            "revoked_count": revoked_count,
            "final_chunks": final_chunks,
            "namespace_epoch": epoch_info["epoch"],
        }

    def _scrub_inbox_purged_items_locked(
        self, conn: sqlite3.Connection, ns: str, purged_ids: Set[str]
    ) -> int:
        """Remove purged item_ids from local handoff inbox; delete rows whose referenced items were all purged."""
        if not purged_ids:
            return 0
        rows = conn.execute(
            "SELECT seq, item_ids_json FROM lite_agent_inbox WHERE namespace = ?",
            (ns,),
        ).fetchall()
        scrubbed = 0
        for r in rows:
            seq = int(r["seq"])
            try:
                ids = json.loads(r["item_ids_json"] or "[]")
            except Exception:
                continue
            if not isinstance(ids, list) or not any(str(x) in purged_ids for x in ids):
                continue
            remaining = [str(x) for x in ids if str(x) not in purged_ids]
            if not remaining:
                conn.execute("DELETE FROM lite_agent_inbox WHERE seq = ?", (seq,))
            else:
                conn.execute(
                    "UPDATE lite_agent_inbox SET item_ids_json = ? WHERE seq = ?",
                    (json.dumps(remaining, ensure_ascii=False), seq),
                )
            scrubbed += 1
        return scrubbed

    def _scrub_working_state_purged_items_locked(
        self, conn: sqlite3.Connection, ns: str, purged_ids: Set[str]
    ) -> int:
        """Remove purged item_ids from lite_working_state.evidence_ids_json."""
        if not purged_ids:
            return 0
        rows = conn.execute(
            "SELECT topic_key, evidence_ids_json FROM lite_working_state WHERE namespace = ?",
            (ns,),
        ).fetchall()
        scrubbed = 0
        for r in rows:
            try:
                ids = json.loads(r["evidence_ids_json"] or "[]")
            except Exception:
                continue
            if not isinstance(ids, list) or not any(str(x) in purged_ids for x in ids):
                continue
            remaining = [str(x) for x in ids if str(x) not in purged_ids]
            conn.execute(
                "UPDATE lite_working_state SET evidence_ids_json = ? WHERE namespace = ? AND topic_key = ?",
                (json.dumps(remaining, ensure_ascii=False), ns, str(r["topic_key"])),
            )
            scrubbed += 1
        return scrubbed

    def _checkpoint_truncate_wal_locked(self, conn: sqlite3.Connection) -> bool:
        row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        truncated = False
        if row is not None:
            busy, log_frames, ckpt_frames = int(row[0]), int(row[1]), int(row[2])
            truncated = busy == 0 and (log_frames <= 0 or ckpt_frames >= log_frames)
        self._chmod_db_family_0600()
        return truncated

    def shred_item(
        self,
        item_id: str,
        *,
        namespace: str = "default",
        viewer_agent_id: Optional[str] = None,
        conversation_id: Optional[str] = None,
        confirmed: bool = False,
    ) -> Dict[str, Any]:
        if confirmed is not True:
            raise PersonalLiteValidationError("shred requires confirmed=True (irreversible physical erasure)")
        iid = _validate_id(item_id, field_name="item_id")
        ns = _validate_namespace(namespace)
        viewer = _validate_optional_id(viewer_agent_id, field_name="viewer_agent_id")
        conv = _validate_optional_id(conversation_id, field_name="conversation_id")
        conn = self._require_conn()
        with self._lock:
            with self._write_tx(conn):
                row = conn.execute(
                    "SELECT dek_id, state, visibility, agent_id, conversation_id "
                    "FROM lite_items WHERE item_id = ? AND namespace = ?",
                    (iid, ns),
                ).fetchone()
                if row is None or not _is_item_visible_to_viewer(
                    dict(row), viewer_agent_id=viewer, conversation_id=conv
                ):
                    return {"ok": False, "error": "not_found", "item_id": iid}
                now = _now_utc_iso()
                dek_id = row["dek_id"]
                dek_destroyed = False
                if dek_id:
                    conn.execute(
                        "UPDATE lite_deks SET key_bytes = ?, scope_ref = '', destroyed = 1, destroyed_at = ? WHERE dek_id = ?",
                        (sqlite3.Binary(b"\x00" * 32), now, str(dek_id)),
                    )
                    dek_destroyed = True
                conn.execute(
                    """
                    UPDATE lite_items
                    SET state = 'purged', content = '', content_sha256 = '', metadata_json = '{}',
                        subject_id = NULL, session_id = NULL, conversation_id = NULL,
                        revoked_at = COALESCE(revoked_at, ?), updated_at = ?, revision = revision + 1
                    WHERE item_id = ? AND namespace = ?
                    """,
                    (now, now, iid, ns),
                )
                conn.execute("DELETE FROM lite_vectors WHERE item_id = ?", (iid,))
                if self._fts5_enabled:
                    conn.execute("DELETE FROM lite_items_fts WHERE item_id = ?", (iid,))
                conn.execute(
                    """
                    UPDATE lite_relations
                    SET state = 'unlinked', reason = NULL, unlinked_at = COALESCE(unlinked_at, ?)
                    WHERE namespace = ? AND (source_id = ? OR target_id = ?)
                    """,
                    (now, ns, iid, iid),
                )
                inbox_scrubbed = self._scrub_inbox_purged_items_locked(conn, ns, {iid})
                ws_scrubbed = self._scrub_working_state_purged_items_locked(conn, ns, {iid})
                epoch_info = self._bump_epoch_locked(conn, ns, f"shred:{iid}")
            wal_ok = self._checkpoint_truncate_wal_locked(conn)
        return {
            "ok": True,
            "item_id": iid,
            "namespace": ns,
            "state": "purged",
            "dek_destroyed": dek_destroyed,
            "inbox_scrubbed": inbox_scrubbed,
            "working_state_scrubbed": ws_scrubbed,
            "wal_truncated": wal_ok,
            "non_resurrection_enforced": True,
            "namespace_epoch": epoch_info["epoch"],
        }

    def forget_subject(
        self,
        subject_id: str,
        *,
        namespace: str = "default",
        viewer_agent_id: Optional[str] = None,
        conversation_id: Optional[str] = None,
        confirmed: bool = False,
    ) -> Dict[str, Any]:
        if confirmed is not True:
            raise PersonalLiteValidationError("forget_subject requires confirmed=True (irreversible GDPR erasure)")
        subj = _validate_id(subject_id, field_name="subject_id")
        ns = _validate_namespace(namespace)
        viewer = _validate_optional_id(viewer_agent_id, field_name="viewer_agent_id")
        conv = _validate_optional_id(conversation_id, field_name="conversation_id")
        conn = self._require_conn()
        with self._lock:
            with self._write_tx(conn):
                rows = conn.execute(
                    "SELECT item_id, dek_id, visibility, agent_id, conversation_id "
                    "FROM lite_items WHERE namespace = ? AND subject_id = ?",
                    (ns, subj),
                ).fetchall()
                visible_rows = [
                    r
                    for r in rows
                    if _is_item_visible_to_viewer(dict(r), viewer_agent_id=viewer, conversation_id=conv)
                ]
                item_ids = [str(r["item_id"]) for r in visible_rows]
                dek_ids = {str(r["dek_id"]) for r in visible_rows if r["dek_id"]}
                # Only destroy shared subject-level DEKs when no hidden items for this subject remain
                if len(visible_rows) == len(rows):
                    subj_dek_rows = conn.execute(
                        "SELECT dek_id FROM lite_deks WHERE scope_type = 'subject' AND scope_ref = ? AND destroyed = 0",
                        (f"{ns}:{subj}",),
                    ).fetchall()
                    for sdr in subj_dek_rows:
                        dek_ids.add(str(sdr["dek_id"]))
                now = _now_utc_iso()
                for did in dek_ids:
                    conn.execute(
                        "UPDATE lite_deks SET key_bytes = ?, scope_ref = '', destroyed = 1, destroyed_at = ? WHERE dek_id = ?",
                        (sqlite3.Binary(b"\x00" * 32), now, did),
                    )
                for iid in item_ids:
                    conn.execute(
                        """
                        UPDATE lite_items
                        SET state = 'purged', content = '', content_sha256 = '', metadata_json = '{}',
                            subject_id = NULL, session_id = NULL, conversation_id = NULL,
                            revoked_at = COALESCE(revoked_at, ?), updated_at = ?, revision = revision + 1
                        WHERE item_id = ? AND namespace = ?
                        """,
                        (now, now, iid, ns),
                    )
                    conn.execute("DELETE FROM lite_vectors WHERE item_id = ?", (iid,))
                    if self._fts5_enabled:
                        conn.execute("DELETE FROM lite_items_fts WHERE item_id = ?", (iid,))
                    conn.execute(
                        """
                        UPDATE lite_relations
                        SET state = 'unlinked', reason = NULL, unlinked_at = COALESCE(unlinked_at, ?)
                        WHERE namespace = ? AND (source_id = ? OR target_id = ?)
                        """,
                        (now, ns, iid, iid),
                    )
                inbox_scrubbed = self._scrub_inbox_purged_items_locked(conn, ns, set(item_ids))
                ws_scrubbed = self._scrub_working_state_purged_items_locked(conn, ns, set(item_ids))
                hidden_remaining = len(rows) - len(visible_rows)
                epoch_info = self._bump_epoch_locked(conn, ns, f"forget_subject:{len(item_ids)}")
            wal_ok = self._checkpoint_truncate_wal_locked(conn)
        return {
            "ok": True,
            "namespace": ns,
            "subject_id": subj,
            "purged_count": len(item_ids),
            "destroyed_deks": len(dek_ids),
            "inbox_scrubbed": inbox_scrubbed,
            "working_state_scrubbed": ws_scrubbed,
            "hidden_items_remaining": hidden_remaining,
            "wal_truncated": wal_ok,
            "non_resurrection_enforced": hidden_remaining == 0,
            "namespace_epoch": epoch_info["epoch"],
        }

    # ------------------------------------------------------------------
    # Recall: Balanced Stage-1 Prefilter + Thread-Safe Cached Synapse + Track-3 C3
    # ------------------------------------------------------------------
    def _build_fts5_query(self, query: str) -> Optional[str]:
        raw_q = str(query or "")
        q_low = raw_q.lower()
        # Split on '_', '.', '-' AND case-aware camelCase so quoted literals match both whole IDs and parts
        raw_toks = re.findall(r"[A-Za-z0-9가-힣._-]+", raw_q)
        expanded: List[str] = []
        for raw in raw_toks:
            cleaned = raw.strip("._-")
            if not cleaned:
                continue
            parts = [p for p in re.split(r"[._-]+", cleaned) if p]
            for part_raw in parts:
                part = part_raw.lower()
                if len(part) > 64:
                    continue
                if part not in _STOPWORDS:
                    expanded.append(part)
                if len(part_raw) <= 64 and not _HEX_HASH_STORE_RE.match(part_raw):
                    camel_exp = _CAMEL_SPLIT_STORE_RE.sub(r"\1\3 \2\4", part_raw)
                    if " " in camel_exp:
                        for cp in camel_exp.split():
                            cpl = cp.lower()
                            if len(cpl) >= 2 and cpl not in _STOPWORDS:
                                expanded.append(cpl)
                # Strip Korean particles on pure Hangul OR mixed ASCII+Hangul tokens (e.g. 'api는', '8080은')
                if part and "가" <= part[-1] <= "힣":
                    stem = _strip_ko_josa(part, allow_1char_stem=True)
                    if stem and len(stem) <= 64 and stem not in _STOPWORDS:
                        expanded.append(stem)
        if not expanded:
            expanded = [t for t in re.findall(r"[A-Za-z0-9가-힣]{1,64}", q_low) if t]
        if not expanded:
            return None
        # Strictly whitelist single FTS5 word literals (no '_' phrase separators, max 64 chars)
        safe = [t for t in expanded if re.fullmatch(r"[A-Za-z0-9가-힣]{1,64}", t)]
        if not safe:
            return None
        dedup = list(dict.fromkeys(safe))[:32]
        return " OR ".join(f'"{t}"' for t in dedup)

    def _fts5_fetch_candidates_locked(
        self,
        conn: sqlite3.Connection,
        ns: str,
        query: str,
        *,
        limit_rows: int = 128,
        memory_kind: Optional[str] = None,
        agent_id: Optional[str] = None,
        session_id: Optional[str] = None,
        conversation_id: Optional[str] = None,
        apply_kind_priority: bool = False,
        viewer_agent_id: Optional[str] = None,
        viewer_conversation_id: Optional[str] = None,
    ) -> Optional[List[Dict[str, Any]]]:
        fts_q = self._build_fts5_query(query)
        if not fts_q:
            return None
        where_clauses = [
            "f.namespace = ?",
            "i.namespace = ?",
            "i.state = 'active'",
            "lite_items_fts MATCH ?",
        ]
        params: List[Any] = [ns, ns, fts_q]
        # Push visibility enforcement directly into SQL BEFORE LIMIT
        vis_clauses = ["i.visibility = 'shared_local'"]
        if viewer_agent_id is not None:
            vis_clauses.append("(i.visibility = 'agent_private' AND i.agent_id = ?)")
            params.append(viewer_agent_id)
        if viewer_conversation_id is not None:
            vis_clauses.append("(i.visibility = 'conversation_private' AND i.conversation_id = ?)")
            params.append(viewer_conversation_id)
        where_clauses.append("(" + " OR ".join(vis_clauses) + ")")
        if memory_kind is not None:
            where_clauses.append("i.memory_kind = ?")
            params.append(memory_kind)
        if agent_id is not None:
            where_clauses.append("i.agent_id = ?")
            params.append(agent_id)
        if session_id is not None:
            where_clauses.append("i.session_id = ?")
            params.append(session_id)
        if conversation_id is not None:
            where_clauses.append("i.conversation_id = ?")
            params.append(conversation_id)

        if apply_kind_priority and memory_kind is None:
            # SQLite FTS5 bm25() is strictly negative (more negative = better match);
            # boost canonical decision/fact/synthesis ahead of verbose experience logs.
            order_sql = """(
                bm25(lite_items_fts) * CASE i.memory_kind
                    WHEN 'decision' THEN 1.25
                    WHEN 'fact' THEN 1.15
                    WHEN 'synthesis' THEN 1.10
                    WHEN 'experience' THEN 0.80
                    ELSE 1.0
                END
            ) ASC"""
        else:
            order_sql = "bm25(lite_items_fts) ASC"
        params.append(int(limit_rows))
        sql = (
            "SELECT i.* FROM lite_items_fts f "
            "JOIN lite_items i ON i.item_id = f.item_id "
            f"WHERE {' AND '.join(where_clauses)} "
            f"ORDER BY {order_sql} "
            "LIMIT ?"
        )
        try:
            rows = conn.execute(sql, tuple(params)).fetchall()
        except sqlite3.OperationalError:
            return None
        if not rows:
            return None
        out: List[Dict[str, Any]] = []
        for r in rows:
            if not _is_item_visible_to_viewer(dict(r), viewer_agent_id=viewer_agent_id, conversation_id=viewer_conversation_id):
                continue
            try:
                out.append(self._row_to_item_dict(conn, r, include_content=True))
            except PersonalLiteKeyDestroyedError:
                continue
        return out if out else None

    def _prefilter_candidates(
        self,
        epoch: int,
        query: str,
        visible_items: List[Dict[str, Any]],
        *,
        ns_lex_idx: Optional[_LexicalNamespaceIndex],
        q_vec: Optional[List[float]],
        vec_by_id: Mapping[str, bytes],
    ) -> Tuple[List[Dict[str, Any]], bool]:
        if len(visible_items) <= STAGE1_PREFILTER_THRESHOLD:
            return visible_items, False

        by_id = {it["item_id"]: it for it in visible_items}
        allowed_ids = set(by_id.keys())
        # Use pre-validated full-namespace index when provided; build ephemeral uncached index for as_of/crypto
        lex_idx = ns_lex_idx if ns_lex_idx is not None else _LexicalNamespaceIndex(epoch, visible_items)

        selected_ids: List[str] = []
        seen: Set[str] = set()

        def _add_up_to(ids: Iterable[str], quota: int) -> None:
            added = 0
            for iid in ids:
                if added >= quota:
                    break
                if iid in by_id and iid not in seen:
                    selected_ids.append(iid)
                    seen.add(iid)
                    added += 1

        # Compute ranked lexical & dense lists
        lex_ranked = lex_idx.prefilter_ids(query, allowed_ids=allowed_ids, top_k=STAGE1_TOTAL_CAP)
        dense_ranked: List[str] = []
        if q_vec is not None and vec_by_id:
            vec_ids = [it["item_id"] for it in visible_items if it["item_id"] in vec_by_id]
            if vec_ids:
                sims = _cosine_scores(q_vec, [vec_by_id[iid] for iid in vec_ids])
                top_dense = sorted(zip(sims, vec_ids), key=lambda p: p[0], reverse=True)[:STAGE1_TOTAL_CAP]
                dense_ranked = [iid for sim, iid in top_dense if sim > 0.0]

        # Reserved non-starvable quotas: lexical + dense + recency, then backfill to STAGE1_TOTAL_CAP
        _add_up_to(lex_ranked, STAGE1_LEXICAL_QUOTA)
        _add_up_to(dense_ranked, STAGE1_DENSE_QUOTA)
        _add_up_to((it["item_id"] for it in visible_items), STAGE1_RECENT_WINDOW)
        if len(selected_ids) < STAGE1_TOTAL_CAP:
            _add_up_to(lex_ranked, STAGE1_TOTAL_CAP - len(selected_ids))
        if len(selected_ids) < STAGE1_TOTAL_CAP:
            _add_up_to(dense_ranked, STAGE1_TOTAL_CAP - len(selected_ids))

        return [by_id[iid] for iid in selected_ids[:STAGE1_TOTAL_CAP]], True

    def _tokenize_bm25_memory(self, text: str) -> List[str]:
        """Bilingual EN/alnum + case-aware code ID + tech-ID + Korean/CJK 2-gram + Josa-stem tokenizer for memory BM25."""
        corpus_mod = self._load_corpus_rag_module()
        raw_s = str(text or "").strip()
        if not raw_s:
            return []
        # Pass un-lowercased text so camelCase/PascalCase identifier splitting works cleanly
        toks = corpus_mod.tokenize_corpus_text(raw_s)
        s = raw_s.lower()
        extra: List[str] = []
        for run in re.findall(r"[a-z0-9가-힣]{2,}", s):
            if "가" <= run[-1] <= "힣":
                stem = _strip_ko_josa(run, allow_1char_stem=True)
                if stem and stem not in corpus_mod._KO_STOPWORDS:
                    extra.append(stem)
        # Preserve 1-char ASCII letter identifiers (e.g. A, B, X) without double-counting digits 0-9
        # (digits are already emitted by tokenize_corpus_text) and without dropping 'a'.
        for ch in re.findall(r"(?<![a-z0-9_])[a-z](?![a-z0-9_])", s):
            if ch not in _STOPWORDS:
                extra.append(ch)
        if extra:
            toks.extend(extra)
        return toks

    def _score_candidates_bm25(
        self,
        query: str,
        candidates: Sequence[Mapping[str, Any]],
        *,
        corpus_n: Optional[int] = None,
        k1: float = 1.5,
        b: float = 0.35,
    ) -> List[float]:
        """Compute viewer-scoped Okapi BM25 scores monotonically mapped to [0, 1)."""
        n_cands = len(candidates)
        if n_cands == 0:
            return []
        q_toks = self._tokenize_bm25_memory(query)
        if not q_toks:
            return [0.0] * n_cands
        q_set = set(q_toks)

        # Retain only query-term frequencies per doc (O(|Q|) memory instead of full vocab Counters)
        doc_q_tfs: List[Dict[str, int]] = []
        eff_lens: List[int] = []
        df_counts: Counter[str] = Counter()
        matched_eff_lens: List[int] = []
        for it in candidates:
            dtoks = self._tokenize_bm25_memory(_item_searchable_text(it))
            # Apply a 24-token short-memory floor so concise 10-vs-15-token unlinked decision updates
            # tie cleanly on BM25 (letting valid_time DESC prefer the newer spec), while longer
            # verbose logs still receive normal BM25 length normalization.
            elen = max(24, len(dtoks))
            eff_lens.append(elen)
            q_tf: Dict[str, int] = {}
            for tok in dtoks:
                if tok in q_set:
                    q_tf[tok] = q_tf.get(tok, 0) + 1
            doc_q_tfs.append(q_tf)
            if q_tf:
                matched_eff_lens.append(elen)
                for qt in q_tf:
                    df_counts[qt] += 1

        if not matched_eff_lens:
            return [0.0] * n_cands

        # Use caller-supplied visible corpus size (viewer-scoped) and matched-set avgdl so
        # FTS5 fast-path and in-memory fallback produce identical scores (zero private-presence oracle).
        n_docs = max(len(matched_eff_lens), int(corpus_n) if corpus_n is not None else n_cands)
        avgdl = max(24.0, sum(matched_eff_lens) / len(matched_eff_lens))
        idfs: Dict[str, float] = {}
        for qt, df in df_counts.items():
            # Robertson-Sparck Jones IDF with +1 smoothing (strictly positive even at N=1)
            idfs[qt] = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))

        out: List[float] = []
        for q_tf, dlen in zip(doc_q_tfs, eff_lens):
            if not q_tf:
                out.append(0.0)
                continue
            raw = 0.0
            norm_len = k1 * (1.0 - b + b * (dlen / avgdl))
            for qt, freq in q_tf.items():
                idf = idfs.get(qt, 0.0)
                if idf > 0.0:
                    raw += idf * ((freq * (k1 + 1.0)) / (freq + norm_len))
            # Monotonic saturation to [0, 1) without collapsing distinct ranks to 1.0
            out.append(raw / (raw + 2.0) if raw > 0.0 else 0.0)
        return out

    def _rank_candidates(
        self,
        namespace: str,
        epoch: int,
        cache_key: Optional[Tuple[Any, ...]],
        ns_lex_idx: Optional[_LexicalNamespaceIndex],
        query: str,
        visible_items: List[Dict[str, Any]],
        *,
        q_vec: Optional[List[float]],
        vec_by_id: Mapping[str, bytes],
        top_k: int,
        query_timestamp: Optional[str],
        apply_kind_priority: bool = False,
        superseded_ids: Optional[Set[str]] = None,
        visible_corpus_n: Optional[int] = None,
    ) -> Tuple[List[Dict[str, Any]], bool, Dict[str, Any]]:
        if not visible_items:
            return [], True, {"engine": "empty", "abstained": True, "candidate_count": 0}

        candidates, prefiltered = self._prefilter_candidates(
            epoch, query, visible_items, ns_lex_idx=ns_lex_idx, q_vec=q_vec, vec_by_id=vec_by_id
        )

        ext_sem_scores: Optional[List[float]] = None
        emb_used = False
        if q_vec is not None and vec_by_id:
            blobs = [vec_by_id.get(it["item_id"]) for it in candidates]
            present_indices = [i for i, b in enumerate(blobs) if b is not None]
            if present_indices:
                sims = _cosine_scores(q_vec, [blobs[i] for i in present_indices if blobs[i] is not None])
                ext_sem_scores = [0.0] * len(candidates)
                for idx, sim in zip(present_indices, sims):
                    ext_sem_scores[idx] = max(0.0, float(sim))
                emb_used = True

        bm25_scores = self._score_candidates_bm25(
            query,
            candidates,
            corpus_n=visible_corpus_n if visible_corpus_n is not None else len(visible_items),
        )
        sup_set = superseded_ids or set()
        scored: List[Tuple[float, Dict[str, Any]]] = []
        for idx, it in enumerate(candidates):
            lex = bm25_scores[idx]
            sem = ext_sem_scores[idx] if ext_sem_scores is not None else 0.0
            base_score = (0.78 * sem + 0.22 * lex) if emb_used else lex
            if base_score > 0.0:
                kind_mult = (
                    _CANONICAL_KIND_WEIGHTS.get(str(it.get("memory_kind") or "fact"), 0.96)
                    if apply_kind_priority
                    else 1.0
                )
                sup_mult = _SUPERSEDED_SOFT_DEMOTION if it["item_id"] in sup_set else 1.0
                score = base_score * kind_mult * sup_mult
                item_copy = dict(it)
                item_copy["score"] = round(score, 6)
                scored.append((score, item_copy))
        scored.sort(key=lambda pair: (pair[0], pair[1]["valid_time"]), reverse=True)
        ordered = [pair[1] for pair in scored[:top_k]]
        abstained = len(ordered) == 0
        return ordered, abstained, {
            "engine": "mories_lite_hybrid_dense_bm25" if emb_used else "mories_lite_bm25",
            "abstained": abstained,
            "dense_embeddings_used": emb_used,
            "stage1_prefiltered": prefiltered,
            "canonical_kind_priority": apply_kind_priority,
            "total_visible_count": visible_corpus_n if visible_corpus_n is not None else len(visible_items),
            "candidate_count": len(candidates),
        }

    def _load_corpus_rag_module(self):
        from . import corpus_rag as _cm
        return _cm

    def _get_or_build_bm25_locked(
        self,
        ns: str,
        epoch: int,
        all_active_items: Sequence[Mapping[str, Any]],
    ) -> Any:
        corpus_mod = self._load_corpus_rag_module()
        if not self.crypto_enabled:
            cached = self._bm25_cache.get(ns)
            if cached is not None and cached[0] == epoch:
                self._bm25_cache.move_to_end(ns)
                return cached[1]
        idx = corpus_mod.OkapiBM25Index()
        for it in all_active_items:
            iid = str(it.get("item_id") or "")
            if iid:
                idx.upsert(iid, _item_searchable_text(it))
        if not self.crypto_enabled:
            self._bm25_cache[ns] = (epoch, idx)
            self._bm25_cache.move_to_end(ns)
            while len(self._bm25_cache) > LEX_CACHE_MAX_ENTRIES:
                self._bm25_cache.popitem(last=False)
        return idx

    def _rank_corpus_candidates(
        self,
        *,
        query: str,
        visible_items: Sequence[Dict[str, Any]],
        bm25_ranked: Sequence[Tuple[str, float]],
        q_vec: Optional[List[float]],
        vec_by_id: Mapping[str, bytes],
        top_k: int,
        rerank: str,
        rerank_top_n: int,
        ood_logit_floor: Optional[float],
        superseded_ids: Optional[Set[str]] = None,
        soft_demote_superseded_ids: Optional[Set[str]] = None,
        apply_kind_priority: bool = False,
        expand_hops: int = 0,
        expand_max_extra: int = 6,
    ) -> Tuple[List[Dict[str, Any]], bool, Dict[str, Any]]:
        corpus_mod = self._load_corpus_rag_module()
        if not visible_items:
            return [], True, {
                "engine": "corpus_hybrid_rrf_v1",
                "abstained": True,
                "bm25_hits": 0,
                "dense_hits": 0,
                "rrf_pool_count": 0,
                "cross_encoder": {"applied": False, "reason": "empty_visible"},
            }
        visible_by_id = {it["item_id"]: it for it in visible_items}
        pool_k = max(int(top_k), int(rerank_top_n), 20)

        dense_ranked: List[Tuple[str, float]] = []
        if q_vec is not None and vec_by_id:
            q_arr = [float(x) for x in q_vec]
            unpacked: Dict[str, List[float]] = {}
            for iid in visible_by_id:
                blob = vec_by_id.get(iid)
                if blob:
                    vec = _unpack_f32_vector(blob)
                    if vec and len(vec) == len(q_arr):
                        unpacked[iid] = vec
            if unpacked:
                dense_ranked = corpus_mod.rank_dense_vectors(
                    q_arr, unpacked, allowed_ids=set(visible_by_id.keys()), top_k=pool_k * 2
                )

        fused = corpus_mod.fuse_hybrid_rrf(bm25_ranked, dense_ranked, top_k=pool_k * 2)
        cands: List[Dict[str, Any]] = []
        sup_witnesses: List[Dict[str, Any]] = []
        sup_filter = set(superseded_ids or ())
        soft_demote = set(soft_demote_superseded_ids or ())
        for entry in fused:
            base = dict(visible_by_id[entry["item_id"]])
            adj_score = float(entry["rrf_score"])
            if apply_kind_priority:
                adj_score *= _CANONICAL_KIND_WEIGHTS.get(str(base.get("memory_kind") or "fact"), 0.96)
            if entry["item_id"] in soft_demote:
                adj_score *= _SUPERSEDED_SOFT_DEMOTION
            base["score"] = round(adj_score, 6)
            base["corpus_signals"] = {
                "rrf_score": entry["rrf_score"],
                "bm25_rank": entry["bm25_rank"],
                "bm25_score": entry["bm25_score"],
                "dense_rank": entry["dense_rank"],
                "dense_cosine": entry["dense_cosine"],
            }
            if entry["item_id"] in sup_filter:
                sup_witnesses.append(base)
            else:
                cands.append(base)
        if apply_kind_priority or soft_demote:
            cands.sort(key=lambda it: (float(it.get("score") or 0.0), str(it.get("valid_time") or "")), reverse=True)
        cands = cands[:pool_k]

        eff_expand_hops = max(0, min(2, int(expand_hops)))
        expand_meta: Dict[str, Any] = {"expand_hops": eff_expand_hops, "expanded_count": 0}
        if eff_expand_hops > 0 and cands:
            max_ex = max(1, min(10, int(expand_max_extra)))
            if rerank in ("auto", "cross_encoder"):
                ce_n = max(1, min(20, int(rerank_top_n)))
                seed_cap = max(1, ce_n - max_ex)
                seed_pool = cands[:seed_cap]
                overflow_pool = cands[seed_cap:]
                expanded_head, expand_meta = corpus_mod.expand_corpus_candidates(
                    seed_pool,
                    visible_by_id,
                    query=query,
                    expand_hops=eff_expand_hops,
                    max_extra=max_ex,
                    excluded_ids=sup_filter or None,
                )
                seen_exp = {it["item_id"] for it in expanded_head}
                cands = expanded_head + [it for it in overflow_pool if it["item_id"] not in seen_exp]
            else:
                cands, expand_meta = corpus_mod.expand_corpus_candidates(
                    cands,
                    visible_by_id,
                    query=query,
                    expand_hops=eff_expand_hops,
                    max_extra=max_ex,
                    excluded_ids=sup_filter or None,
                )

        ce_meta: Dict[str, Any] = {"applied": False, "reason": "rerank_none"}
        ood_abstained = False
        if rerank in ("auto", "cross_encoder") and cands:
            # Precedence matches certify(): injected fn -> loopback sidecar (unless local_ml_mode='embedded') -> embedded local CE
            eff_score_fn = self._score_pairs_fn
            eff_sidecar = self.conformal_sidecar_url if self.local_ml_mode != "embedded" else None
            if eff_score_fn is not None:
                cands, ce_meta, ood_abstained = corpus_mod.rerank_corpus_with_cross_encoder(
                    cands,
                    query,
                    top_n=rerank_top_n,
                    sidecar_url=None,
                    score_pairs_fn=eff_score_fn,
                    no_cache=True,
                    ood_logit_floor=ood_logit_floor,
                )
            elif eff_sidecar:
                cands, ce_meta, ood_abstained = corpus_mod.rerank_corpus_with_cross_encoder(
                    cands,
                    query,
                    top_n=rerank_top_n,
                    sidecar_url=eff_sidecar,
                    score_pairs_fn=None,
                    no_cache=True,
                    ood_logit_floor=ood_logit_floor,
                )
                if not ce_meta.get("applied") and self._local_conformal is not None:
                    cands, ce_meta, ood_abstained = corpus_mod.rerank_corpus_with_cross_encoder(
                        cands,
                        query,
                        top_n=rerank_top_n,
                        sidecar_url=None,
                        score_pairs_fn=self._local_conformal.score_pairs,
                        no_cache=True,
                        ood_logit_floor=ood_logit_floor,
                    )
            elif self._local_conformal is not None:
                cands, ce_meta, ood_abstained = corpus_mod.rerank_corpus_with_cross_encoder(
                    cands,
                    query,
                    top_n=rerank_top_n,
                    sidecar_url=None,
                    score_pairs_fn=self._local_conformal.score_pairs,
                    no_cache=True,
                    ood_logit_floor=ood_logit_floor,
                )
            else:
                cands, ce_meta, ood_abstained = corpus_mod.rerank_corpus_with_cross_encoder(
                    cands,
                    query,
                    top_n=rerank_top_n,
                    sidecar_url=None,
                    score_pairs_fn=None,
                    no_cache=True,
                    ood_logit_floor=ood_logit_floor,
                )

        if ood_abstained:
            ordered: List[Dict[str, Any]] = []
            abstained = True
        elif not cands:
            if sup_witnesses and ood_logit_floor is None:
                # Pass superseded witnesses through to C3 gate so `prune_and_hydrate` can hydrate active replacement tips
                ordered = sup_witnesses[:8]
                abstained = False
            else:
                ordered = []
                abstained = True
        else:
            # Append superseded witnesses AFTER active CE-ranked candidates so C3 records pruned_item_ids
            # without ever letting superseded items bypass ood_logit_floor or starve active CE slots.
            ordered = cands[:top_k] + sup_witnesses[:8]
            abstained = False
        return ordered, abstained, {
            "engine": "corpus_hybrid_rrf_v1",
            "abstained": abstained,
            "total_visible_count": len(visible_items),
            "bm25_hits": len(bm25_ranked),
            "dense_hits": len(dense_ranked),
            "dense_embeddings_used": len(dense_ranked) > 0,
            "rrf_pool_count": len(fused),
            "expansion": expand_meta,
            "cross_encoder": ce_meta,
        }

    def recall(
        self,
        query: str,
        *,
        limit: int = 8,
        namespace: str = "default",
        memory_kind: Optional[str] = None,
        agent_id: Optional[str] = None,
        session_id: Optional[str] = None,
        conversation_id: Optional[str] = None,
        viewer_agent_id: Optional[str] = None,
        as_of: Optional[str] = None,
        query_timestamp: Optional[str] = None,
        mode: str = "standard",
        c3_mode: str = "off",
        epistemic_phase: str = "exhale_verify",
        retrieval_lane: str = "memory",
        rerank: str = "none",
        rerank_top_n: int = 12,
        ood_logit_floor: Optional[float] = None,
        expand_hops: int = 0,
        tag: Optional[str] = None,
        doc_type: Optional[str] = None,
        fuzzy: bool = False,
    ) -> Dict[str, Any]:
        if not isinstance(query, str) or not query.strip():
            raise PersonalLiteValidationError("query must be a non-empty string")
        q = query.strip()
        if len(q) > MAX_QUERY_CHARS:
            raise PersonalLiteValidationError(f"query exceeds {MAX_QUERY_CHARS} chars")
        _validate_strict_int(limit, field_name="limit", lo=1, hi=MAX_LIMIT)
        _validate_strict_int(rerank_top_n, field_name="rerank_top_n", lo=1, hi=20)
        _validate_strict_int(expand_hops, field_name="expand_hops", lo=0, hi=2)
        if ood_logit_floor is not None:
            if isinstance(ood_logit_floor, bool) or not isinstance(ood_logit_floor, (int, float)) or not math.isfinite(float(ood_logit_floor)):
                raise PersonalLiteValidationError("ood_logit_floor must be a finite float or None")
        tag_norm: Optional[str] = None
        if tag is not None and str(tag).strip():
            tag_norm = str(tag).strip().lstrip("#").lower()
            if len(tag_norm) > 64 or any(ord(ch) < 32 for ch in tag_norm):
                raise PersonalLiteValidationError("Invalid tag filter")
        doc_type_norm: Optional[str] = None
        if doc_type is not None and str(doc_type).strip():
            doc_type_norm = str(doc_type).strip().lower()
            if doc_type_norm not in ALLOWED_DOC_TYPES:
                raise PersonalLiteValidationError(
                    f"Invalid doc_type {doc_type!r}; expected {sorted(ALLOWED_DOC_TYPES)}"
                )

        ns = _validate_namespace(namespace)
        ag_filter = _validate_optional_id(agent_id, field_name="agent_id")
        sess_filter = _validate_optional_id(session_id, field_name="session_id")
        conv_filter = _validate_optional_id(conversation_id, field_name="conversation_id")
        viewer = _validate_optional_id(viewer_agent_id, field_name="viewer_agent_id")
        mk_norm = _validate_memory_kind(memory_kind) if memory_kind is not None else None

        mode_norm = str(mode or "standard").strip().lower()
        if mode_norm not in ALLOWED_RECALL_MODES:
            raise PersonalLiteValidationError(f"Invalid mode {mode!r}; expected {sorted(ALLOWED_RECALL_MODES)}")
        lane_norm = str(retrieval_lane or "memory").strip().lower()
        if lane_norm == "ephemeral":
            raise PersonalLiteValidationError(
                "retrieval_lane='ephemeral' queries disposable sidecar captures via search_ephemeral_captures(), "
                "MCP mories_lite_search(capture_id=...), or CLI `mories-lite search --lane ephemeral`"
            )
        if lane_norm not in ALLOWED_RETRIEVAL_LANES:
            raise PersonalLiteValidationError(
                f"Invalid retrieval_lane {retrieval_lane!r}; expected {sorted(ALLOWED_RETRIEVAL_LANES)}"
            )
        rerank_norm = str(rerank or "none").strip().lower()
        if rerank_norm not in ALLOWED_RERANK_MODES:
            raise PersonalLiteValidationError(
                f"Invalid rerank {rerank!r}; expected {sorted(ALLOWED_RERANK_MODES)}"
            )
        c3_norm = str(c3_mode or "off").strip().lower()
        if c3_norm not in ALLOWED_C3_MODES:
            raise PersonalLiteValidationError(f"Invalid c3_mode {c3_mode!r}; expected {sorted(ALLOWED_C3_MODES)}")
        phase_norm = str(epistemic_phase or "exhale_verify").strip().lower()
        if phase_norm not in ALLOWED_EPISTEMIC_PHASES:
            raise PersonalLiteValidationError(
                f"Invalid epistemic_phase {epistemic_phase!r}; expected {sorted(ALLOWED_EPISTEMIC_PHASES)}"
            )

        if mode_norm == "fast_kv" and c3_norm != "off":
            return {
                "ok": False,
                "error": "c3_incompatible_with_fast_kv",
                "detail": "c3_mode requires mode='standard' (fast_kv skips relation flags for 0ms path)",
                "items": [],
                "abstained": True,
            }
        if mode_norm == "fast_kv" and lane_norm == "corpus":
            return {
                "ok": False,
                "error": "corpus_incompatible_with_fast_kv",
                "detail": "retrieval_lane='corpus' requires mode='standard'",
                "items": [],
                "abstained": True,
            }
        if phase_norm == "exhale_verify" and ns.startswith("exp/"):
            return {
                "ok": False,
                "error": "exp_namespace_forbidden_in_exhale_verify",
                "detail": "exp/* namespaces require epistemic_phase='inhale_explore'",
                "items": [],
                "abstained": True,
            }

        if c3_norm != "off":
            from . import c3_gate as _c3_mod
            pos_check = _c3_mod.enforce_positive_intent_query(q)
            if not pos_check.get("ok", False):
                return {
                    "ok": False,
                    "error": "positive_intent_guard_rejected",
                    "detail": pos_check.get("reason") or "Negative/exclusion phrasing rejected (Anti-Pink-Elephant)",
                    "query_check": pos_check,
                    "items": [],
                    "abstained": True,
                }

        as_of_iso = _parse_iso_utc(as_of, field_name="as_of") if as_of else None
        fetch_k = min(MAX_LIMIT, max(limit * 3, limit + 8)) if c3_norm != "off" else limit

        # Compute query embedding OUTSIDE self._lock
        q_emb = self._compute_embeddings([q])
        q_model_id: Optional[str] = q_emb[0] if (q_emb and q_emb[1]) else None
        q_vec: Optional[List[float]] = q_emb[1][0] if (q_emb and q_emb[1]) else None

        # Single atomic DB read snapshot (BEGIN DEFERRED prevents cross-process read tearing)
        conn = self._require_conn()
        ns_lex_idx: Optional[_LexicalNamespaceIndex] = None
        fts5_used = False
        with self._lock:
            conn.execute("BEGIN DEFERRED")
            try:
                ep_snapshot = self._get_namespace_epoch_locked(conn, ns)
                apply_kind_prio = mode_norm == "standard" and mk_norm is None
                has_cjk_query = bool(re.search(r"[\u3131-\u318e\uac00-\ud7a3\u4e00-\u9fff\u3040-\u30ff]", q))
                fts_fast_rows: Optional[List[Dict[str, Any]]] = None
                if (
                    as_of_iso is None
                    and not self.crypto_enabled
                    and self._fts5_enabled
                    and not has_cjk_query
                    and lane_norm == "memory"
                    and q_model_id is None
                    and tag_norm is None
                    and doc_type_norm is None
                ):
                    # lite_items_fts indexes shared_local items only; bypass FTS5 ONLY if the caller's OWN
                    # viewer_agent_id or conversation_id owns private items (0-bit oracle for other agents' private items).
                    caller_has_private = False
                    priv_conds: List[str] = []
                    priv_params: List[Any] = [ns]
                    if viewer is not None:
                        priv_conds.append("(visibility = 'agent_private' AND agent_id = ?)")
                        priv_params.append(viewer)
                    if conv_filter is not None:
                        priv_conds.append("(visibility = 'conversation_private' AND conversation_id = ?)")
                        priv_params.append(conv_filter)
                    if priv_conds:
                        caller_has_private = (
                            conn.execute(
                                f"SELECT 1 FROM lite_items WHERE namespace = ? AND state = 'active' "
                                f"AND ({' OR '.join(priv_conds)}) LIMIT 1",
                                tuple(priv_params),
                            ).fetchone()
                            is not None
                        )
                    if not caller_has_private:
                        fts_fast_rows = self._fts5_fetch_candidates_locked(
                            conn,
                            ns,
                            q,
                            limit_rows=max(128, fetch_k * 4),
                            memory_kind=mk_norm,
                            agent_id=ag_filter,
                            session_id=sess_filter,
                            conversation_id=conv_filter,
                            apply_kind_priority=apply_kind_prio,
                            viewer_agent_id=viewer,
                            viewer_conversation_id=conv_filter,
                        )

                visible_corpus_n: Optional[int] = None
                if fts_fast_rows is not None:
                    fts5_used = True
                    # Count total visible active items matching filters so BM25 IDF is identical
                    # between FTS5 fast-path and viewer-scoped in-memory path (0-bit private oracle).
                    cnt_where = ["namespace = ?", "state = 'active'", "visibility = 'shared_local'"]
                    cnt_params: List[Any] = [ns]
                    if mk_norm is not None:
                        cnt_where.append("memory_kind = ?")
                        cnt_params.append(mk_norm)
                    if ag_filter is not None:
                        cnt_where.append("agent_id = ?")
                        cnt_params.append(ag_filter)
                    if sess_filter is not None:
                        cnt_where.append("session_id = ?")
                        cnt_params.append(sess_filter)
                    if conv_filter is not None:
                        cnt_where.append("conversation_id = ?")
                        cnt_params.append(conv_filter)
                    cnt_row = conn.execute(
                        f"SELECT COUNT(*) AS c FROM lite_items WHERE {' AND '.join(cnt_where)}",
                        tuple(cnt_params),
                    ).fetchone()
                    visible_corpus_n = int(cnt_row["c"]) if cnt_row is not None else len(fts_fast_rows)
                    all_visible = list(fts_fast_rows)
                    all_visible_by_id = {it["item_id"]: it for it in all_visible}
                    raw_rels = self._active_relations_snapshot(conn, ns, as_of_iso=None) if mode_norm == "standard" else []

                    def _hydrate_peer_subset(rel_subset: Sequence[Mapping[str, Any]], hops: int, *, cap: Optional[int]) -> None:
                        frontier_ids: Set[str] = set(all_visible_by_id.keys())
                        for _ in range(hops):
                            extra_peer_ids: Set[str] = set()
                            for rel in rel_subset:
                                s_id, t_id = str(rel["source_id"]), str(rel["target_id"])
                                if s_id in frontier_ids and t_id not in all_visible_by_id:
                                    extra_peer_ids.add(t_id)
                                elif t_id in frontier_ids and s_id not in all_visible_by_id:
                                    extra_peer_ids.add(s_id)
                            if not extra_peer_ids:
                                break
                            peer_list = sorted(extra_peer_ids)
                            if cap is not None:
                                peer_list = peer_list[:cap]
                            next_frontier: Set[str] = set()
                            for chunk_i in range(0, len(peer_list), 200):
                                batch = peer_list[chunk_i : chunk_i + 200]
                                ph = ",".join("?" for _ in batch)
                                peer_rows = conn.execute(
                                    f"SELECT * FROM lite_items WHERE namespace = ? AND state = 'active' AND item_id IN ({ph})",
                                    (ns, *batch),
                                ).fetchall()
                                for pr in peer_rows:
                                    if _is_item_visible_to_viewer(
                                        dict(pr), viewer_agent_id=viewer, conversation_id=conv_filter
                                    ):
                                        pit = self._row_to_item_dict(conn, pr, include_content=True)
                                        all_visible_by_id[pit["item_id"]] = pit
                                        next_frontier.add(pit["item_id"])
                            frontier_ids = next_frontier

                    # Pass A (non-starvable): hydrate SUPERSEDES / CONTRADICTS peers first so C1/C3 can NEVER be evicted by RELATED_TO
                    epistemic_rels = [r for r in raw_rels if str(r.get("rel_type") or "") in ("SUPERSEDES", "CONTRADICTS")]
                    if c3_norm == "prune_and_hydrate":
                        sup_rels_only = [r for r in epistemic_rels if str(r.get("rel_type") or "") == "SUPERSEDES"]
                        con_rels_only = [r for r in epistemic_rels if str(r.get("rel_type") or "") == "CONTRADICTS"]
                        # Follow SUPERSEDES chains up to 16 hops (matching c3_gate.py) so deep update chains always reach active tip
                        _hydrate_peer_subset(sup_rels_only, 16, cap=MAX_DAG_NODES)
                        _hydrate_peer_subset(con_rels_only, 1, cap=None)
                    else:
                        _hydrate_peer_subset(epistemic_rels, 1, cap=None)
                    # Pass B: hydrate RELATED_TO peers only when expand_hops > 0, then 1-hop epistemic peers for accurate C1 flags on related_items
                    if expand_hops > 0:
                        related_rels = [r for r in raw_rels if str(r.get("rel_type") or "") == "RELATED_TO"]
                        _hydrate_peer_subset(related_rels, int(expand_hops), cap=MAX_DAG_NODES)
                        _hydrate_peer_subset(epistemic_rels, 1, cap=None)
                    visible = [
                        it
                        for it in all_visible
                        if (mk_norm is None or it["memory_kind"] == mk_norm)
                        and (ag_filter is None or it["agent_id"] == ag_filter)
                        and (sess_filter is None or it["session_id"] == sess_filter)
                        and (conv_filter is None or it["conversation_id"] == conv_filter)
                        and _item_matches_meta_filters(it, tag_norm=tag_norm, doc_type_norm=doc_type_norm)
                    ]
                    raw_all_active = all_visible
                else:
                    if as_of_iso is None and not self.crypto_enabled:
                        cached_lex = self._lex_cache.get(ns)
                        if cached_lex is not None and cached_lex.epoch == ep_snapshot["epoch"]:
                            self._lex_cache.move_to_end(ns)
                            ns_lex_idx = cached_lex
                            raw_all_active = cached_lex.ordered_items()
                        else:
                            raw_all_active = self._fetch_visible_items_locked(conn, ns, include_all_visibilities=True)
                            ns_lex_idx = self._store_namespace_lex_cache_locked(ns, ep_snapshot["epoch"], raw_all_active)
                    else:
                        raw_all_active = self._fetch_visible_items_locked(
                            conn, ns, as_of_iso=as_of_iso, include_all_visibilities=True
                        )

                    all_visible = [
                        it
                        for it in raw_all_active
                        if _is_item_visible_to_viewer(it, viewer_agent_id=viewer, conversation_id=conv_filter)
                    ]
                    visible = [
                        it
                        for it in all_visible
                        if (mk_norm is None or it["memory_kind"] == mk_norm)
                        and (ag_filter is None or it["agent_id"] == ag_filter)
                        and (sess_filter is None or it["session_id"] == sess_filter)
                        and (conv_filter is None or it["conversation_id"] == conv_filter)
                        and _item_matches_meta_filters(it, tag_norm=tag_norm, doc_type_norm=doc_type_norm)
                    ]
                    all_visible_by_id = {it["item_id"]: it for it in all_visible}
                    raw_rels = self._active_relations_snapshot(conn, ns, as_of_iso=as_of_iso) if mode_norm == "standard" else []
                # B2: Filter active relations strictly to viewer-visible endpoints before C1 flags
                rels = _filter_relations_for_visible(raw_rels, set(all_visible_by_id.keys()))
                sup_set, con_set, _ = self._compute_c1_flags(rels)
                vec_by_id: Dict[str, bytes] = {}
                if q_model_id is not None:
                    vrows = conn.execute(
                        "SELECT item_id, vec_blob FROM lite_vectors WHERE namespace = ? AND model_id = ?",
                        (ns, q_model_id),
                    ).fetchall()
                    vec_by_id = {str(r["item_id"]): bytes(r["vec_blob"]) for r in vrows}

                eff_lane = lane_norm
                auto_lane_meta: Optional[Dict[str, Any]] = None
                if lane_norm == "auto":
                    if mode_norm == "fast_kv":
                        eff_lane = "memory"
                        auto_lane_meta = {"reason": "fast_kv_pinned_to_memory"}
                    else:
                        corpus_mod = self._load_corpus_rag_module()
                        eff_lane, auto_lane_meta = corpus_mod.detect_corpus_auto_lane(visible)

                bm25_ranked: List[Tuple[str, float]] = []
                corpus_fetch_k = max(fetch_k, rerank_top_n, 20)
                use_fuzzy = bool(fuzzy) and (ood_logit_floor is None)
                if eff_lane == "corpus" and visible:
                    corpus_mod = self._load_corpus_rag_module()
                    visible_id_set = {it["item_id"] for it in visible}
                    if as_of_iso is None and not self.crypto_enabled:
                        bm25_idx = self._get_or_build_bm25_locked(ns, ep_snapshot["epoch"], raw_all_active)
                        bm25_ranked = bm25_idx.search(
                            q, allowed_ids=visible_id_set, top_k=corpus_fetch_k * 2, fuzzy=use_fuzzy
                        )
                    else:
                        bm25_ranked = corpus_mod.score_bm25_ephemeral(
                            visible, q, top_k=corpus_fetch_k * 2, text_fn=_item_searchable_text, fuzzy=use_fuzzy
                        )
                conn.execute("COMMIT")
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

        cache_key = (
            (ns, mk_norm, ag_filter, sess_filter, conv_filter, viewer, tag_norm, doc_type_norm)
            if as_of_iso is None
            else None
        )

        if eff_lane == "corpus":
            ranked, abstained, engine_meta = self._rank_corpus_candidates(
                query=q,
                visible_items=visible,
                bm25_ranked=bm25_ranked,
                q_vec=q_vec,
                vec_by_id=vec_by_id,
                top_k=corpus_fetch_k,
                rerank=rerank_norm,
                rerank_top_n=rerank_top_n,
                ood_logit_floor=float(ood_logit_floor) if ood_logit_floor is not None else None,
                superseded_ids=sup_set if c3_norm != "off" else None,
                soft_demote_superseded_ids=sup_set if (mode_norm == "standard" and c3_norm == "off") else None,
                apply_kind_priority=apply_kind_prio,
                expand_hops=expand_hops,
            )
            if auto_lane_meta is not None:
                engine_meta["auto_routing"] = auto_lane_meta
        else:
            ranked, abstained, engine_meta = self._rank_candidates(
                ns,
                ep_snapshot["epoch"],
                cache_key,
                ns_lex_idx,
                q,
                visible,
                q_vec=q_vec,
                vec_by_id=vec_by_id,
                top_k=fetch_k,
                query_timestamp=query_timestamp or as_of_iso,
                apply_kind_priority=apply_kind_prio,
                superseded_ids=sup_set if (mode_norm == "standard" and c3_norm == "off") else None,
                visible_corpus_n=visible_corpus_n,
            )
            if fts5_used:
                engine_meta["fts5_fast_path"] = True
            if not ranked and use_fuzzy and visible:
                corpus_mod = self._load_corpus_rag_module()
                fz_hits = corpus_mod.score_bm25_ephemeral(
                    visible[:500], q, top_k=fetch_k, text_fn=_item_searchable_text, fuzzy=True
                )
                if fz_hits:
                    vis_map = {it["item_id"]: it for it in visible}
                    ranked = []
                    for iid, sc in fz_hits:
                        base_it = vis_map.get(iid)
                        if base_it is not None:
                            rec = dict(base_it)
                            rec["score"] = round(float(sc), 4)
                            rec["fuzzy_fallback"] = True
                            ranked.append(rec)
                    abstained = False
                    engine_meta["fuzzy_trigram_fallback"] = True
            if auto_lane_meta is not None:
                engine_meta["auto_routing"] = auto_lane_meta

        annotated: List[Dict[str, Any]] = []
        for it in ranked:
            entry = dict(it)
            if mode_norm == "standard":
                entry["superseded_by_edge"] = it["item_id"] in sup_set
                entry["has_active_contradiction"] = it["item_id"] in con_set
            else:
                entry["superseded_by_edge"] = None
                entry["has_active_contradiction"] = None
            annotated.append(entry)

        out: Dict[str, Any] = {
            "ok": True,
            "namespace": ns,
            "query": q,
            "recall_mode": mode_norm,
            "retrieval_lane": eff_lane,
            "requested_retrieval_lane": lane_norm,
            "as_of": as_of_iso or _now_utc_iso(),
            "abstained": abstained,
            "items": annotated[:limit],
            "recall_meta": engine_meta,
            "namespace_epoch": ep_snapshot,
        }
        if eff_lane == "corpus":
            out["corpus_rag"] = engine_meta

        if c3_norm == "off":
            if expand_hops > 0 and mode_norm == "standard" and out["items"]:
                out["related_items"] = _expand_related_items(
                    seed_items=out["items"],
                    all_visible_by_id=all_visible_by_id,
                    rels=rels,
                    sup_set=sup_set,
                    con_set=con_set,
                    max_hops=expand_hops,
                    prune_superseded=False,
                )
            return out

        if abstained or not annotated:
            out["items"] = []
            out["track3_c3"] = {
                "mode": c3_norm,
                "epistemic_phase": phase_norm,
                "epistemic_status": "ABSTAINED_EMPTY",
                "pruned_item_ids": [],
                "hydrated_replacement_ids": [],
                "conflict_pairs": [],
                "branches": [],
                "slot_starvation_prevented": False,
                "promotion_eligible": False,
            }
            return out

        dag_payload = None
        peer_item_store: Optional[Dict[str, Dict[str, Any]]] = None
        c3_rels = [r for r in rels if str(r.get("rel_type") or "") in ("SUPERSEDES", "CONTRADICTS")]
        if c3_norm == "prune_and_hydrate" and any(
            it.get("superseded_by_edge") or it.get("has_active_contradiction") for it in annotated
        ):
            seed_ids = [it["item_id"] for it in annotated]
            with self._lock:
                dag_payload = self._build_state_dag_locked(
                    conn,
                    ns,
                    all_visible_by_id,
                    c3_rels,
                    as_of_iso=as_of_iso,
                    seed_item_ids=seed_ids,
                    max_hops=16,
                    max_nodes=MAX_DAG_NODES,
                    allow_extended_hops=True,
                )
            peer_item_store = {}
            for node in dag_payload.get("nodes") or []:
                nid = str(node.get("node_id") or "")
                if nid in all_visible_by_id and nid not in sup_set:
                    p_copy = dict(all_visible_by_id[nid])
                    p_copy["superseded_by_edge"] = False
                    p_copy["has_active_contradiction"] = nid in con_set
                    peer_item_store[nid] = p_copy

        from . import c3_gate as _c3_mod

        c3_res = _c3_mod.apply_c3_search_gate(
            query=q,
            raw_items=annotated,
            limit=limit,
            c3_mode=c3_norm,
            recall_mode=mode_norm,
            epistemic_phase=phase_norm,
            expected_exp_namespace=ns if ns.startswith("exp/") else None,
            dag_payload=dag_payload,
            peer_item_store=peer_item_store,
        )
        if not c3_res.get("ok", False):
            err_code = str(c3_res.get("error") or c3_res.get("reason") or "c3_gate_failed")
            err_detail = str(c3_res.get("detail") or c3_res.get("reason") or "")
            return {
                "ok": False,
                "error": err_code,
                "detail": err_detail,
                "items": [],
                "abstained": True,
                "track3_c3": c3_res.get("track3_c3") or {
                    "mode": c3_norm,
                    "epistemic_phase": phase_norm,
                    "epistemic_status": str(c3_res.get("epistemic_status") or "GATE_REJECTED"),
                    "reason": err_code,
                },
            }

        final_items = list(c3_res.get("items") or [])
        out["items"] = final_items
        out["abstained"] = len(final_items) == 0
        out["track3_c3"] = c3_res.get("track3_c3")
        if expand_hops > 0 and mode_norm == "standard" and final_items:
            out["related_items"] = _expand_related_items(
                seed_items=final_items,
                all_visible_by_id=all_visible_by_id,
                rels=rels,
                sup_set=sup_set,
                con_set=con_set,
                max_hops=expand_hops,
                prune_superseded=True,
            )
        return out

    # ------------------------------------------------------------------
    # Fail-Closed Conformal Certification (visibility-filtered relations)
    # ------------------------------------------------------------------
    def certify(
        self,
        question: str,
        claims: Sequence[Mapping[str, Any]],
        *,
        namespace: str = "default",
        viewer_agent_id: Optional[str] = None,
        conversation_id: Optional[str] = None,
        as_of: Optional[str] = None,
        alpha: float = 0.01,
    ) -> Dict[str, Any]:
        if not isinstance(question, str) or not question.strip():
            raise PersonalLiteValidationError("question must be non-empty")
        if not isinstance(claims, list) or len(claims) == 0:
            raise PersonalLiteValidationError("claims must be a non-empty list")
        if isinstance(alpha, bool) or not isinstance(alpha, (int, float)) or not math.isfinite(float(alpha)):
            raise PersonalLiteValidationError("alpha must be a finite number in (0.0, 0.5]")
        alpha_f = float(alpha)
        if not (0.0 < alpha_f <= 0.5):
            raise PersonalLiteValidationError("alpha must be in (0.0, 0.5]")

        ns = _validate_namespace(namespace)
        viewer = _validate_optional_id(viewer_agent_id, field_name="viewer_agent_id")
        conv = _validate_optional_id(conversation_id, field_name="conversation_id")
        as_of_iso = _parse_iso_utc(as_of, field_name="as_of") if as_of else None

        norm_claims: List[Dict[str, Any]] = []
        requested_eids: Set[str] = set()
        has_empty_eids = False
        for c in claims:
            if not isinstance(c, Mapping):
                raise PersonalLiteValidationError("each claim must be a mapping")
            ctext = str(c.get("text") or "").strip()
            if not ctext:
                raise PersonalLiteValidationError("claim.text must be non-empty")
            raw_eids = c.get("evidence_ids")
            if not isinstance(raw_eids, list):
                raise PersonalLiteValidationError("claim.evidence_ids must be a list of item_id strings")
            if len(raw_eids) == 0:
                has_empty_eids = True
            eids = [_validate_id(e, field_name="evidence_id") for e in raw_eids]
            norm_claims.append({"text": ctext, "evidence_ids": eids})
            requested_eids.update(eids)

        if ns.startswith("exp/"):
            return {
                "ok": True,
                "certified": False,
                "calibration_status": "rejected_exp_namespace_not_certifiable",
                "namespace": ns,
                "as_of": as_of_iso or _now_utc_iso(),
                "results": [
                    {"text": c["text"], "certified": False, "reject_reason": "exp_namespace_not_certifiable"}
                    for c in norm_claims
                ],
            }

        if has_empty_eids:
            return {
                "ok": True,
                "certified": False,
                "calibration_status": "rejected_empty_evidence_ids",
                "namespace": ns,
                "as_of": as_of_iso or _now_utc_iso(),
                "results": [
                    {
                        "text": c["text"],
                        "certified": False,
                        "reject_reason": "empty_evidence_ids" if not c["evidence_ids"] else "batch_rejected_empty_evidence",
                    }
                    for c in norm_claims
                ],
            }

        conn = self._require_conn()
        with self._lock:
            visible = self._fetch_visible_items_locked(
                conn, ns, viewer_agent_id=viewer, viewer_conversation_id=conv, as_of_iso=as_of_iso
            )
            visible_by_id = {it["item_id"]: it for it in visible}
            rels = _filter_relations_for_visible(
                self._active_relations_snapshot(conn, ns, as_of_iso=as_of_iso), set(visible_by_id.keys())
            )
            sup_set, con_set, _ = self._compute_c1_flags(rels)

        evidence_by_id: Dict[str, str] = {}
        missing_or_inactive: List[str] = []
        superseded_cited: List[str] = []
        contradicted_cited: List[str] = []
        for eid in sorted(requested_eids):
            item = visible_by_id.get(eid)
            if item is None:
                missing_or_inactive.append(eid)
            else:
                evidence_by_id[eid] = item["content"]
                if eid in sup_set:
                    superseded_cited.append(eid)
                if eid in con_set:
                    contradicted_cited.append(eid)

        if missing_or_inactive:
            return {
                "ok": True,
                "certified": False,
                "calibration_status": "rejected_missing_or_inactive_evidence",
                "namespace": ns,
                "as_of": as_of_iso or _now_utc_iso(),
                "missing_evidence_ids": missing_or_inactive,
                "superseded_evidence_ids": superseded_cited,
                "contradicted_evidence_ids": contradicted_cited,
                "results": [
                    {"text": c["text"], "certified": False, "reject_reason": "missing_or_inactive_evidence"}
                    for c in norm_claims
                ],
            }

        if superseded_cited or contradicted_cited:
            return {
                "ok": True,
                "certified": False,
                "calibration_status": "rejected_superseded_or_contradicted_evidence",
                "namespace": ns,
                "as_of": as_of_iso or _now_utc_iso(),
                "superseded_evidence_ids": superseded_cited,
                "contradicted_evidence_ids": contradicted_cited,
                "results": [
                    {"text": c["text"], "certified": False, "reject_reason": "superseded_or_contradicted_evidence"}
                    for c in norm_claims
                ],
            }

        if self._certify_fn is not None:
            try:
                raw_verdict = self._certify_fn(question.strip(), norm_claims, evidence_by_id)
            except Exception as exc:
                return {
                    "ok": True,
                    "certified": False,
                    "calibration_status": "uncalibrated_verifier_error",
                    "sidecar_error": type(exc).__name__,
                    "namespace": ns,
                    "as_of": as_of_iso or _now_utc_iso(),
                    "results": [
                        {"text": c["text"], "certified": False, "reject_reason": "verifier_error"}
                        for c in norm_claims
                    ],
                }
            validated = _validate_certify_verdict(raw_verdict, len(norm_claims))
            if validated is None:
                return {
                    "ok": True,
                    "certified": False,
                    "calibration_status": "uncalibrated_malformed_sidecar_response",
                    "namespace": ns,
                    "as_of": as_of_iso or _now_utc_iso(),
                    "results": [
                        {"text": c["text"], "certified": False, "reject_reason": "malformed_verifier_response"}
                        for c in norm_claims
                    ],
                }
            return {
                **validated,
                "ok": True,
                "certified": validated["certified"],
                "namespace": ns,
                "as_of": as_of_iso or _now_utc_iso(),
                "calibration_status": "calibrated_conformal_verifier",
                "superseded_evidence_ids": [],
                "contradicted_evidence_ids": [],
            }

        if self.conformal_sidecar_url and self.local_ml_mode != "embedded":
            url = f"{self.conformal_sidecar_url}/certify_claims"
            try:
                raw_verdict = _http_post_json_no_redirect(
                    url,
                    {
                        "question": question.strip(),
                        "claims": norm_claims,
                        "evidence_by_id": evidence_by_id,
                        "alpha": alpha_f,
                        "strict_atomic_split": True,
                        "no_cache": True,
                    },
                    timeout_sec=10.0,
                )
            except Exception as exc:
                if self._local_conformal is None:
                    return {
                        "ok": True,
                        "certified": False,
                        "calibration_status": "uncalibrated_sidecar_unreachable",
                        "sidecar_available": False,
                        "sidecar_error": type(exc).__name__,
                        "namespace": ns,
                        "as_of": as_of_iso or _now_utc_iso(),
                        "results": [
                            {"text": c["text"], "certified": False, "reject_reason": "conformal_sidecar_unreachable"}
                            for c in norm_claims
                        ],
                    }
                raw_verdict = None
            if raw_verdict is not None:
                validated = _validate_certify_verdict(raw_verdict, len(norm_claims))
                if validated is None:
                    return {
                        "ok": True,
                        "certified": False,
                        "calibration_status": "uncalibrated_malformed_sidecar_response",
                        "sidecar_available": True,
                        "namespace": ns,
                        "as_of": as_of_iso or _now_utc_iso(),
                        "results": [
                            {"text": c["text"], "certified": False, "reject_reason": "malformed_sidecar_response"}
                            for c in norm_claims
                        ],
                    }
                return {
                    **validated,
                    "ok": True,
                    "certified": validated["certified"],
                    "namespace": ns,
                    "as_of": as_of_iso or _now_utc_iso(),
                    "calibration_status": "calibrated_conformal_sidecar",
                    "sidecar_available": True,
                    "superseded_evidence_ids": [],
                    "contradicted_evidence_ids": [],
                }

        if self._local_conformal is not None:
            try:
                raw_emb_verdict = self._local_conformal.certify_claims(
                    question.strip(), norm_claims, evidence_by_id, alpha=alpha_f
                )
            except Exception:
                raw_emb_verdict = None
            if raw_emb_verdict is not None:
                validated_emb = _validate_certify_verdict(raw_emb_verdict, len(norm_claims))
                if validated_emb is not None:
                    raw_status = str(raw_emb_verdict.get("calibration_status") or "").strip()
                    eff_status = (
                        raw_status
                        if raw_status.startswith("uncalibrated")
                        else "calibrated_conformal_embedded"
                    )
                    return {
                        **validated_emb,
                        "ok": True,
                        "certified": validated_emb["certified"],
                        "namespace": ns,
                        "as_of": as_of_iso or _now_utc_iso(),
                        "calibration_status": eff_status,
                        "sidecar_available": False,
                        "embedded_conformal_used": True,
                        "superseded_evidence_ids": [],
                        "contradicted_evidence_ids": [],
                    }

        diagnostics = []
        for c in norm_claims:
            ctoks = _tokenize_simple(c["text"])
            ev_toks: Set[str] = set()
            for eid in c["evidence_ids"]:
                ev_toks.update(_tokenize_simple(evidence_by_id.get(eid, "")))
            overlap = round(len(ctoks & ev_toks) / max(1, len(ctoks)), 4) if ctoks else 0.0
            diagnostics.append(
                {
                    "text": c["text"],
                    "evidence_ids": c["evidence_ids"],
                    "certified": False,
                    "reject_reason": "uncalibrated_no_conformal_sidecar",
                    "non_certified_lexical_overlap": overlap,
                }
            )
        return {
            "ok": True,
            "certified": False,
            "calibration_status": "uncalibrated_no_sidecar",
            "sidecar_available": False,
            "non_certified_diagnostic_only": True,
            "namespace": ns,
            "as_of": as_of_iso or _now_utc_iso(),
            "superseded_evidence_ids": [],
            "contradicted_evidence_ids": [],
            "results": diagnostics,
        }

    # ------------------------------------------------------------------
    # Turn-0 Index, Hindsight-Lite working_state, Sessions, and Handoffs
    # ------------------------------------------------------------------
    def _decrypt_working_state_topic_locked(
        self, conn: sqlite3.Connection, ns: str, row: sqlite3.Row
    ) -> str:
        tkey = str(row["topic_key"])
        raw_topic = str(row["topic"] or "")
        return self._decrypt_text(conn, raw_topic, aad=self._aad_for(ns, f"topic:{tkey}", "topic"))

    def _decrypt_working_state_row_locked(
        self, conn: sqlite3.Connection, ns: str, row: sqlite3.Row
    ) -> Tuple[str, Optional[Dict[str, Any]]]:
        tkey = str(row["topic_key"])
        summary = self._decrypt_text(
            conn, str(row["summary_markdown"]), aad=self._aad_for(ns, f"topic:{tkey}", "summary")
        )
        raw_ws = row["working_state_json"]
        ws_val: Optional[Dict[str, Any]] = None
        if raw_ws:
            dec_ws = self._decrypt_text(conn, str(raw_ws), aad=self._aad_for(ns, f"topic:{tkey}", "ws"))
            ws_val = json.loads(dec_ws)
        return summary, ws_val

    def memory_index(
        self,
        *,
        action: str = "index",
        namespace: str = "default",
        prefix: str = "",
        topic: str = "",
        summary_markdown: Optional[str] = None,
        working_state: Optional[Mapping[str, Any]] = None,
        evidence_ids: Optional[Sequence[str]] = None,
        memory_kind: Optional[str] = None,
        agent_id: Optional[str] = None,
        session_id: Optional[str] = None,
        conversation_id: Optional[str] = None,
        viewer_agent_id: Optional[str] = None,
        from_agent: Optional[str] = None,
        to_agent: Optional[str] = None,
        title: str = "",
        status: Optional[str] = None,
        after_seq: int = 0,
        ack_up_to_seq: Optional[int] = None,
        max_lines: int = 120,
        as_of: Optional[str] = None,
        seed_item_ids: Optional[Sequence[str]] = None,
        max_hops: int = 2,
    ) -> Dict[str, Any]:
        act = str(action or "index").strip().lower()
        ns = _validate_namespace(namespace)

        if act == "project_state_dag":
            return self.project_state_dag(
                namespace=ns,
                as_of=as_of,
                seed_item_ids=seed_item_ids,
                max_hops=max_hops,
                viewer_agent_id=viewer_agent_id,
                conversation_id=conversation_id,
            )

        if act == "upsert_session":
            return self.upsert_session(
                session_id=session_id or "",
                conversation_id=conversation_id or "",
                agent_id=agent_id or viewer_agent_id or "default",
                namespace=ns,
                title=title,
                working_state=working_state,
            )

        if act == "close_session":
            return self.close_session(
                session_id=session_id or "",
                namespace=ns,
                viewer_agent_id=viewer_agent_id,
            )

        if act == "sessions":
            return self.list_sessions(
                namespace=ns,
                agent_id=agent_id,
                conversation_id=conversation_id,
                viewer_agent_id=viewer_agent_id,
                status=status,
                limit=max_lines,
            )

        if act == "post_handoff":
            return self.post_handoff(
                from_agent=from_agent or agent_id or viewer_agent_id or "",
                to_agent=to_agent or "",
                topic=topic,
                summary=summary_markdown or "",
                namespace=ns,
                conversation_id=conversation_id,
                session_id=session_id,
                item_ids=evidence_ids,
            )

        if act == "poll_handoffs":
            cap = _validate_strict_int(max_lines, field_name="max_lines", lo=1, hi=200)
            return self.poll_handoffs(
                to_agent=to_agent or viewer_agent_id or agent_id or "",
                namespace=ns,
                after_seq=after_seq,
                from_agent=from_agent,
                conversation_id=conversation_id,
                ack_up_to_seq=ack_up_to_seq,
                limit=min(100, cap),
            )

        if act == "upsert_synthesis":
            if str(topic or "").strip().startswith(_ENC_PREFIX):
                raise PersonalLiteValidationError("topic must not start with internal encryption marker")
            tkey = _topic_key(topic)
            summary = str(summary_markdown or "").strip()
            if not summary:
                raise PersonalLiteValidationError("summary_markdown is required for upsert_synthesis")
            if len(summary) > MAX_TOPIC_SUMMARY_CHARS:
                raise PersonalLiteValidationError(f"summary_markdown exceeds {MAX_TOPIC_SUMMARY_CHARS} chars")
            if summary.startswith(_ENC_PREFIX):
                raise PersonalLiteValidationError("summary_markdown must not start with internal encryption marker")
            ws_norm = _validate_working_state_local(working_state)
            if evidence_ids is not None and not isinstance(evidence_ids, list):
                raise PersonalLiteValidationError("evidence_ids must be a list of item_id strings")
            ev_list = [_validate_id(e, field_name="evidence_id") for e in (evidence_ids or [])]
            conn = self._require_conn()
            with self._lock:
                with self._write_tx(conn):
                    ep = self._get_namespace_epoch_locked(conn, ns)["epoch"]
                    now = _now_utc_iso()
                    stored_topic = topic.strip()
                    stored_summary = summary
                    raw_ws_json = (
                        json.dumps(ws_norm, ensure_ascii=False, sort_keys=True) if ws_norm is not None else None
                    )
                    stored_ws = raw_ws_json
                    if self.crypto_enabled:
                        dek_id, key = self._ensure_dek(conn, scope_type="topic", scope_ref=f"{ns}:{tkey}")
                        stored_topic = self._encrypt_text(
                            topic.strip(), dek_id=dek_id, key=key, aad=self._aad_for(ns, f"topic:{tkey}", "topic")
                        )
                        stored_summary = self._encrypt_text(
                            summary, dek_id=dek_id, key=key, aad=self._aad_for(ns, f"topic:{tkey}", "summary")
                        )
                        if raw_ws_json is not None:
                            stored_ws = self._encrypt_text(
                                raw_ws_json, dek_id=dek_id, key=key, aad=self._aad_for(ns, f"topic:{tkey}", "ws")
                            )
                    conn.execute(
                        """
                        INSERT INTO lite_working_state(
                            namespace, topic_key, topic, summary_markdown, working_state_json,
                            evidence_ids_json, source_epoch, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(namespace, topic_key) DO UPDATE SET
                            topic = excluded.topic,
                            summary_markdown = excluded.summary_markdown,
                            working_state_json = excluded.working_state_json,
                            evidence_ids_json = excluded.evidence_ids_json,
                            source_epoch = excluded.source_epoch,
                            updated_at = excluded.updated_at
                        """,
                        (
                            ns, tkey, stored_topic, stored_summary, stored_ws,
                            json.dumps(ev_list, ensure_ascii=False), ep, now,
                        ),
                    )
            return {
                "ok": True,
                "action": "upsert_synthesis",
                "namespace": ns,
                "topic": topic.strip(),
                "topic_key": tkey,
                "source_epoch": ep,
                "working_state": ws_norm,
                "updated_at": now,
            }

        if act == "reflect":
            tkey = _topic_key(topic)
            conn = self._require_conn()
            with self._lock:
                row = conn.execute(
                    "SELECT * FROM lite_working_state WHERE namespace = ? AND topic_key = ?",
                    (ns, tkey),
                ).fetchone()
                ep_now = self._get_namespace_epoch_locked(conn, ns)["epoch"]
                if row is None:
                    return {
                        "ok": True,
                        "action": "reflect",
                        "namespace": ns,
                        "topic": topic.strip(),
                        "topic_key": tkey,
                        "found": False,
                        "summary_markdown": "",
                        "working_state": None,
                        "freshness": "missing",
                        "current_epoch": ep_now,
                    }
                dec_topic = self._decrypt_working_state_topic_locked(conn, ns, row)
                summary, ws_val = self._decrypt_working_state_row_locked(conn, ns, row)
                src_ep = int(row["source_epoch"])
                return {
                    "ok": True,
                    "action": "reflect",
                    "namespace": ns,
                    "topic": dec_topic,
                    "topic_key": tkey,
                    "found": True,
                    "summary_markdown": summary,
                    "working_state": ws_val,
                    "evidence_ids": json.loads(row["evidence_ids_json"] or "[]"),
                    "source_epoch": src_ep,
                    "current_epoch": ep_now,
                    "freshness": "fresh" if src_ep == ep_now else "stale",
                    "updated_at": str(row["updated_at"]),
                }

        if act == "index":
            cap = _validate_strict_int(max_lines, field_name="max_lines", lo=1, hi=200)
            pref = str(prefix or "").strip()
            ag = _validate_optional_id(agent_id, field_name="agent_id")
            sess = _validate_optional_id(session_id, field_name="session_id")
            conv = _validate_optional_id(conversation_id, field_name="conversation_id")
            viewer = _validate_optional_id(viewer_agent_id, field_name="viewer_agent_id")
            conn = self._require_conn()
            with self._lock:
                all_vis = self._fetch_visible_items_locked(
                    conn, ns, viewer_agent_id=viewer, viewer_conversation_id=conv
                )
                all_vis_ids = {it["item_id"] for it in all_vis}
                visible = [
                    it
                    for it in all_vis
                    if (memory_kind is None or it["memory_kind"] == _validate_memory_kind(memory_kind))
                    and (ag is None or it["agent_id"] == ag)
                    and (sess is None or it["session_id"] == sess)
                    and (conv is None or it["conversation_id"] == conv)
                ]
                rels = _filter_relations_for_visible(self._active_relations_snapshot(conn, ns), all_vis_ids)
                sup_set, con_set, _ = self._compute_c1_flags(rels)
                ep_info = self._get_namespace_epoch_locked(conn, ns)
            lines: List[str] = []
            pointers: List[Dict[str, Any]] = []
            for it in visible:
                if pref and not it["content"].startswith(pref):
                    continue
                one_line = re.sub(r"\s+", " ", it["content"])[:110]
                sup = it["item_id"] in sup_set
                con = it["item_id"] in con_set
                flags = []
                if sup:
                    flags.append("SUPERSEDED")
                if con:
                    flags.append("CONFLICT")
                flag_s = f" [{','.join(flags)}]" if flags else ""
                ag_tag = f"@{it['agent_id']}" if it.get("agent_id") else ""
                lines.append(
                    f"- [{it['item_id'][:8]}] ({it['memory_kind']},{it['valid_time'][:10]},{ag_tag}){flag_s} {one_line}"
                )
                pointers.append(
                    {
                        "item_id": it["item_id"],
                        "memory_kind": it["memory_kind"],
                        "agent_id": it["agent_id"],
                        "session_id": it["session_id"],
                        "conversation_id": it["conversation_id"],
                        "visibility": it["visibility"],
                        "valid_time": it["valid_time"],
                        "superseded_by_edge": sup,
                        "has_active_contradiction": con,
                        "preview": one_line,
                    }
                )
                if len(lines) >= cap:
                    break
            return {
                "ok": True,
                "action": "index",
                "namespace": ns,
                "count": len(pointers),
                "namespace_epoch": ep_info,
                "catalog_markdown": "\n".join(lines),
                "pointers": pointers,
            }

        raise PersonalLiteValidationError(
            f"Unsupported index action {action!r}; expected "
            "index|reflect|upsert_synthesis|project_state_dag|sessions|upsert_session|close_session|post_handoff|poll_handoffs"
        )

    # ------------------------------------------------------------------
    # Export bundle (Personal Lite -> Enterprise Mories migration)
    # ------------------------------------------------------------------
    def export_bundle(
        self,
        *,
        namespace: str = "default",
        include_revoked: bool = False,
        agent_id: Optional[str] = None,
        session_id: Optional[str] = None,
        conversation_id: Optional[str] = None,
        viewer_agent_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        ns = _validate_namespace(namespace)
        ag = _validate_optional_id(agent_id, field_name="agent_id")
        sess = _validate_optional_id(session_id, field_name="session_id")
        conv = _validate_optional_id(conversation_id, field_name="conversation_id")
        viewer = _validate_optional_id(viewer_agent_id, field_name="viewer_agent_id")
        is_scoped_slice = any(x is not None for x in (ag, sess, conv))
        conn = self._require_conn()
        with self._lock:
            if include_revoked:
                rows = conn.execute(
                    "SELECT * FROM lite_items WHERE namespace = ? AND state != 'purged' ORDER BY created_at ASC",
                    (ns,),
                ).fetchall()
                items = []
                for r in rows:
                    if not _is_item_visible_to_viewer(dict(r), viewer_agent_id=viewer, conversation_id=conv):
                        continue
                    if ag and str(r["agent_id"]) != ag:
                        continue
                    if sess and r["session_id"] != sess:
                        continue
                    if conv and r["conversation_id"] != conv:
                        continue
                    try:
                        items.append(self._row_to_item_dict(conn, r, include_content=True))
                    except PersonalLiteKeyDestroyedError:
                        continue
            else:
                items = self._fetch_visible_items_locked(
                    conn,
                    ns,
                    agent_id=ag,
                    session_id=sess,
                    conversation_id=conv,
                    viewer_agent_id=viewer,
                )
            item_ids_set = {it["item_id"] for it in items}
            rels = _filter_relations_for_visible(self._active_relations_snapshot(conn, ns), item_ids_set)
            working_states: List[Dict[str, Any]] = []
            # Only export namespace-wide working_states on unscoped namespace exports
            if not is_scoped_slice:
                ws_rows = conn.execute(
                    "SELECT * FROM lite_working_state WHERE namespace = ? ORDER BY topic ASC",
                    (ns,),
                ).fetchall()
                for r in ws_rows:
                    try:
                        dec_topic = self._decrypt_working_state_topic_locked(conn, ns, r)
                        summary, ws_val = self._decrypt_working_state_row_locked(conn, ns, r)
                    except PersonalLiteKeyDestroyedError:
                        continue
                    working_states.append(
                        {
                            "topic": dec_topic,
                            "summary_markdown": summary,
                            "working_state": ws_val,
                            "evidence_ids": json.loads(r["evidence_ids_json"] or "[]"),
                            "source_epoch": int(r["source_epoch"]),
                            "updated_at": str(r["updated_at"]),
                        }
                    )
            ep_info = self._get_namespace_epoch_locked(conn, ns)
        bundle = {
            "schema_version": "mories.personal_lite.export.v2",
            "exported_at": _now_utc_iso(),
            "namespace": ns,
            "namespace_epoch": ep_info,
            "items": items,
            "relations": rels,
            "working_states": working_states,
        }
        canon = json.dumps(bundle, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        bundle["bundle_sha256"] = _sha256_text(canon)
        return bundle

    # ------------------------------------------------------------------
    # Runtime status snapshot
    # ------------------------------------------------------------------
    def status(self) -> Dict[str, Any]:
        conn = self._require_conn()
        with self._lock:
            counts_rows = conn.execute(
                "SELECT state, COUNT(*) AS c FROM lite_items GROUP BY state"
            ).fetchall()
            state_counts = {str(r["state"]): int(r["c"]) for r in counts_rows}
            rel_row = conn.execute(
                "SELECT COUNT(*) AS c FROM lite_relations WHERE state = 'active'"
            ).fetchone()
            vec_row = conn.execute("SELECT COUNT(*) AS c FROM lite_vectors").fetchone()
            ws_row = conn.execute("SELECT COUNT(*) AS c FROM lite_working_state").fetchone()
            sess_row = conn.execute(
                "SELECT COUNT(*) AS c FROM lite_sessions WHERE status = 'active'"
            ).fetchone()
            inbox_row = conn.execute(
                "SELECT COUNT(*) AS c FROM lite_agent_inbox WHERE state = 'unread'"
            ).fetchone()
            agent_row = conn.execute(
                "SELECT COUNT(DISTINCT agent_id) AS c FROM lite_items WHERE state = 'active'"
            ).fetchone()
        db_bytes = self.db_path.stat().st_size if self.db_path.exists() else 0
        rss_mib = None
        try:
            import resource

            ru = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            rss_mib = round(ru / (1024 * 1024) if os.uname().sysname == "Darwin" else ru / 1024, 2)
        except Exception:
            pass
        return {
            "ok": True,
            "edition": "mories_lite_zero_docker",
            "engine_version": LITE_ENGINE_VERSION,
            "schema_version": LITE_SCHEMA_VERSION,
            "storage_engine": "sqlite_wal_secure_delete",
            "db_path": str(self.db_path),
            "db_size_bytes": db_bytes,
            "read_only": self.read_only,
            "crypto_enabled": self.crypto_enabled,
            "kek_wrapping_enabled": self._kek_bytes is not None,
            "fts5_enabled": self._fts5_enabled,
            "embedding_sidecar_configured": bool((not self.crypto_enabled) and (self.embedding_base_url or self._embed_fn or self._local_embedder)),
            "conformal_sidecar_configured": bool(self.conformal_sidecar_url or self._certify_fn or self._local_conformal),
            "local_ml_mode": self.local_ml_mode,
            "item_counts": state_counts,
            "distinct_active_agents": int(agent_row["c"]) if agent_row else 0,
            "active_sessions": int(sess_row["c"]) if sess_row else 0,
            "unread_handoffs": int(inbox_row["c"]) if inbox_row else 0,
            "active_relations": int(rel_row["c"]) if rel_row else 0,
            "stored_vectors": int(vec_row["c"]) if vec_row else 0,
            "working_state_topics": int(ws_row["c"]) if ws_row else 0,
            "process_peak_rss_mib": rss_mib,
        }
