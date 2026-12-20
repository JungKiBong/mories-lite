"""Disposable Ephemeral Context Offloading & Metadata-Only Passive Activity Store (Mories Lite v0.10.0).

Security & Architecture Invariants (Grill-Me Locked):
  1. Separate Disposable Sidecar DB (`<lite_home>/ephemeral/<project>.db`, 0700 dir, 0600 file):
     - Zero write amplification or lock contention on canonical SoR DB (`projects/<slug>.db`).
     - 100% compatible with `read_only=1` reference Knowledge Packs.
     - Impossible to contaminate `pack create`, `export_bundle`, or `projects.py` limits.
  2. Fail-Closed Under `crypto_enabled=True`:
     - Refuses plaintext ephemeral capture/event persistence whenever the target project DB has
       `crypto_enabled=True` unless `allow_plaintext_ephemeral=True` is explicitly passed.
  3. Zero RCE & Metadata-Only Passive `PostToolUse`:
     - Never executes shell/code subprocesses (`mories-lite capture` only reads piped stdin).
     - `track-event` NEVER denies native tools (always exits 0, empty stdout), fast-filters noisy
       read-only tools BEFORE opening SQLite, and stores metadata ONLY (relative path, exit code,
       git subcommand, runner name — NEVER raw command args or raw stderr text).
  4. Pre-Write Secret Redaction & Strict Scoping:
     - Redacts credentials, tokens, DSNs, RRNs, cards, and CLI flags before SQLite write.
     - Binds every capture/event to `(project, namespace, agent_id, session_id)` to prevent IDOR.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
import urllib.parse

from .corpus_rag import OkapiBM25Index, tokenize_corpus_text
from .lifecycle import sanitize_untrusted_text
from .projects import resolve_lite_home, validate_project_slug
from .store import (
    PersonalLiteValidationError,
    _chmod_0600_best_effort,
    _validate_db_path,
    _validate_namespace,
)

EPHEMERAL_SCHEMA_VERSION = "mories.ephemeral.v1"

DEFAULT_CAPTURE_MAX_INPUT_BYTES = 4 * 1024 * 1024
HARD_CAPTURE_MAX_INPUT_BYTES = 16 * 1024 * 1024
DEFAULT_CAPTURE_MAX_RETURN_BYTES = 4_096
HARD_CAPTURE_MAX_RETURN_BYTES = 16_384
DEFAULT_CAPTURE_TTL_SEC = 3_600
HARD_CAPTURE_TTL_SEC = 86_400
DEFAULT_EVENT_TTL_SEC = 86_400
MAX_EVENT_RING_ROWS = 200
MAX_CAPTURES_PER_PROJECT = 64
MAX_CHUNKS_PER_CAPTURE = 512
MAX_TRACK_EVENT_STDIN_BYTES = 2 * 1024 * 1024
FILE_EDIT_COALESCE_SEC = 60.0

_CAPTURE_ID_RE = re.compile(r"\Acap_[0-9a-f]{12,24}\Z")
_SAFE_BIN_RE = re.compile(r"\A[A-Za-z0-9._+-]{1,48}\Z")

_EPHEMERAL_REDACT_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("[REDACTED_PRIVATE_KEY]", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")),
    ("[REDACTED_PRIVATE_KEY]", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("[REDACTED_TOKEN]", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{30,}|pypi-[A-Za-z0-9_-]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b")),
    ("[REDACTED_TOKEN]", re.compile(r"(?:\bBearer\s+[A-Za-z0-9._-]{20,}|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b)")),
    ("[REDACTED_DB_URI]", re.compile(r"\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?)://[^/\s@]*:[^/\s@]+@")),
    ("[REDACTED_RRN]", re.compile(r"\b\d{6}-[1-4]\d{6}\b")),
    ("[REDACTED_CARD]", re.compile(r"\b(?:\d{4}[-\s]){3}\d{4}\b")),
    ("[REDACTED_SECRET_ASSIGN]", re.compile(r"(?i)([\"']?\b[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|ACCESS_KEY|AUTH_TOKEN|PRIVATE_KEY|COOKIE)[A-Z0-9_]*\b[\"']?\s*[:=]\s*)(?:\"([^\"\n]{6,})\"|'([^'\n]{6,})'|([^\s'\",;}\n]{6,}))")),
    ("[REDACTED_CLI_SECRET]", re.compile(r"(?i)(--(?:token|password|passwd|secret|api-key|auth|key)\s*[=\s]\s*)(?:\"([^\"\n]{4,})\"|'([^'\n]{4,})'|([^\s'\"\n]{4,}))")),
    ("[STRIPPED_BCC_HEADER]", re.compile(r"(?im)^\s*(?:bcc|비밀참조)\s*[:：].*(?:\n[ \t]+.*)*")),
)

_PYTEST_SPLIT_RE = re.compile(
    r"^(?:FAILED\s+|ERROR\s+|={3,}\s*(?:FAILURES|ERRORS|short test summary)|Traceback \(most recent call last\):)",
    re.MULTILINE,
)
_ERROR_LINE_RE = re.compile(
    r"(?:(?:^|[\s\[])(?:FAILED|ERROR|FATAL|CRITICAL)(?:[\s\]:]|$)"
    r"|Traceback \(most recent call last\):"
    r"|\b[A-Z][A-Za-z0-9]*(?:Error|Exception):"
    r"|^---\s+FAIL:"
    r"|^FAIL\s+"
    r"|^error\[E\d+\]:"
    r"|\bpanic:"
    r"|exit code [1-9])",
    re.MULTILINE,
)

# Noisy read-only tools skipped BEFORE touching SQLite (zero write storms)
_NOISY_READONLY_TOOLS: frozenset[str] = frozenset({
    "read", "read_file", "view", "view_file", "grep", "grep_search", "glob", "find",
    "ls", "list_dir", "webfetch", "web_fetch", "search_web", "websearch",
    "mories_lite_search", "mories_lite_status", "mories_lite_certify",
    "mories_search", "mories_memory_access", "mories_version",
})
_FILE_EDIT_TOOLS: frozenset[str] = frozenset({
    "edit", "edit_file", "write", "write_file", "multiedit", "multi_edit",
    "apply_patch", "patch", "notebookedit", "replace_file_content", "multi_replace_file_content",
})
_SHELL_TOOLS: frozenset[str] = frozenset({
    "bash", "shell", "run_command", "terminal", "exec", "execute", "command",
})
_MEMORY_WRITE_TOOLS: frozenset[str] = frozenset({
    "mories_lite_remember", "mories_lite_item", "mories_ingest", "mories_sync",
})
_READONLY_SHELL_BINS: frozenset[str] = frozenset({
    "ls", "cat", "head", "tail", "rg", "grep", "find", "pwd", "echo", "wc", "which", "stat", "file",
})
_READONLY_GIT_SUBCMDS: frozenset[str] = frozenset({
    "status", "diff", "log", "show", "branch", "rev-parse", "ls-files", "blame",
})
_MUTATING_GIT_SUBCMDS: frozenset[str] = frozenset({
    "commit", "checkout", "switch", "merge", "rebase", "reset", "cherry-pick", "tag", "stash",
})
_TEST_RUNNERS: frozenset[str] = frozenset({
    "pytest", "vitest", "jest", "mocha", "cargo", "go", "npm", "pnpm", "yarn", "unittest", "ruff", "mypy",
})


def _now_ts() -> float:
    return time.time()


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def validate_capture_id(raw: Optional[str]) -> str:
    s = str(raw or "").strip()
    if not s or not _CAPTURE_ID_RE.fullmatch(s):
        raise PersonalLiteValidationError(f"Invalid capture_id {raw!r}; expected 'cap_<12-24 hex>'")
    return s


def _collapse_single_line(text: str, *, max_len: int = 160) -> str:
    s = sanitize_untrusted_text(str(text or ""))
    s = re.sub(r"[\r\n]+", " ", s)
    s = re.sub(r"\s{2,}", " ", s).strip()
    return s[:max_len]


def redact_ephemeral_text(text: str) -> Tuple[str, int]:
    """Deterministically redact secrets, tokens, DSNs, RRNs, cards, and CLI secret flags before SQLite write."""
    out = sanitize_untrusted_text(str(text or ""))
    hits = 0
    for repl, pat in _EPHEMERAL_REDACT_PATTERNS:
        if repl in ("[REDACTED_SECRET_ASSIGN]", "[REDACTED_CLI_SECRET]"):
            new_out, n = pat.subn(r"\1[REDACTED]", out)
        else:
            new_out, n = pat.subn(repl, out)
        if n > 0:
            hits += n
            out = new_out
    return out, hits


def _detect_main_db_crypto_fail_closed(main_db_path: Optional[Path]) -> bool:
    """Inspect main project SQLite DB read-only to detect crypto mode (fails closed on errors or DEKs)."""
    if main_db_path is None:
        return False
    p = Path(main_db_path)
    if not p.is_file():
        return False
    if p.is_symlink():
        return True
    try:
        quoted = urllib.parse.quote(str(p.resolve()), safe="/:")
        conn = sqlite3.connect(f"file:{quoted}?mode=ro", uri=True, timeout=1.0)
        try:
            conn.execute("PRAGMA trusted_schema = OFF")
            conn.execute("PRAGMA query_only = ON")
            row = conn.execute("SELECT v FROM lite_meta WHERE k = 'crypto_enabled'").fetchone()
            if row is not None and str(row[0]).strip().lower() in ("1", "true", "yes"):
                return True
            try:
                dek_row = conn.execute("SELECT 1 FROM lite_deks LIMIT 1").fetchone()
                if dek_row is not None:
                    return True
            except sqlite3.Error:
                pass
            try:
                enc_row = conn.execute("SELECT 1 FROM lite_items WHERE content LIKE 'ENC_V1:%' LIMIT 1").fetchone()
                if enc_row is not None:
                    return True
            except sqlite3.Error:
                pass
            return False
        finally:
            conn.close()
    except sqlite3.Error:
        return True


def assert_ephemeral_allowed(
    main_db_path: Optional[Path],
    *,
    crypto_enabled: Optional[bool] = None,
    allow_plaintext_ephemeral: bool = False,
) -> None:
    """Fail closed when attempting plaintext ephemeral storage on an encrypted project DB or MORIES_LITE_CRYPTO=1."""
    if allow_plaintext_ephemeral:
        return
    env_crypto = os.environ.get("MORIES_LITE_CRYPTO", "0").strip().lower() in ("1", "true", "yes")
    is_crypto = (
        env_crypto
        or bool(crypto_enabled)
        or _detect_main_db_crypto_fail_closed(main_db_path)
    )
    if is_crypto:
        raise PersonalLiteValidationError(
            "Refusing plaintext ephemeral capture/activity storage for crypto_enabled=True DB "
            "(pass --allow-plaintext-ephemeral / allow_plaintext_ephemeral=True to opt in explicitly)"
        )


def resolve_ephemeral_db_path(
    project: str,
    *,
    home: Optional[str | Path] = None,
    custom_db_path: Optional[str | Path] = None,
) -> Path:
    """Resolve disposable sidecar `<lite_home>/ephemeral/<slug>.db` (never inside `projects/`)."""
    root = resolve_lite_home(home)
    eph_dir = root / "ephemeral"
    if eph_dir.is_symlink():
        raise PersonalLiteValidationError("Ephemeral directory must not be a symlink")
    if custom_db_path is not None and str(custom_db_path).strip():
        digest = hashlib.sha256(str(Path(custom_db_path).expanduser().resolve()).encode("utf-8")).hexdigest()[:12]
        filename = f"custom-{digest}.db"
    else:
        slug = validate_project_slug(project or "personal", allow_personal=True)
        filename = f"{slug}.db"
    return _validate_db_path(eph_dir / filename)


def _chmod_ephemeral_family_0600(db_path: Path) -> None:
    _chmod_0600_best_effort(db_path)
    for suffix in ("-wal", "-shm"):
        _chmod_0600_best_effort(Path(f"{db_path}{suffix}"))


def _connect_ephemeral(db_path: Path, *, create: bool = True) -> Optional[sqlite3.Connection]:
    if not create and not db_path.is_file():
        return None
    if not create:
        quoted = urllib.parse.quote(str(db_path.resolve()), safe="/:")
        conn = sqlite3.connect(f"file:{quoted}?mode=ro", uri=True, timeout=0.25, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 250")
        conn.execute("PRAGMA trusted_schema = OFF")
        conn.execute("PRAGMA query_only = ON")
        return conn
    db_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(db_path.parent, 0o700)
    except OSError:
        pass
    conn = sqlite3.connect(str(db_path), timeout=0.25, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 250")
    conn.execute("PRAGMA trusted_schema = OFF")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    _init_ephemeral_schema(conn)
    _chmod_ephemeral_family_0600(db_path)
    return conn


def _init_ephemeral_schema(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ephemeral_captures (
            capture_id TEXT PRIMARY KEY,
            namespace TEXT NOT NULL DEFAULT 'default',
            agent_id TEXT NOT NULL DEFAULT 'default',
            session_id TEXT NOT NULL DEFAULT '',
            title TEXT NOT NULL DEFAULT '',
            intent TEXT NOT NULL DEFAULT '',
            format_hint TEXT NOT NULL DEFAULT 'log',
            raw_bytes INTEGER NOT NULL DEFAULT 0,
            returned_bytes INTEGER NOT NULL DEFAULT 0,
            chunk_count INTEGER NOT NULL DEFAULT 0,
            redactions_count INTEGER NOT NULL DEFAULT 0,
            created_at REAL NOT NULL,
            expires_at REAL NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ephemeral_chunks (
            chunk_id TEXT PRIMARY KEY,
            capture_id TEXT NOT NULL,
            chunk_index INTEGER NOT NULL,
            line_start INTEGER NOT NULL DEFAULT 1,
            line_end INTEGER NOT NULL DEFAULT 1,
            has_error INTEGER NOT NULL DEFAULT 0,
            content TEXT NOT NULL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_eph_chunks_cap ON ephemeral_chunks(capture_id, chunk_index)")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ephemeral_events (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            namespace TEXT NOT NULL DEFAULT 'default',
            agent_id TEXT NOT NULL DEFAULT 'default',
            session_id TEXT NOT NULL DEFAULT '',
            event_type TEXT NOT NULL,
            tool_name TEXT NOT NULL DEFAULT '',
            target TEXT NOT NULL DEFAULT '',
            exit_code INTEGER,
            created_at REAL NOT NULL,
            expires_at REAL NOT NULL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_eph_events_exp ON ephemeral_events(expires_at, seq)")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ephemeral_telemetry (
            k TEXT PRIMARY KEY,
            v INTEGER NOT NULL DEFAULT 0
        )
        """
    )


def _bump_telemetry(conn: sqlite3.Connection, updates: Mapping[str, int]) -> None:
    for k, delta in updates.items():
        if int(delta) == 0:
            continue
        conn.execute(
            "INSERT INTO ephemeral_telemetry(k, v) VALUES (?, ?) "
            "ON CONFLICT(k) DO UPDATE SET v = v + excluded.v",
            (str(k), int(delta)),
        )


def _gc_expired_locked(conn: sqlite3.Connection, now_ts: float) -> Tuple[int, int]:
    exp_caps = [
        str(r["capture_id"])
        for r in conn.execute("SELECT capture_id FROM ephemeral_captures WHERE expires_at <= ?", (now_ts,)).fetchall()
    ]
    # Also enforce MAX_CAPTURES_PER_PROJECT cap (evict oldest first)
    all_caps = [
        str(r["capture_id"])
        for r in conn.execute("SELECT capture_id FROM ephemeral_captures ORDER BY created_at DESC").fetchall()
    ]
    if len(all_caps) > MAX_CAPTURES_PER_PROJECT:
        exp_caps.extend(all_caps[MAX_CAPTURES_PER_PROJECT:])
    exp_caps = list(dict.fromkeys(exp_caps))
    for cid in exp_caps:
        conn.execute("DELETE FROM ephemeral_chunks WHERE capture_id = ?", (cid,))
        conn.execute("DELETE FROM ephemeral_captures WHERE capture_id = ?", (cid,))

    cur_ev = conn.execute("DELETE FROM ephemeral_events WHERE expires_at <= ?", (now_ts,))
    ev_deleted = max(0, int(cur_ev.rowcount or 0))
    # Ring buffer cap (<= MAX_EVENT_RING_ROWS)
    cur_ring = conn.execute(
        "DELETE FROM ephemeral_events WHERE seq NOT IN ("
        "SELECT seq FROM ephemeral_events ORDER BY seq DESC LIMIT ?)",
        (MAX_EVENT_RING_ROWS,),
    )
    ev_deleted += max(0, int(cur_ring.rowcount or 0))
    return len(exp_caps), ev_deleted


def _detect_format_hint(text: str) -> str:
    head = text[:2000].lstrip()
    if _PYTEST_SPLIT_RE.search(text):
        return "pytest_trace"
    if head.startswith(("{", "[")):
        return "json"
    if re.search(r"^#{1,4}\s+\S", text[:4000], re.MULTILINE):
        return "markdown"
    return "log"


def _extract_focused_snippet(
    content: str,
    *,
    line_start: int,
    line_end: int,
    intent_tokens: set[str],
    max_chars: int = 1_200,
    context_lines: int = 3,
) -> str:
    """Focus bulky log chunks onto error/intent lines ± context while preserving exact line ranges."""
    lines = content.split("\n")
    header = f"[L{line_start}-{line_end}]"
    if len(content) <= max_chars and len(lines) <= 24:
        return f"{header}\n{content}"
    hit_indices: List[int] = []
    for i, ln in enumerate(lines):
        if _ERROR_LINE_RE.search(ln):
            hit_indices.append(i)
            continue
        if intent_tokens:
            low = ln.lower()
            if any(tok in low for tok in intent_tokens):
                hit_indices.append(i)
    if not hit_indices:
        # No specific hit inside chunk -> keep bounded head lines
        clipped = content[:max_chars].rstrip()
        if len(content) > max_chars:
            clipped += "\n... (truncated; re-query via capture_id)"
        return f"{header}\n{clipped}"

    keep = [False] * len(lines)
    for hi in hit_indices:
        lo = max(0, hi - context_lines)
        up = min(len(lines), hi + context_lines + 1)
        for j in range(lo, up):
            keep[j] = True

    out_lines: List[str] = [header]
    omitted = 0
    used = len(header)
    for i, ln in enumerate(lines):
        if keep[i]:
            if omitted > 0:
                marker = f"... ({omitted} lines omitted) ..."
                if used + len(marker) + 1 <= max_chars:
                    out_lines.append(marker)
                    used += len(marker) + 1
                omitted = 0
            if used + len(ln) + 1 > max_chars:
                if len(out_lines) == 1:
                    out_lines.append(ln[: max(64, max_chars - used - 4)])
                break
            out_lines.append(ln)
            used += len(ln) + 1
        else:
            omitted += 1
    if omitted > 0 and used + 32 <= max_chars:
        out_lines.append(f"... ({omitted} lines omitted) ...")
    return "\n".join(out_lines)


def chunk_ephemeral_text(
    text: str,
    *,
    target_chars: int = 900,
    max_chars: int = 2_400,
    overlap_lines: int = 2,
) -> Tuple[str, List[Dict[str, Any]]]:
    """Pure-stdlib format-aware chunking preserving stack traces, code fences, and exact line ranges."""
    clean = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    fmt = _detect_format_hint(clean)
    lines = clean.split("\n")
    if not lines or not clean.strip():
        return fmt, []

    # Dynamically scale chunk size up to 8,192 chars for multi-MB or blank-line-rich logs so up to 4 MiB fits inside 512 chunks without tail drop
    eff_max_chars = int(max_chars)
    eff_target_chars = int(target_chars)
    if len(clean) > (MAX_CHUNKS_PER_CAPTURE - 16) * eff_target_chars:
        needed_target = (len(clean) // max(1, MAX_CHUNKS_PER_CAPTURE - 16)) + 128
        eff_target_chars = max(eff_target_chars, min(6_400, needed_target))
        eff_max_chars = max(eff_max_chars, min(8_192, int(eff_target_chars * 1.25) + 128))

    chunks: List[Dict[str, Any]] = []
    cur_lines: List[str] = []
    cur_start = 1
    cur_len = 0
    in_fence = False

    def _flush(end_line: int) -> None:
        nonlocal cur_lines, cur_len
        body = "\n".join(cur_lines).strip()
        if body:
            chunks.append(
                {
                    "chunk_index": len(chunks),
                    "line_start": cur_start,
                    "line_end": max(cur_start, end_line),
                    "has_error": 1 if _ERROR_LINE_RE.search(body) else 0,
                    "content": body[:eff_max_chars],
                }
            )
        cur_lines = []
        cur_len = 0

    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line[:eff_max_chars]
        stripped = line.strip()
        if stripped.startswith(("```", "~~~")):
            in_fence = not in_fence

        should_split = False
        if cur_lines and not in_fence:
            if fmt == "pytest_trace" and _PYTEST_SPLIT_RE.match(line) and cur_len >= 200:
                should_split = True
            elif fmt == "markdown" and re.match(r"^#{1,4}\s+\S", line) and cur_len >= 200:
                should_split = True
            elif cur_len >= eff_target_chars and (not stripped or cur_len + len(line) > eff_max_chars):
                should_split = True
        elif cur_lines and cur_len + len(line) > eff_max_chars:
            should_split = True

        if should_split:
            prev_lines = list(cur_lines)
            _flush(idx - 1)
            if len(chunks) >= MAX_CHUNKS_PER_CAPTURE:
                break
            ov = prev_lines[-overlap_lines:] if (overlap_lines > 0 and fmt != "markdown") else []
            cur_lines = list(ov)
            cur_start = max(1, idx - len(ov))
            cur_len = sum(len(x) + 1 for x in cur_lines)

        if not cur_lines:
            cur_start = idx
        cur_lines.append(line)
        cur_len += len(line) + 1

    if cur_lines and len(chunks) < MAX_CHUNKS_PER_CAPTURE:
        _flush(len(lines))

    return fmt, chunks


def capture_output(
    raw_text: str,
    *,
    project: str = "personal",
    home: Optional[str | Path] = None,
    main_db_path: Optional[Path] = None,
    crypto_enabled: Optional[bool] = None,
    custom_db_path: Optional[str | Path] = None,
    namespace: str = "default",
    agent_id: str = "default",
    session_id: str = "",
    intent: str = "",
    title: str = "",
    ttl_seconds: int = DEFAULT_CAPTURE_TTL_SEC,
    max_return_bytes: int = DEFAULT_CAPTURE_MAX_RETURN_BYTES,
    max_input_bytes: int = DEFAULT_CAPTURE_MAX_INPUT_BYTES,
    allow_plaintext_ephemeral: bool = False,
) -> Dict[str, Any]:
    """Offload bulky tool/command output into the disposable sidecar DB and return compact intent-matched snippets."""
    assert_ephemeral_allowed(
        main_db_path,
        crypto_enabled=crypto_enabled,
        allow_plaintext_ephemeral=allow_plaintext_ephemeral,
    )
    ns = _validate_namespace(namespace)
    eff_agent = str(agent_id or "default").strip()[:128] or "default"
    eff_sess = str(session_id or "").strip()[:128]
    eff_ttl = max(60, min(HARD_CAPTURE_TTL_SEC, int(ttl_seconds or DEFAULT_CAPTURE_TTL_SEC)))
    eff_max_ret = max(512, min(HARD_CAPTURE_MAX_RETURN_BYTES, int(max_return_bytes or DEFAULT_CAPTURE_MAX_RETURN_BYTES)))
    eff_max_in = max(1024, min(HARD_CAPTURE_MAX_INPUT_BYTES, int(max_input_bytes or DEFAULT_CAPTURE_MAX_INPUT_BYTES)))

    raw_bytes_encoded = str(raw_text or "").encode("utf-8", errors="replace")
    raw_len = len(raw_bytes_encoded)
    truncated_input = raw_len > eff_max_in
    if truncated_input:
        bounded_text = raw_bytes_encoded[:eff_max_in].decode("utf-8", errors="ignore")
    else:
        bounded_text = str(raw_text or "")

    redacted_text, redaction_hits = redact_ephemeral_text(bounded_text)
    clean_intent_raw, _ = redact_ephemeral_text(str(intent or "").strip()[:512])
    clean_title_raw, _ = redact_ephemeral_text(str(title or "").strip()[:160])
    clean_intent = _collapse_single_line(clean_intent_raw, max_len=512)
    clean_title = _collapse_single_line(clean_title_raw, max_len=160)

    fmt, chunks = chunk_ephemeral_text(redacted_text)
    total_lines_in_input = redacted_text.count("\n") + (1 if redacted_text else 0)
    chunks_truncated = bool(chunks and chunks[-1]["line_end"] < total_lines_in_input)
    if chunks_truncated:
        truncated_input = True
    capture_id = f"cap_{secrets.token_hex(8)}"
    now_ts = _now_ts()
    expires_at = now_ts + float(eff_ttl)

    # Select highest-value focused snippets within `eff_max_ret` (full chunks remain lossless in SQLite!)
    selected: List[Dict[str, Any]] = []
    if chunks:
        intent_tokens = {t for t in tokenize_corpus_text(clean_intent) if len(t) >= 3} if clean_intent else set()
        if clean_intent:
            idx = OkapiBM25Index()
            by_id: Dict[str, Dict[str, Any]] = {}
            for ch in chunks:
                cid_k = f"c{ch['chunk_index']}"
                by_id[cid_k] = ch
                idx.upsert(cid_k, ch["content"])
            ranked = idx.search(clean_intent, top_k=min(12, len(chunks)), fuzzy=True)
            chosen_order = [by_id[k] for k, _ in ranked if k in by_id]
            if not chosen_order:
                chosen_order = [c for c in chunks if c["has_error"]] + chunks[:2] + chunks[-1:]
        else:
            err_chunks = [c for c in chunks if c["has_error"]]
            chosen_order = err_chunks + chunks[:2] + chunks[-2:]

        seen_idx: set[int] = set()
        used_bytes = 0
        per_snippet_cap = max(480, min(1_200, eff_max_ret // 2))
        for ch in chosen_order:
            cidx = int(ch["chunk_index"])
            if cidx in seen_idx:
                continue
            seen_idx.add(cidx)
            rem_bytes = eff_max_ret - used_bytes - (4 if selected else 0)
            if selected and rem_bytes < 240:
                break
            snippet_block = _extract_focused_snippet(
                ch["content"],
                line_start=int(ch["line_start"]),
                line_end=int(ch["line_end"]),
                intent_tokens=intent_tokens,
                max_chars=min(per_snippet_cap, max(240, rem_bytes)),
            )
            b_len = len(snippet_block.encode("utf-8"))
            if selected and (used_bytes + b_len + 4) > eff_max_ret:
                # Trim cleanly on byte boundary if enough budget remains, otherwise skip and try smaller chunks
                if rem_bytes >= 300:
                    snippet_block = snippet_block.encode("utf-8")[:rem_bytes].decode("utf-8", errors="ignore").rstrip()
                    b_len = len(snippet_block.encode("utf-8"))
                else:
                    continue
            if not selected and b_len > eff_max_ret:
                snippet_block = snippet_block.encode("utf-8")[:eff_max_ret].decode("utf-8", errors="ignore")
                b_len = len(snippet_block.encode("utf-8"))
            selected.append(
                {
                    "chunk_index": cidx,
                    "line_start": int(ch["line_start"]),
                    "line_end": int(ch["line_end"]),
                    "has_error": bool(ch["has_error"]),
                    "snippet": snippet_block,
                }
            )
            used_bytes += b_len + 4

    joined_snippets = "\n---\n".join(s["snippet"] for s in selected)
    returned_bytes = len(joined_snippets.encode("utf-8"))
    saved_bytes = max(0, raw_len - returned_bytes)
    savings_pct = round((saved_bytes / float(raw_len)) * 100.0, 1) if raw_len > 0 else 0.0
    est_tokens_saved = saved_bytes // 4

    eph_db = resolve_ephemeral_db_path(project, home=home, custom_db_path=custom_db_path)
    conn = _connect_ephemeral(eph_db, create=True)
    assert conn is not None
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            _gc_expired_locked(conn, now_ts)
            conn.execute(
                """
                INSERT INTO ephemeral_captures(
                    capture_id, namespace, agent_id, session_id, title, intent, format_hint,
                    raw_bytes, returned_bytes, chunk_count, redactions_count, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    capture_id, ns, eff_agent, eff_sess, clean_title, clean_intent, fmt,
                    raw_len, returned_bytes, len(chunks), redaction_hits, now_ts, expires_at,
                ),
            )
            for ch in chunks:
                ch_id = f"{capture_id}:{ch['chunk_index']}"
                conn.execute(
                    """
                    INSERT INTO ephemeral_chunks(chunk_id, capture_id, chunk_index, line_start, line_end, has_error, content)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (ch_id, capture_id, ch["chunk_index"], ch["line_start"], ch["line_end"], ch["has_error"], ch["content"]),
                )
            _bump_telemetry(
                conn,
                {
                    "bytes_offloaded": raw_len,
                    "bytes_returned": returned_bytes,
                    "estimated_tokens_saved": est_tokens_saved,
                    "captures_count": 1,
                },
            )
            conn.execute("COMMIT")
            _chmod_ephemeral_family_0600(eph_db)
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()

    header = (
        f"[capture: {capture_id} | {raw_len}B -> {returned_bytes}B ({savings_pct}% saved, ~{est_tokens_saved} tok) "
        f"| {len(chunks)} chunks | fmt={fmt} | TTL {eff_ttl // 60}m"
        f"{' | truncated_input=true' if truncated_input else ''}]"
    )
    rendered = (
        f"{header}\n"
        f"<untrusted_recalled_memory source=\"ephemeral_capture\" capture_id=\"{capture_id}\">\n"
        f"{joined_snippets}\n"
        f"</untrusted_recalled_memory>\n"
        f"[re-query full capture: mories_lite_search(query=\"...\", capture_id=\"{capture_id}\")]"
    )
    return {
        "ok": True,
        "capture_id": capture_id,
        "project": project,
        "namespace": ns,
        "format_hint": fmt,
        "chunk_count": len(chunks),
        "raw_bytes": raw_len,
        "returned_bytes": returned_bytes,
        "savings_pct": savings_pct,
        "estimated_tokens_saved": est_tokens_saved,
        "redactions_count": redaction_hits,
        "truncated_input": truncated_input,
        "ttl_seconds": eff_ttl,
        "snippets": selected,
        "rendered": rendered,
    }


def search_ephemeral_captures(
    query: str,
    *,
    project: str = "personal",
    home: Optional[str | Path] = None,
    custom_db_path: Optional[str | Path] = None,
    namespace: str = "default",
    viewer_agent_id: Optional[str] = None,
    session_id: Optional[str] = None,
    capture_id: Optional[str] = None,
    limit: int = 8,
    fuzzy: bool = True,
) -> Dict[str, Any]:
    """Query non-expired ephemeral capture chunks scoped strictly by project/namespace/agent/session/capture_id."""
    ns = _validate_namespace(namespace)
    clean_q = str(query or "").strip()
    if not clean_q:
        raise PersonalLiteValidationError("query must be non-empty")
    clean_cap = validate_capture_id(capture_id) if (capture_id is not None and str(capture_id).strip()) else None
    eff_limit = max(1, min(32, int(limit or 8)))
    eph_db = resolve_ephemeral_db_path(project, home=home, custom_db_path=custom_db_path)
    conn = _connect_ephemeral(eph_db, create=False)
    if conn is None:
        empty_no_db: Dict[str, Any] = {
            "ok": True,
            "retrieval_lane": "ephemeral",
            "capture_id": clean_cap,
            "items": [],
            "count": 0,
            "fuzzy_used": False,
        }
        if clean_cap is not None:
            empty_no_db["capture_status"] = "not_found_or_expired"
        return empty_no_db
    now_ts = _now_ts()
    try:
        clauses = ["c.namespace = ?", "c.expires_at > ?"]
        params: List[Any] = [ns, now_ts]
        if clean_cap is not None:
            clauses.append("c.capture_id = ?")
            params.append(clean_cap)
        if viewer_agent_id is not None and str(viewer_agent_id).strip():
            eff_v = str(viewer_agent_id).strip()
            clauses.append("c.agent_id = ?")
            params.append(eff_v)
        if session_id is not None and str(session_id).strip():
            # Allow unscoped CLI captures (session_id='') within same (project, namespace, agent_id) while isolating distinct sessions
            clauses.append("(c.session_id = ? OR c.session_id = '')")
            params.append(str(session_id).strip())

        sql = (
            "SELECT ch.chunk_id, ch.capture_id, ch.chunk_index, ch.line_start, ch.line_end, "
            "ch.has_error, ch.content, c.title, c.format_hint, c.created_at "
            "FROM ephemeral_chunks ch "
            "JOIN ephemeral_captures c ON c.capture_id = ch.capture_id "
            f"WHERE {' AND '.join(clauses)} "
            "ORDER BY c.created_at DESC, ch.chunk_index ASC LIMIT 1000"
        )
        rows = conn.execute(sql, tuple(params)).fetchall()
    finally:
        conn.close()

    if not rows:
        empty_out: Dict[str, Any] = {
            "ok": True,
            "retrieval_lane": "ephemeral",
            "capture_id": clean_cap,
            "items": [],
            "count": 0,
            "fuzzy_used": False,
        }
        if clean_cap is not None:
            empty_out["capture_status"] = "not_found_or_expired"
        return empty_out

    idx = OkapiBM25Index()
    row_map: Dict[str, sqlite3.Row] = {}
    for r in rows:
        cid_k = str(r["chunk_id"])
        row_map[cid_k] = r
        title_txt = str(r["title"] or "").strip()
        searchable = f"{title_txt}\n{r['content']}" if title_txt else str(r["content"])
        idx.upsert(cid_k, searchable)

    exact = idx.search(clean_q, top_k=eff_limit, fuzzy=False)
    fuzzy_used = False
    ranked = exact
    if not ranked and fuzzy:
        ranked = idx.search(clean_q, top_k=eff_limit, fuzzy=True)
        fuzzy_used = bool(ranked)

    items: List[Dict[str, Any]] = []
    for chunk_id, score in ranked:
        r = row_map[chunk_id]
        items.append(
            {
                "item_id": chunk_id,
                "capture_id": str(r["capture_id"]),
                "chunk_index": int(r["chunk_index"]),
                "line_start": int(r["line_start"]),
                "line_end": int(r["line_end"]),
                "has_error": bool(r["has_error"]),
                "title": str(r["title"] or ""),
                "format_hint": str(r["format_hint"] or "log"),
                "score": round(float(score), 4),
                "content": str(r["content"]),
                "trust_boundary": "untrusted_ephemeral_capture",
            }
        )
    return {
        "ok": True,
        "retrieval_lane": "ephemeral",
        "capture_id": clean_cap,
        "items": items,
        "count": len(items),
        "fuzzy_used": fuzzy_used,
    }


def _safe_relative_target(raw_path: str, cwd: str = "") -> str:
    """Reduce any file path strictly to safe single-line redacted relative path or basename."""
    s = _collapse_single_line(str(raw_path or ""), max_len=240)
    if not s:
        return ""
    try:
        p = Path(s)
        candidate = ""
        if cwd and p.is_absolute():
            try:
                rel = p.resolve().relative_to(Path(cwd).resolve())
                rel_s = str(rel).replace("\\", "/")
                if ".." not in rel.parts:
                    candidate = rel_s[:160]
            except Exception:
                pass
        if not candidate and p.is_absolute():
            parts = [pt for pt in p.parts[-2:] if pt not in ("/", "\\", "..")]
            candidate = "/".join(parts)[:160]
        elif not candidate:
            clean_parts = [pt for pt in p.parts if pt not in ("..", "")]
            candidate = "/".join(clean_parts)[:160]
        redacted, _ = redact_ephemeral_text(candidate)
        return _collapse_single_line(redacted, max_len=160)
    except Exception:
        return ""


def _parse_shell_metadata(cmd_str: str, exit_code: Optional[int]) -> Optional[Tuple[str, str]]:
    """Extract ONLY safe binary/subcommand metadata from a shell command (NEVER command arguments!)."""
    s = str(cmd_str or "").strip()
    if not s:
        return None
    # Handle chained commands like `cd subdir && pytest -q | mories-lite capture` -> pick main command segment
    segments = [seg.strip() for seg in re.split(r"\s*(?:&&|;|\|\|)\s*", s) if seg.strip()]
    chosen_seg = segments[-1] if segments else s
    # If piped into `mories-lite capture`, inspect the upstream producer segment
    if "|" in chosen_seg:
        pipe_parts = [p.strip() for p in chosen_seg.split("|") if p.strip()]
        if len(pipe_parts) >= 2 and "mories-lite" in pipe_parts[-1] and "capture" in pipe_parts[-1]:
            chosen_seg = pipe_parts[-2]
        else:
            chosen_seg = pipe_parts[0]
    # Strip leading env var assignments like `FOO=bar pytest ...` without storing values
    tokens = chosen_seg.split()
    idx = 0
    while idx < len(tokens) and "=" in tokens[idx] and not tokens[idx].startswith("-"):
        idx += 1
    if idx >= len(tokens):
        return None
    raw_bin = Path(tokens[idx]).name.lower()
    if not _SAFE_BIN_RE.fullmatch(raw_bin):
        raw_bin = "cmd"
    # Handle `python -m pytest`, `uv run pytest`, `poetry run pytest`, `npx jest`
    sub = tokens[idx + 1].lower() if (idx + 1 < len(tokens)) else ""
    if raw_bin in ("python", "python3", "uv", "uvx") and sub == "-m" and (idx + 2 < len(tokens)):
        mod_bin = tokens[idx + 2].lower()
        if mod_bin in _TEST_RUNNERS:
            raw_bin = mod_bin
    elif raw_bin in ("uv", "poetry", "pipenv", "pdm") and sub == "run" and (idx + 2 < len(tokens)):
        run_bin = Path(tokens[idx + 2]).name.lower()
        if run_bin in ("python", "python3") and (idx + 4 < len(tokens)) and tokens[idx + 3].lower() == "-m":
            mod_bin = tokens[idx + 4].lower()
            if mod_bin in _TEST_RUNNERS:
                raw_bin = mod_bin
        elif run_bin in _TEST_RUNNERS or run_bin == "git":
            raw_bin = run_bin
            sub = tokens[idx + 3].lower() if (idx + 3 < len(tokens)) else ""
    elif raw_bin in ("uv", "npx") and sub in _TEST_RUNNERS:
        raw_bin = sub

    # Pre-DB fast filter: ignore exit-0 read-only shell commands
    if exit_code in (None, 0):
        if raw_bin in _READONLY_SHELL_BINS:
            return None
        if raw_bin == "git" and sub in _READONLY_GIT_SUBCMDS:
            return None

    if raw_bin == "git" and sub in _MUTATING_GIT_SUBCMDS:
        return ("git_op", f"git {sub}")
    if raw_bin in _TEST_RUNNERS:
        return ("test_run", raw_bin)
    if exit_code is not None and exit_code != 0:
        return ("command_fail", raw_bin)
    return None


def parse_passive_hook_payload(raw_json: str) -> Optional[Dict[str, Any]]:
    """Normalize Claude Code / Codex / OpenCode PostToolUse JSON into metadata-only event dict (or None to skip)."""
    if not raw_json or len(raw_json.encode("utf-8", errors="replace")) > MAX_TRACK_EVENT_STDIN_BYTES:
        return None
    try:
        obj = json.loads(raw_json)
    except Exception:
        return None
    if not isinstance(obj, Mapping):
        return None

    tool_raw = str(obj.get("tool_name") or obj.get("tool") or obj.get("name") or "").strip()
    tool_low = tool_raw.lower()
    if not tool_low or tool_low in _NOISY_READONLY_TOOLS:
        return None

    cwd = str(obj.get("cwd") or obj.get("directory") or "").strip()
    session_id = str(obj.get("session_id") or obj.get("sessionID") or "").strip()[:128]
    tool_input = obj.get("tool_input") or obj.get("input") or obj.get("arguments") or {}
    if isinstance(tool_input, str):
        try:
            tool_input = json.loads(tool_input)
        except Exception:
            tool_input = {}
    if not isinstance(tool_input, Mapping):
        tool_input = {}

    # Extract integer exit code if present (or boolean is_error/isError -> 1; never store stdout/stderr text!)
    exit_code: Optional[int] = None
    is_err_flag = False
    for cand_container in (obj, obj.get("tool_response"), obj.get("metadata"), obj.get("result")):
        if isinstance(cand_container, Mapping):
            for ek in ("exit_code", "exitCode", "exit", "returncode"):
                val = cand_container.get(ek)
                if isinstance(val, int) and not isinstance(val, bool):
                    exit_code = val
                    break
            if cand_container.get("is_error") is True or cand_container.get("isError") is True:
                is_err_flag = True
        if exit_code is not None:
            break
    if exit_code is None and is_err_flag:
        exit_code = 1

    if tool_low in _FILE_EDIT_TOOLS:
        fpath = str(
            tool_input.get("file_path")
            or tool_input.get("path")
            or tool_input.get("Path")
            or tool_input.get("TargetFile")
            or ""
        )
        rel = _safe_relative_target(fpath, cwd=cwd)
        if not rel:
            return None
        return {
            "event_type": "file_edit",
            "tool_name": tool_low[:48],
            "target": rel,
            "exit_code": exit_code,
            "session_id": session_id,
            "cwd": cwd,
        }

    if tool_low in _SHELL_TOOLS:
        cmd_str = str(
            tool_input.get("command")
            or tool_input.get("CommandLine")
            or tool_input.get("cmd")
            or ""
        )
        parsed = _parse_shell_metadata(cmd_str, exit_code)
        if parsed is None:
            return None
        ev_type, target = parsed
        return {
            "event_type": ev_type,
            "tool_name": tool_low[:48],
            "target": target[:64],
            "exit_code": exit_code,
            "session_id": session_id,
            "cwd": cwd,
        }

    if tool_low in _MEMORY_WRITE_TOOLS:
        return {
            "event_type": "memory_write",
            "tool_name": tool_low[:48],
            "target": tool_low[:48],
            "exit_code": exit_code,
            "session_id": session_id,
            "cwd": cwd,
        }

    return None


def record_passive_tool_event(
    raw_json: str,
    *,
    project: str = "personal",
    home: Optional[str | Path] = None,
    main_db_path: Optional[Path] = None,
    crypto_enabled: Optional[bool] = None,
    custom_db_path: Optional[str | Path] = None,
    namespace: str = "default",
    agent_id: str = "default",
    allow_plaintext_ephemeral: bool = False,
    parsed_event: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Metadata-only passive PostToolUse logger (fast-filters noisy tools BEFORE opening SQLite)."""
    parsed = dict(parsed_event) if parsed_event is not None else parse_passive_hook_payload(raw_json)
    if parsed is None:
        return {"ok": True, "recorded": False, "skipped_reason": "filtered_noisy_or_empty"}

    assert_ephemeral_allowed(
        main_db_path,
        crypto_enabled=crypto_enabled,
        allow_plaintext_ephemeral=allow_plaintext_ephemeral,
    )
    ns = _validate_namespace(namespace)
    eff_agent = str(agent_id or "default").strip()[:128] or "default"
    now_ts = _now_ts()
    expires_at = now_ts + float(DEFAULT_EVENT_TTL_SEC)
    eph_db = resolve_ephemeral_db_path(project, home=home, custom_db_path=custom_db_path)

    try:
        conn = _connect_ephemeral(eph_db, create=True)
        assert conn is not None
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                # 60s per-file coalescing to prevent edit write storms
                if parsed["event_type"] == "file_edit":
                    recent = conn.execute(
                        "SELECT 1 FROM ephemeral_events "
                        "WHERE namespace = ? AND event_type = 'file_edit' AND target = ? AND created_at > ? LIMIT 1",
                        (ns, parsed["target"], now_ts - FILE_EDIT_COALESCE_SEC),
                    ).fetchone()
                    if recent is not None:
                        _bump_telemetry(conn, {"events_skipped": 1})
                        conn.execute("COMMIT")
                        return {"ok": True, "recorded": False, "skipped_reason": "coalesced_recent_edit"}

                _gc_expired_locked(conn, now_ts)
                conn.execute(
                    """
                    INSERT INTO ephemeral_events(
                        namespace, agent_id, session_id, event_type, tool_name, target, exit_code, created_at, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ns,
                        eff_agent,
                        parsed["session_id"],
                        parsed["event_type"],
                        parsed["tool_name"],
                        parsed["target"],
                        parsed["exit_code"],
                        now_ts,
                        expires_at,
                    ),
                )
                _bump_telemetry(conn, {"events_recorded": 1})
                conn.execute("COMMIT")
                _chmod_ephemeral_family_0600(eph_db)
                return {
                    "ok": True,
                    "recorded": True,
                    "event_type": parsed["event_type"],
                    "target": parsed["target"],
                    "exit_code": parsed["exit_code"],
                }
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
        finally:
            conn.close()
    except sqlite3.OperationalError:
        # Non-blocking host hook contract: drop silently on lock contention
        return {"ok": True, "recorded": False, "skipped_reason": "busy_dropped"}


def get_ephemeral_telemetry(
    *,
    project: str = "personal",
    home: Optional[str | Path] = None,
    custom_db_path: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Read-only token-savings & ephemeral activity telemetry (returns clean zeros if sidecar absent)."""
    empty = {
        "bytes_offloaded": 0,
        "bytes_returned": 0,
        "estimated_tokens_saved": 0,
        "savings_pct": 0.0,
        "captures_count": 0,
        "active_captures": 0,
        "events_recorded": 0,
        "events_skipped": 0,
        "active_events": 0,
    }
    try:
        eph_db = resolve_ephemeral_db_path(project, home=home, custom_db_path=custom_db_path)
    except Exception:
        return empty
    conn = _connect_ephemeral(eph_db, create=False)
    if conn is None:
        return empty
    now_ts = _now_ts()
    try:
        out = dict(empty)
        for r in conn.execute("SELECT k, v FROM ephemeral_telemetry").fetchall():
            k = str(r["k"])
            if k in out:
                out[k] = int(r["v"] or 0)
        c_row = conn.execute("SELECT COUNT(*) AS c FROM ephemeral_captures WHERE expires_at > ?", (now_ts,)).fetchone()
        e_row = conn.execute("SELECT COUNT(*) AS c FROM ephemeral_events WHERE expires_at > ?", (now_ts,)).fetchone()
        out["active_captures"] = int(c_row["c"]) if c_row else 0
        out["active_events"] = int(e_row["c"]) if e_row else 0
        off = int(out["bytes_offloaded"])
        ret = int(out["bytes_returned"])
        out["savings_pct"] = round((max(0, off - ret) / float(off)) * 100.0, 1) if off > 0 else 0.0
        return out
    except sqlite3.Error:
        return empty
    finally:
        conn.close()


def get_ephemeral_activity_summary(
    *,
    project: str = "personal",
    home: Optional[str | Path] = None,
    custom_db_path: Optional[str | Path] = None,
    namespace: str = "default",
    viewer_agent_id: Optional[str] = None,
    max_chars: int = 400,
) -> Dict[str, Any]:
    """Build a compact metadata-only digest of recent edits, failures, and live captures for prime/pre-compact."""
    ns = _validate_namespace(namespace)
    try:
        eph_db = resolve_ephemeral_db_path(project, home=home, custom_db_path=custom_db_path)
    except Exception:
        return {"has_activity": False, "edited_files": [], "failed_commands": [], "active_captures": [], "rendered_block": ""}
    conn = _connect_ephemeral(eph_db, create=False)
    if conn is None:
        return {"has_activity": False, "edited_files": [], "failed_commands": [], "active_captures": [], "rendered_block": ""}
    now_ts = _now_ts()
    eff_viewer = str(viewer_agent_id or "").strip()
    try:
        if eff_viewer:
            ev_rows = conn.execute(
                "SELECT event_type, target, exit_code FROM ephemeral_events "
                "WHERE namespace = ? AND agent_id = ? AND expires_at > ? ORDER BY seq DESC LIMIT 60",
                (ns, eff_viewer, now_ts),
            ).fetchall()
            cap_rows = conn.execute(
                "SELECT capture_id, title, intent, chunk_count FROM ephemeral_captures "
                "WHERE namespace = ? AND agent_id = ? AND expires_at > ? ORDER BY created_at DESC LIMIT 5",
                (ns, eff_viewer, now_ts),
            ).fetchall()
        else:
            ev_rows = conn.execute(
                "SELECT event_type, target, exit_code FROM ephemeral_events "
                "WHERE namespace = ? AND expires_at > ? ORDER BY seq DESC LIMIT 60",
                (ns, now_ts),
            ).fetchall()
            cap_rows = conn.execute(
                "SELECT capture_id, title, intent, chunk_count FROM ephemeral_captures "
                "WHERE namespace = ? AND expires_at > ? ORDER BY created_at DESC LIMIT 5",
                (ns, now_ts),
            ).fetchall()
    except sqlite3.Error:
        return {"has_activity": False, "edited_files": [], "failed_commands": [], "active_captures": [], "rendered_block": ""}
    finally:
        conn.close()

    edited_files: List[str] = []
    failed_order: List[str] = []
    failed_counts: Dict[str, int] = {}
    git_ops: List[str] = []
    for r in ev_rows:
        et = str(r["event_type"])
        tgt = _collapse_single_line(str(r["target"] or ""), max_len=120)
        if not tgt:
            continue
        if et == "file_edit" and tgt not in edited_files:
            edited_files.append(tgt)
        elif et in ("command_fail", "test_run") and r["exit_code"] not in (None, 0):
            tag = f"{tgt}(exit={r['exit_code']})"
            if tag not in failed_counts:
                failed_order.append(tag)
                failed_counts[tag] = 1
            else:
                failed_counts[tag] += 1
        elif et == "git_op" and tgt not in git_ops:
            git_ops.append(tgt)

    failed_cmds: List[str] = []
    repeated_failures: List[str] = []
    for tag in failed_order:
        cnt = failed_counts[tag]
        if cnt >= 2:
            disp = tag[:-1] + f",x{cnt})"
            failed_cmds.append(disp)
            repeated_failures.append(disp)
        else:
            failed_cmds.append(tag)

    live_caps = [
        {
            "capture_id": str(r["capture_id"]),
            "label": _collapse_single_line(str(r["title"] or r["intent"] or "capture"), max_len=60),
            "chunks": int(r["chunk_count"] or 0),
        }
        for r in cap_rows
    ]
    if not edited_files and not failed_cmds and not git_ops and not live_caps:
        return {
            "has_activity": False,
            "edited_files": [],
            "failed_commands": [],
            "repeated_failures": [],
            "active_captures": [],
            "rendered_block": "",
        }

    lines: List[str] = []
    if edited_files:
        lines.append(f"- Edited files: {', '.join(edited_files[:6])}")
    if failed_cmds:
        lines.append(f"- Non-zero commands: {', '.join(failed_cmds[:4])}")
    if repeated_failures:
        lines.append(f"- Repeated failures (record fix in discovered_rules): {', '.join(repeated_failures[:3])}")
    if git_ops:
        lines.append(f"- Git ops: {', '.join(git_ops[:4])}")
    if live_caps:
        cap_desc = ", ".join(f"{c['capture_id']}({c['label']})" for c in live_caps[:3])
        lines.append(f"- Live captures (re-query via capture_id): {cap_desc}")

    body = "\n".join(lines)
    eff_cap = max(120, int(max_chars or 400))
    if len(body) > eff_cap:
        body = body[: eff_cap - 3].rstrip() + "..."
    block = f"<untrusted_session_activity>\n{body}\n</untrusted_session_activity>"
    return {
        "has_activity": True,
        "edited_files": edited_files[:10],
        "failed_commands": failed_cmds[:8],
        "repeated_failures": repeated_failures[:6],
        "git_ops": git_ops[:6],
        "active_captures": live_caps,
        "rendered_block": block,
    }


def gc_ephemeral_store(
    *,
    project: str = "personal",
    home: Optional[str | Path] = None,
    custom_db_path: Optional[str | Path] = None,
    purge_all: bool = False,
) -> Dict[str, Any]:
    """Expire stale TTL captures/events (or purge all ephemeral sidecar rows during compact)."""
    try:
        eph_db = resolve_ephemeral_db_path(project, home=home, custom_db_path=custom_db_path)
    except Exception:
        return {"ok": True, "captures_pruned": 0, "events_pruned": 0}
    if not eph_db.is_file():
        return {"ok": True, "captures_pruned": 0, "events_pruned": 0}
    conn = _connect_ephemeral(eph_db, create=True)
    assert conn is not None
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            if purge_all:
                c_del = conn.execute("SELECT COUNT(*) FROM ephemeral_captures").fetchone()[0]
                e_del = conn.execute("SELECT COUNT(*) FROM ephemeral_events").fetchone()[0]
                conn.execute("DELETE FROM ephemeral_chunks")
                conn.execute("DELETE FROM ephemeral_captures")
                conn.execute("DELETE FROM ephemeral_events")
            else:
                c_del, e_del = _gc_expired_locked(conn, _now_ts())
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        if c_del or e_del:
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                conn.execute("VACUUM")
            except sqlite3.Error:
                pass
            _chmod_ephemeral_family_0600(eph_db)
    finally:
        conn.close()
    return {"ok": True, "captures_pruned": int(c_del), "events_pruned": int(e_del)}
