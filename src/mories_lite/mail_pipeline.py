"""Mories Shared 0-LLM Email Graph & Privacy Pipeline (Lite & Full Portable).

3-Stage Storage-Agnostic Architecture:
  1. Source Adapters:
     - `mories.mail_message.v1` JSONL stream (`stdin` '-' or file) — built for encrypted corporate
       proprietary mail readers without writing temporary plaintext files to disk.
     - Hardened stdlib RFC 5322 `.eml` / `.mbox` / `Maildir` parsers (bounded depth/parts/bytes,
       HTML -> plaintext stripping scripts/styles/tracking pixels).
     - Direct in-memory Python `Iterable[RawMailMessage | Mapping]`.
  2. Pure 0-LLM Core Engine (`process_mail_batch` — ZERO SQLite/Neo4j coupling):
     - JWZ / RFC 5256 thread reconstruction (`Message-ID`, `In-Reply-To`, `References`, subject norm).
     - Korean + English quoted/forwarded body decomposition (delta text vs quoted segments).
     - 5-gram shingle containment matching (>= 0.75) for headerless copy-pasted forwards.
     - 2-axis rule classification: Scope (`work_internal`, `work_external`, `personal`) x
       Intent (`notice`, `request`, `reference`, `promo`, `invite`).
     - Trust-tier Anti-IPI & Anti-Spoofing gate (`official_verified`, `internal_auth`,
       `external_untrusted`, `promo_quarantine`, `unverified_quote`) — untrusted items can NEVER
       auto-emit `SUPERSEDES` over verified/internal items.
     - Bcc isolation (`bcc_local_only`, never in content/tags/participants) + PII/secret redaction
       + opaque hashed `subject_id` (`thread:<hash>` / `policy:<hash>`).
  3. Pluggable Sink (`MailSink` protocol):
     - `LiteMailSink`: Idempotent ingestion into Mories Lite SQLite WAL (recommended with
       `crypto_enabled=True` + KEK).
     - Portable `MailGraphBatch.to_dict()` IR for Mories Full (PostgreSQL + Neo4j) adapters.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import email
from email import policy as _email_policy
from email.utils import getaddresses, parsedate_to_datetime
import hashlib
from html.parser import HTMLParser
import io
import json
import mailbox
import os
from pathlib import Path
import re
import sys
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Protocol, Sequence, Set, Tuple

from .store import (
    MoriesPersonalLiteEngine,
    PersonalLiteValidationError,
    _validate_namespace,
)

MAIL_MESSAGE_SCHEMA_VERSION = "mories.mail_message.v1"
MAIL_GRAPH_BATCH_SCHEMA_VERSION = "mories.mail_graph_batch.v1"

ALLOWED_MAIL_SCOPES: frozenset[str] = frozenset({"work_internal", "work_external", "personal"})
ALLOWED_MAIL_INTENTS: frozenset[str] = frozenset({"notice", "request", "reference", "promo", "invite"})
ALLOWED_TRUST_TIERS: frozenset[str] = frozenset({
    "official_verified",
    "internal_auth",
    "external_untrusted",
    "promo_quarantine",
    "unverified_quote",
})
TRUST_TIER_RANK: Dict[str, int] = {
    "promo_quarantine": 0,
    "unverified_quote": 1,
    "external_untrusted": 2,
    "internal_auth": 3,
    "official_verified": 4,
}

# Hardened parser DoS limits
MAX_MIME_DEPTH = 4
MAX_MIME_PARTS = 32
MAX_MESSAGE_BYTES = 2 * 1024 * 1024
MAX_JSONL_LINE_BYTES = 4 * 1024 * 1024
MAX_BATCH_BYTES = 50 * 1024 * 1024
MAX_BATCH_MESSAGES = 5_000
MAX_BODY_CHARS = 32_000
MAX_QUOTED_SEGMENTS_PER_MSG = 8
MAX_SHINGLE_POSTING_LEN = 32
MAX_SHINGLE_CANDIDATES = 64

_OS_SYSTEM_ROOT_SYMLINKS: frozenset[str] = frozenset({"/var", "/tmp", "/etc"})

_SUBJECT_PREFIX_RE = re.compile(
    r"^(?:\s*(?:re|fw|fwd|aw|sv|회신|전달|답장)\s*[:：]\s*|\s*\[(?:외부|external|공문|공지|안내|긴급|fwd|re)\]\s*)+",
    re.IGNORECASE,
)
_OFFICIAL_DOC_NO_RE = re.compile(
    r"(?:\b([A-Z]{2,12}-\d{4}-\d{1,6})(?:[-_ ]?(?:v|rev|개정)\d+)?\b|([가-힣]{2,12}-\d{4}-\d{1,6})|제\s*(\d{4}-\d{1,6})\s*호)",
    re.IGNORECASE,
)
_REVISION_HINT_RE = re.compile(
    r"(?:개정|수정본|변경본|재발송|재공지|정정|업데이트|revised|revision|updated|amended|\bv[2-9]\b|\brev\s*[2-9]\b)",
    re.IGNORECASE,
)
_PROMO_SUBJECT_RE = re.compile(
    r"(?:\(광고\)|\[광고\]|뉴스레터|프로모션|할인|이벤트\s*안내|unsubscribe|newsletter|promotion|special\s+offer)",
    re.IGNORECASE,
)
_PROMO_BODY_RE = re.compile(
    r"(?:수신\s*거부|구독\s*취소|메일\s*수신을\s*원하지|unsubscribe\s+from|manage\s+your\s+preferences)",
    re.IGNORECASE,
)
_INVITE_RE = re.compile(
    r"(?:초대\s*[:：]|회의\s*초대|미팅\s*초대|일정\s*초대|invitation\s*:|invited\s+you\s+to|zoom\s+meeting|teams\s+meeting|google\s+meet)",
    re.IGNORECASE,
)
_NOTICE_RE = re.compile(
    r"(?:\[공문\]|\[공지\]|\[안내\]|공문\s*발송|전사\s*공지|시행\s*안내|official\s+notice|policy\s+update|announcement\s*:)",
    re.IGNORECASE,
)
_REQUEST_RE = re.compile(
    r"(?:요청\s*드립니다|부탁\s*드립니다|회신\s*(?:부탁|요청)|제출\s*(?:부탁|요청|바랍니다)|검토\s*(?:부탁|요청)|승인\s*(?:부탁|요청)|확인\s*후\s*회신|마감|기한|까지\s*(?:제출|회신|공유|완료)|action\s+required|please\s+(?:review|approve|confirm|submit|reply|send)|deadline|due\s+by|asap)",
    re.IGNORECASE,
)
_DEADLINE_EXTRACT_RE = re.compile(
    r"(?:20\d{2}[-./]\d{1,2}[-./]\d{1,2}|\d{1,2}월\s*\d{1,2}일(?:\s*\([^)]+\))?(?:\s*\d{1,2}시)?|(?:금주|차주|이번\s*주|다음\s*주)\s*[월화수목금토일]요일|by\s+(?:monday|tuesday|wednesday|thursday|friday|\d{4}-\d{2}-\d{2}))",
    re.IGNORECASE,
)

# Quoted / forwarded email boundary markers (EN + KO Outlook/Gmail/Naver/Hiworks)
_QUOTE_BOUNDARY_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*-{3,}\s*(?:Original\s+Message|Forwarded\s+message|원본\s*메시지|전달된\s*메시지)\s*-{3,}\s*$", re.IGNORECASE),
    re.compile(r"^\s*={3,}\s*(?:Original\s+Message|원본\s*메시지)\s*={3,}\s*$", re.IGNORECASE),
    re.compile(r"^\s*On\s+.{6,120}\s+wrote:\s*$", re.IGNORECASE),
    re.compile(r"^\s*20\d{2}[-./년\s].{2,80}(?:작성|보냄|wrote)\s*[:：]?\s*$", re.IGNORECASE),
)
_QUOTE_HEADER_LINE_RE = re.compile(
    r"^\s*(From|Sent|Date|To|Cc|Subject|보낸\s*사람|보낸\s*날짜|날짜|받는\s*사람|참조|제목)\s*[:：]\s*(.+)$",
    re.IGNORECASE,
)

# PII & Secret Redaction patterns (applied before DB storage — unified with pack.py)
_REDACT_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("[REDACTED_PRIVATE_KEY]", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")),
    ("[REDACTED_PRIVATE_KEY]", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("[REDACTED_TOKEN]", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{30,}|pypi-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b")),
    ("[REDACTED_TOKEN]", re.compile(r"(?:\bBearer\s+[A-Za-z0-9._-]{20,}|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b)")),
    ("[REDACTED_DB_URI]", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:@]+:[^/\s@]+@")),
    ("[REDACTED_RRN]", re.compile(r"\b\d{6}-[1-4]\d{6}\b")),
    ("[REDACTED_CARD]", re.compile(r"\b(?:\d{4}[-\s]){3}\d{4}\b")),
)
_BCC_LINE_STRIP_RE = re.compile(r"(?im)^\s*(?:bcc|비밀참조)\s*[:：].*(?:\n[ \t]+.*)*")
_TOKEN_WORD_RE = re.compile(r"[0-9A-Za-z가-힣_]+")


class _SafeHTMLToText(HTMLParser):
    """Pure-stdlib HTML-to-plain-text sanitizer stripping scripts, styles, and remote tracking pixels."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._parts: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if t in ("script", "style", "noscript", "head", "iframe", "object", "svg"):
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        if t in ("br", "p", "div", "tr", "li", "h1", "h2", "h3", "h4", "blockquote", "hr"):
            self._parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in ("script", "style", "noscript", "head", "iframe", "object", "svg"):
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if self._skip_depth > 0:
            return
        if t in ("p", "div", "tr", "li", "blockquote"):
            self._parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if data:
            self._parts.append(data)

    def get_text(self) -> str:
        raw = "".join(self._parts)
        raw = re.sub(r"[ \t]+\n", "\n", raw)
        raw = re.sub(r"\n{3,}", "\n\n", raw)
        return raw.strip()


def html_to_safe_text(html_body: str) -> str:
    """Strip HTML tags, scripts, styles, and image/tracking URLs cleanly using stdlib HTMLParser."""
    parser = _SafeHTMLToText()
    parser.feed(str(html_body or "")[: MAX_MESSAGE_BYTES])
    parser.close()
    return parser.get_text()


def _reject_symlinks(path: Path, *, label: str = "path") -> Path:
    if ".." in path.parts:
        raise PersonalLiteValidationError(f"{label} must not contain '..'")
    if path.is_symlink():
        raise PersonalLiteValidationError(f"{label} must not be a symlink: {path}")
    for anc in path.parents:
        if str(anc) in _OS_SYSTEM_ROOT_SYMLINKS:
            continue
        if anc.is_symlink():
            raise PersonalLiteValidationError(f"{label} ancestor must not be a symlink: {anc}")
    return path.resolve()


def _normalize_email_addr(raw: str) -> str:
    s = str(raw or "").strip()
    if not s:
        return ""
    pairs = getaddresses([s])
    for _, addr in pairs:
        a = addr.strip().lower()
        if "@" in a:
            return a
    m = re.search(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}", s)
    return m.group(0).lower() if m else s.lower()


def _normalize_addr_list(raw: Any) -> List[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        items = [raw]
    elif isinstance(raw, Sequence):
        items = [str(x or "") for x in raw]
    else:
        return []
    out: List[str] = []
    seen: Set[str] = set()
    for _, addr in getaddresses(items):
        a = addr.strip().lower()
        if a and a not in seen:
            seen.add(a)
            out.append(a)
    if not out:
        for it in items:
            a = _normalize_email_addr(it)
            if a and a not in seen:
                seen.add(a)
                out.append(a)
    return out


def _normalize_message_id(raw: Any) -> str:
    s = str(raw or "").strip()
    if not s:
        return ""
    m = re.search(r"<([^<>\s]+)>", s)
    if m:
        return f"<{m.group(1).strip().lower()}>"
    clean = re.sub(r"\s+", "", s).strip("<>").lower()
    return f"<{clean}>" if clean else ""


def _parse_references(raw: Any) -> List[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        found = re.findall(r"<[^<>\s]+>", raw)
        items = found if found else raw.split()
    elif isinstance(raw, Sequence):
        items = [str(x or "") for x in raw]
    else:
        return []
    out: List[str] = []
    seen: Set[str] = set()
    for it in items:
        mid = _normalize_message_id(it)
        if mid and mid not in seen:
            seen.add(mid)
            out.append(mid)
    return out


def _parse_sent_at_utc(raw: Any) -> str:
    if raw is None or not str(raw).strip():
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    s = str(raw).strip()
    try:
        cand = s[:-1] + "+00:00" if s.endswith("Z") else s
        dt = datetime.fromisoformat(cand)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    except Exception:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def normalize_mail_subject(subject: str) -> str:
    s = str(subject or "").strip()
    s = _SUBJECT_PREFIX_RE.sub("", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s


def redact_mail_text(text: str) -> Tuple[str, List[str]]:
    """Redact credentials, Korean RRNs, credit cards, and Bcc header lines deterministically."""
    out = str(text or "")
    redacted_kinds: List[str] = []
    if _BCC_LINE_STRIP_RE.search(out):
        out = _BCC_LINE_STRIP_RE.sub("[STRIPPED_BCC_HEADER]", out)
        redacted_kinds.append("bcc_header")
    for placeholder, pat in _REDACT_PATTERNS:
        if pat.search(out):
            out = pat.sub(placeholder, out)
            kind = placeholder.strip("[]").lower()
            if kind not in redacted_kinds:
                redacted_kinds.append(kind)
    return out.strip(), redacted_kinds


def _opaque_hash(prefix: str, value: str) -> str:
    digest = hashlib.sha256(str(value or "").encode("utf-8")).hexdigest()[:12]
    return f"{prefix}:{digest}"


def _extract_shingles(text: str, n: int = 5) -> Set[str]:
    tokens = [t.lower() for t in _TOKEN_WORD_RE.findall(str(text or ""))]
    if len(tokens) < n:
        return {" ".join(tokens)} if len(tokens) >= 3 else set()
    return {" ".join(tokens[i : i + n]) for i in range(len(tokens) - n + 1)}


def _shingle_containment(needle_shingles: Set[str], haystack_shingles: Set[str]) -> float:
    if not needle_shingles or not haystack_shingles:
        return 0.0
    smaller = needle_shingles if len(needle_shingles) <= len(haystack_shingles) else haystack_shingles
    larger = haystack_shingles if smaller is needle_shingles else needle_shingles
    overlap = len(smaller & larger)
    return overlap / float(len(smaller))


@dataclass
class QuotedBlock:
    text: str
    marker: str = ""
    header_from: str = ""
    header_date: str = ""
    header_subject: str = ""
    is_forward: bool = False


@dataclass
class RawMailMessage:
    source_ref: str
    message_id: str = ""
    in_reply_to: str = ""
    references: List[str] = field(default_factory=list)
    sent_at: str = ""
    sender: str = ""
    to: List[str] = field(default_factory=list)
    cc: List[str] = field(default_factory=list)
    bcc: List[str] = field(default_factory=list)
    subject: str = ""
    body_text: str = ""
    body_html: Optional[str] = None
    headers: Dict[str, str] = field(default_factory=dict)
    attachments: List[Dict[str, str]] = field(default_factory=list)
    embedded_messages: List["RawMailMessage"] = field(default_factory=list)
    auth_results: Dict[str, Any] = field(default_factory=dict)
    extra: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_mapping(
        cls,
        data: Mapping[str, Any],
        *,
        default_source_ref: str = "",
        _depth: int = 0,
    ) -> "RawMailMessage":
        if _depth > MAX_MIME_DEPTH:
            raise PersonalLiteValidationError(f"Embedded mail nesting depth exceeds maximum ({MAX_MIME_DEPTH})")
        if not isinstance(data, Mapping):
            raise PersonalLiteValidationError("Mail JSON record must be an object")
        src_ref = str(data.get("source_ref") or default_source_ref or "").strip()
        mid = _normalize_message_id(data.get("message_id"))
        if not src_ref:
            src_ref = f"mail://{mid.strip('<>') or hashlib.sha256(json.dumps(dict(data), sort_keys=True, default=str).encode('utf-8')).hexdigest()[:16]}"
        body_text = str(data.get("body_text") or "")
        body_html = str(data["body_html"]) if data.get("body_html") is not None else None
        if not body_text.strip() and body_html:
            body_text = html_to_safe_text(body_html)
        headers_raw = data.get("headers") if isinstance(data.get("headers"), Mapping) else {}
        headers = {str(k).strip().lower(): str(v).strip() for k, v in headers_raw.items() if str(k).strip()}
        atts_raw = data.get("attachments") if isinstance(data.get("attachments"), list) else []
        atts: List[Dict[str, str]] = []
        for a in atts_raw[:32]:
            if isinstance(a, Mapping):
                atts.append({
                    "name": str(a.get("name") or "")[:200],
                    "mime": str(a.get("mime") or "")[:120].lower(),
                })
        emb_raw = data.get("embedded_messages") if isinstance(data.get("embedded_messages"), list) else []
        embs: List[RawMailMessage] = []
        if _depth < MAX_MIME_DEPTH:
            for idx, em in enumerate(emb_raw[:MAX_QUOTED_SEGMENTS_PER_MSG]):
                if isinstance(em, Mapping):
                    embs.append(
                        cls.from_mapping(em, default_source_ref=f"{src_ref}#emb{idx}", _depth=_depth + 1)
                    )
        auth_raw = data.get("auth_results") if isinstance(data.get("auth_results"), Mapping) else {}
        extra_raw = data.get("extra") if isinstance(data.get("extra"), Mapping) else {}
        return cls(
            source_ref=src_ref[:512],
            message_id=mid,
            in_reply_to=_normalize_message_id(data.get("in_reply_to")),
            references=_parse_references(data.get("references")),
            sent_at=_parse_sent_at_utc(data.get("sent_at") or data.get("date")),
            sender=_normalize_email_addr(str(data.get("from") or data.get("sender") or "")),
            to=_normalize_addr_list(data.get("to")),
            cc=_normalize_addr_list(data.get("cc")),
            bcc=_normalize_addr_list(data.get("bcc")),
            subject=str(data.get("subject") or "").strip()[:512],
            body_text=body_text[:MAX_BODY_CHARS],
            body_html=None,  # Never keep raw HTML after safe text extraction
            headers=headers,
            attachments=atts,
            embedded_messages=embs,
            auth_results=dict(auth_raw),
            extra=dict(extra_raw),
        )


def _parse_auth_results_header(
    topmost_header_val: str,
    *,
    trusted_authserv_id: Optional[str] = None,
    internal_domains: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Fail-closed RFC 8601 Authentication-Results evaluation.

    Raw `.eml` headers can be forged by external senders. Elevation to `auth_verified=True` requires:
      1. Caller explicitly supplies `trusted_authserv_id` matching the TOPMOST header's authserv-id token.
      2. Both `dkim=pass` and `spf=pass` are present in that trusted header.
      3. When `internal_domains` are provided, DKIM `header.d=` matches an internal domain.
    """
    raw = str(topmost_header_val or "").strip()
    if not raw or not trusted_authserv_id or not str(trusted_authserv_id).strip():
        return {"dkim_pass": False, "spf_pass": False, "dmarc_pass": False, "auth_verified": False}
    # Strip RFC 5322 comments before parsing authserv-id / tokens
    cleaned = re.sub(r"\([^()]*\)", " ", raw)
    parts = [p.strip() for p in cleaned.split(";") if p.strip()]
    if not parts:
        return {"dkim_pass": False, "spf_pass": False, "dmarc_pass": False, "auth_verified": False}
    authserv = parts[0].split()[0].strip().lower()
    if authserv != str(trusted_authserv_id).strip().lower():
        return {"dkim_pass": False, "spf_pass": False, "dmarc_pass": False, "auth_verified": False}
    clauses = [p.lower() for p in parts[1:]]
    int_doms = {str(d or "").strip().lower().lstrip("@") for d in (internal_domains or []) if str(d or "").strip()}
    spf_pass = any(bool(re.search(r"\bspf\s*=\s*pass\b", c)) for c in clauses)
    dmarc_pass = any(bool(re.search(r"\bdmarc\s*=\s*pass\b", c)) for c in clauses)
    dkim_pass = False
    dkim_domain = ""
    domain_ok = False
    for clause in clauses:
        if re.search(r"\bdkim\s*=\s*pass\b", clause):
            dkim_pass = True
            dm = re.search(r"\bheader\.d\s*=\s*([a-z0-9.-]+)", clause)
            cand_dom = dm.group(1).strip(".") if dm else ""
            if (not int_doms) or (cand_dom in int_doms):
                dkim_domain = cand_dom
                domain_ok = True
                break
    return {
        "dkim_pass": dkim_pass,
        "spf_pass": spf_pass,
        "dmarc_pass": dmarc_pass,
        "dkim_domain": dkim_domain,
        "auth_verified": bool(dkim_pass and spf_pass and domain_ok),
    }


def parse_rfc822_bytes(
    raw_bytes: bytes,
    *,
    source_ref: str,
    trusted_authserv_id: Optional[str] = None,
    internal_domains: Optional[Sequence[str]] = None,
    _depth: int = 0,
    max_depth: int = MAX_MIME_DEPTH,
    max_parts: int = MAX_MIME_PARTS,
    max_bytes: int = MAX_MESSAGE_BYTES,
) -> RawMailMessage:
    """Hardened pure-stdlib RFC 5322 / MIME parser with bounded depth, part count, and safe HTML stripping."""
    if _depth > max_depth:
        raise PersonalLiteValidationError(f"MIME nesting depth exceeds maximum ({max_depth})")
    if len(raw_bytes) > max_bytes:
        raise PersonalLiteValidationError(f"Email size ({len(raw_bytes)} B) exceeds cap ({max_bytes} B)")

    msg = email.message_from_bytes(raw_bytes, policy=_email_policy.default)
    plain_chunks: List[str] = []
    html_chunks: List[str] = []
    attachments: List[Dict[str, str]] = []
    embedded: List[RawMailMessage] = []
    part_count = 0

    if msg.is_multipart():
        def _visit_part(part: Any) -> None:
            nonlocal part_count
            part_count += 1
            if part_count > max_parts:
                return
            ctype = str(part.get_content_type() or "").lower()
            disp = str(part.get_content_disposition() or "").lower()
            fname = str(part.get_filename() or "").strip()
            if ctype == "message/rfc822":
                if _depth < max_depth and len(embedded) < MAX_QUOTED_SEGMENTS_PER_MSG:
                    payload = part.get_payload()
                    sub_bytes: Optional[bytes] = None
                    if isinstance(payload, list) and payload:
                        sub_bytes = payload[0].as_bytes()
                    elif isinstance(payload, bytes):
                        sub_bytes = payload
                    if sub_bytes and len(sub_bytes) <= max_bytes:
                        try:
                            embedded.append(
                                parse_rfc822_bytes(
                                    sub_bytes,
                                    source_ref=f"{source_ref}#rfc822_{len(embedded)}",
                                    _depth=_depth + 1,
                                    max_depth=max_depth,
                                    max_parts=max_parts,
                                    max_bytes=max_bytes,
                                )
                            )
                        except PersonalLiteValidationError:
                            pass
                # CRITICAL: Do NOT descend into embedded message/rfc822 sub-parts!
                return
            if part.is_multipart():
                sub_payload = part.get_payload()
                if isinstance(sub_payload, list):
                    for child in sub_payload:
                        if part_count > max_parts:
                            break
                        _visit_part(child)
                return
            if ctype == "text/calendar" or fname.lower().endswith(".ics"):
                attachments.append({"name": fname or "invite.ics", "mime": "text/calendar"})
                return
            if disp == "attachment" or (fname and ctype not in ("text/plain", "text/html")):
                attachments.append({"name": fname[:200], "mime": ctype[:120]})
                return
            if ctype == "text/plain":
                try:
                    plain_chunks.append(str(part.get_content() or ""))
                except Exception:
                    raw_p = part.get_payload(decode=True) or b""
                    plain_chunks.append(raw_p.decode("utf-8", errors="replace"))
            elif ctype == "text/html":
                try:
                    html_chunks.append(str(part.get_content() or ""))
                except Exception:
                    raw_h = part.get_payload(decode=True) or b""
                    html_chunks.append(raw_h.decode("utf-8", errors="replace"))

        _visit_part(msg)
    else:
        ctype = str(msg.get_content_type() or "text/plain").lower()
        try:
            body_raw = str(msg.get_content() or "")
        except Exception:
            raw_b = msg.get_payload(decode=True) or b""
            body_raw = raw_b.decode("utf-8", errors="replace")
        if ctype == "text/html":
            html_chunks.append(body_raw)
        elif ctype == "text/calendar":
            attachments.append({"name": "invite.ics", "mime": "text/calendar"})
            plain_chunks.append(body_raw)
        else:
            plain_chunks.append(body_raw)

    body_text = "\n".join(c.strip() for c in plain_chunks if c and c.strip())
    if not body_text and html_chunks:
        body_text = html_to_safe_text("\n".join(html_chunks))

    kept_headers: Dict[str, str] = {}
    for hk in (
        "list-unsubscribe",
        "precedence",
        "auto-submitted",
        "authentication-results",
        "thread-topic",
        "thread-index",
        "x-mailer",
        "x-auto-response-suppress",
    ):
        hv = msg.get(hk)
        if hv is not None and str(hv).strip():
            kept_headers[hk] = str(hv).strip()[:512]

    all_auth_hdrs = msg.get_all("Authentication-Results", [])
    topmost_auth = str(all_auth_hdrs[0]).strip() if all_auth_hdrs else ""
    auth_res = _parse_auth_results_header(
        topmost_auth,
        trusted_authserv_id=trusted_authserv_id if _depth == 0 else None,
        internal_domains=internal_domains if _depth == 0 else None,
    )

    return RawMailMessage(
        source_ref=source_ref[:512],
        message_id=_normalize_message_id(msg.get("Message-ID")),
        in_reply_to=_normalize_message_id(msg.get("In-Reply-To")),
        references=_parse_references(msg.get("References")),
        sent_at=_parse_sent_at_utc(msg.get("Date")),
        sender=_normalize_email_addr(str(msg.get("From") or "")),
        to=_normalize_addr_list(msg.get_all("To", [])),
        cc=_normalize_addr_list(msg.get_all("Cc", [])),
        bcc=_normalize_addr_list(msg.get_all("Bcc", [])),
        subject=str(msg.get("Subject") or "").strip()[:512],
        body_text=body_text[:MAX_BODY_CHARS],
        body_html=None,
        headers=kept_headers,
        attachments=attachments[:32],
        embedded_messages=embedded,
        auth_results=auth_res,
        extra={},
    )


def iter_jsonl_mail_messages(
    source: str | Path | io.TextIOBase,
    *,
    max_batch_bytes: int = MAX_BATCH_BYTES,
) -> Iterator[RawMailMessage]:
    """Stream `mories.mail_message.v1` JSONL records from stdin ('-'), a file path, or a TextIO stream."""
    close_after = False
    if isinstance(source, (str, Path)):
        s = str(source).strip()
        if s == "-":
            fh: io.TextIOBase = sys.stdin
        else:
            p = _reject_symlinks(Path(s).expanduser(), label="jsonl_source")
            if not p.is_file():
                raise PersonalLiteValidationError(f"JSONL mail file not found: {p}")
            fh = p.open("r", encoding="utf-8-sig")
            close_after = True
    else:
        fh = source

    total_bytes = 0
    msg_count = 0
    try:
        for line_no, raw_line in enumerate(fh, start=1):
            b_len = len(raw_line.encode("utf-8", errors="replace"))
            if b_len > MAX_JSONL_LINE_BYTES:
                raise PersonalLiteValidationError(f"JSONL line {line_no} exceeds {MAX_JSONL_LINE_BYTES} bytes")
            total_bytes += b_len
            if total_bytes > max_batch_bytes:
                raise PersonalLiteValidationError(f"JSONL batch exceeds {max_batch_bytes} bytes")
            stripped = raw_line.strip()
            if not stripped:
                continue
            msg_count += 1
            if msg_count > MAX_BATCH_MESSAGES:
                raise PersonalLiteValidationError(f"JSONL batch exceeds maximum message count ({MAX_BATCH_MESSAGES})")
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise PersonalLiteValidationError(f"Invalid JSON at line {line_no}: {exc}") from exc
            yield RawMailMessage.from_mapping(obj, default_source_ref=f"jsonl://line-{line_no}")
    finally:
        if close_after:
            fh.close()


def iter_eml_mail_messages(
    path: str | Path,
    *,
    max_batch_bytes: int = MAX_BATCH_BYTES,
    trusted_authserv_id: Optional[str] = None,
    internal_domains: Optional[Sequence[str]] = None,
) -> Iterator[RawMailMessage]:
    """Read one `.eml` file or recursively walk a directory of `.eml` files safely."""
    p = _reject_symlinks(Path(path).expanduser(), label="eml_source")
    files: List[Path] = []
    if p.is_file():
        files = [p]
    elif p.is_dir():
        for root, _, fnames in os.walk(p, followlinks=False):
            for fn in sorted(fnames):
                if fn.lower().endswith(".eml"):
                    cand = Path(root) / fn
                    if not cand.is_symlink():
                        files.append(cand)
                        if len(files) >= MAX_BATCH_MESSAGES:
                            break
            if len(files) >= MAX_BATCH_MESSAGES:
                break
    else:
        raise PersonalLiteValidationError(f"EML path not found: {p}")

    total_bytes = 0
    for fpath in sorted(files):
        sz = fpath.stat().st_size
        total_bytes += min(sz, MAX_MESSAGE_BYTES)
        if total_bytes > max_batch_bytes:
            raise PersonalLiteValidationError(f"EML batch exceeds {max_batch_bytes} bytes")
        if sz > MAX_MESSAGE_BYTES:
            continue
        rel = fpath.name if p.is_file() else str(fpath.relative_to(p))
        yield parse_rfc822_bytes(
            fpath.read_bytes(),
            source_ref=f"eml://{rel}",
            trusted_authserv_id=trusted_authserv_id,
            internal_domains=internal_domains,
        )


def iter_mbox_mail_messages(
    path: str | Path,
    *,
    max_batch_bytes: int = MAX_BATCH_BYTES,
    trusted_authserv_id: Optional[str] = None,
    internal_domains: Optional[Sequence[str]] = None,
) -> Iterator[RawMailMessage]:
    """Read messages from a standard `.mbox` file safely with pre-read size/count caps."""
    p = _reject_symlinks(Path(path).expanduser(), label="mbox_source")
    if not p.is_file():
        raise PersonalLiteValidationError(f"MBOX file not found: {p}")
    if p.stat().st_size > max_batch_bytes * 2:
        raise PersonalLiteValidationError(f"MBOX file size exceeds safe cap ({max_batch_bytes * 2} B)")
    mbox = mailbox.mbox(str(p), create=False)
    total_bytes = 0
    try:
        for idx, key in enumerate(mbox.keys()):
            if idx >= MAX_BATCH_MESSAGES:
                break
            raw_b = mbox.get_bytes(key)
            total_bytes += len(raw_b)
            if total_bytes > max_batch_bytes:
                raise PersonalLiteValidationError(f"MBOX batch exceeds {max_batch_bytes} bytes")
            if len(raw_b) > MAX_MESSAGE_BYTES:
                continue
            yield parse_rfc822_bytes(
                raw_b,
                source_ref=f"mbox://{p.name}#{idx}",
                trusted_authserv_id=trusted_authserv_id,
                internal_domains=internal_domains,
            )
    finally:
        mbox.close()


def iter_maildir_mail_messages(
    path: str | Path,
    *,
    max_batch_bytes: int = MAX_BATCH_BYTES,
    trusted_authserv_id: Optional[str] = None,
    internal_domains: Optional[Sequence[str]] = None,
) -> Iterator[RawMailMessage]:
    """Read messages from a local Maildir directory safely."""
    p = _reject_symlinks(Path(path).expanduser(), label="maildir_source")
    if not p.is_dir():
        raise PersonalLiteValidationError(f"Maildir not found: {p}")
    mdir = mailbox.Maildir(str(p), create=False)
    total_bytes = 0
    try:
        for idx, key in enumerate(sorted(mdir.keys())):
            if idx >= MAX_BATCH_MESSAGES:
                break
            raw_b = mdir.get_bytes(key)
            total_bytes += len(raw_b)
            if total_bytes > max_batch_bytes:
                raise PersonalLiteValidationError(f"Maildir batch exceeds {max_batch_bytes} bytes")
            if len(raw_b) > MAX_MESSAGE_BYTES:
                continue
            yield parse_rfc822_bytes(
                raw_b,
                source_ref=f"maildir://{key}",
                trusted_authserv_id=trusted_authserv_id,
                internal_domains=internal_domains,
            )
    finally:
        mdir.close()


def split_email_body_and_quotes(body_text: str) -> Tuple[str, List[QuotedBlock]]:
    """Split an email body into fresh `delta_text` and nested/quoted/forwarded `QuotedBlock`s (EN + KO)."""
    lines = str(body_text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    delta_lines: List[str] = []
    quoted_blocks: List[QuotedBlock] = []

    i = 0
    n = len(lines)
    in_quote = False
    cur_lines: List[str] = []
    cur_marker = ""
    cur_headers: Dict[str, str] = {}
    cur_is_fwd = False

    def _flush_quote() -> None:
        nonlocal cur_lines, cur_marker, cur_headers, cur_is_fwd
        qtext = "\n".join(cur_lines).strip()
        if qtext and len(quoted_blocks) < MAX_QUOTED_SEGMENTS_PER_MSG:
            quoted_blocks.append(
                QuotedBlock(
                    text=qtext[:MAX_BODY_CHARS],
                    marker=cur_marker[:120],
                    header_from=_normalize_email_addr(cur_headers.get("from", "")),
                    header_date=cur_headers.get("date", "")[:80],
                    header_subject=cur_headers.get("subject", "")[:256],
                    is_forward=cur_is_fwd,
                )
            )
        cur_lines = []
        cur_marker = ""
        cur_headers = {}
        cur_is_fwd = False

    while i < n:
        line = lines[i]
        stripped = line.strip()

        # Check explicit boundary markers
        matched_boundary = False
        for pat in _QUOTE_BOUNDARY_PATTERNS:
            if pat.match(line):
                if in_quote:
                    _flush_quote()
                in_quote = True
                cur_marker = stripped
                cur_is_fwd = bool(re.search(r"forward|전달", stripped, re.IGNORECASE))
                matched_boundary = True
                break
        if matched_boundary:
            i += 1
            continue

        # Check consecutive header-block start (e.g., Korean Outlook without dashes: 보낸 사람: / 받는 사람:)
        hm = _QUOTE_HEADER_LINE_RE.match(line)
        if hm and not in_quote:
            # Look ahead 1-3 lines to confirm it's an embedded email header block (at least 2 header fields)
            hdr_hits = 1
            for la in range(i + 1, min(n, i + 5)):
                if _QUOTE_HEADER_LINE_RE.match(lines[la]):
                    hdr_hits += 1
            if hdr_hits >= 2:
                in_quote = True
                cur_marker = "inline_header_block"
                cur_is_fwd = True

        # Check '>' quoted block outside explicit marker
        if not in_quote and stripped.startswith(">"):
            in_quote = True
            cur_marker = "chevron_quote"
            cur_is_fwd = False

        if in_quote:
            if hm:
                hk = hm.group(1).strip().lower()
                hv = hm.group(2).strip()
                if hk in ("from", "보낸 사람", "보낸사람"):
                    cur_headers["from"] = hv
                elif hk in ("sent", "date", "보낸 날짜", "보낸날짜", "날짜"):
                    cur_headers["date"] = hv
                elif hk in ("subject", "제목"):
                    cur_headers["subject"] = hv
            elif stripped.startswith(">"):
                cur_lines.append(re.sub(r"^(\s*>\s?)+", "", line))
            else:
                cur_lines.append(line)
        else:
            delta_lines.append(line)
        i += 1

    if in_quote:
        _flush_quote()

    delta_text = "\n".join(delta_lines).strip()
    return delta_text, quoted_blocks


def classify_email(
    msg: RawMailMessage,
    delta_text: str,
    *,
    my_emails: Set[str],
    internal_domains: Set[str],
    personal_emails: Set[str],
    my_sent_msg_ids: Set[str],
) -> Dict[str, Any]:
    """Deterministic 0-LLM classification: Scope x Intent + Trust Tier + Relevance R."""
    sender = msg.sender.lower()
    sender_dom = sender.split("@", 1)[1] if "@" in sender else ""
    all_visible = [a for a in [sender, *msg.to, *msg.cc] if a]
    all_doms = {a.split("@", 1)[1] for a in all_visible if "@" in a}

    # 1. Scope: work_internal | work_external | personal
    to_personal = bool(personal_emails and (set(msg.to) | set(msg.cc)) & personal_emails)
    from_personal = bool(personal_emails and sender in personal_emails)
    if to_personal or from_personal:
        scope = "personal"
    elif internal_domains and sender_dom in internal_domains and all_doms.issubset(internal_domains):
        scope = "work_internal"
    elif internal_domains and (sender_dom in internal_domains or (all_doms & internal_domains)):
        scope = "work_external"
    else:
        scope = "personal"

    # 2. Official doc number detection
    subj_and_extra = f"{msg.subject} {msg.extra.get('official_doc_no', '')}"
    doc_match = _OFFICIAL_DOC_NO_RE.search(subj_and_extra)
    official_doc_no = ""
    if doc_match:
        official_doc_no = next((g for g in doc_match.groups() if g), "").strip()
    elif str(msg.extra.get("official_doc_no") or "").strip():
        official_doc_no = str(msg.extra["official_doc_no"]).strip()

    # 3. Intent: promo | invite | notice | request | reference
    has_list_unsub = bool(msg.headers.get("list-unsubscribe"))
    prec = msg.headers.get("precedence", "").lower()
    auto_sub = msg.headers.get("auto-submitted", "").lower()
    has_ics = any(a.get("mime") == "text/calendar" or a.get("name", "").lower().endswith(".ics") for a in msg.attachments)

    me_in_to = bool(my_emails and (set(msg.to) & my_emails))
    me_in_cc = bool(my_emails and (set(msg.cc) & my_emails))
    me_in_bcc = bool(my_emails and (set(msg.bcc) & my_emails))
    i_am_sender = bool(my_emails and sender in my_emails)
    reply_to_me = bool(msg.in_reply_to and msg.in_reply_to in my_sent_msg_ids)

    is_promo = (
        has_list_unsub
        or prec in ("bulk", "list", "junk")
        or (auto_sub and auto_sub != "no" and not official_doc_no)
        or bool(_PROMO_SUBJECT_RE.search(msg.subject))
        or bool(_PROMO_BODY_RE.search(delta_text))
    )
    is_invite = has_ics or bool(_INVITE_RE.search(msg.subject)) or bool(_INVITE_RE.search(delta_text[:400]))
    is_notice = bool(official_doc_no) or bool(_NOTICE_RE.search(msg.subject))
    is_request = bool(_REQUEST_RE.search(msg.subject)) or bool(_REQUEST_RE.search(delta_text[:1500]))

    if is_promo:
        intent = "promo"
    elif is_invite:
        intent = "invite"
    elif is_notice:
        intent = "notice"
    elif is_request and (me_in_to or reply_to_me or not my_emails):
        intent = "request"
    elif me_in_cc and not me_in_to:
        intent = "reference"
    elif is_request:
        intent = "request"
    else:
        intent = "reference"

    # 4. Trust Tier (Anti-IPI & Anti-Spoofing — fail closed on unverified raw RFC 822 headers)
    auth = msg.auth_results or {}
    internal_verified = bool(auth.get("internal_verified"))
    auth_verified = bool(auth.get("auth_verified"))
    if intent == "promo":
        trust_tier = "promo_quarantine"
    elif scope == "work_internal" and (internal_verified or auth_verified):
        trust_tier = "official_verified" if (intent == "notice" and official_doc_no) else "internal_auth"
    else:
        trust_tier = "external_untrusted"

    # 5. Relevance Score R in [0.0, 1.0]
    score = 0.20  # baseline
    if me_in_to:
        score += 0.50
    elif i_am_sender:
        score += 0.35
    elif me_in_cc:
        score += 0.15
    elif me_in_bcc and not me_in_to and not me_in_cc:
        score -= 0.10

    if reply_to_me:
        score += 0.30
    if intent == "notice" and official_doc_no:
        score += 0.25
    elif intent == "request":
        score += 0.20
    elif intent == "invite":
        score += 0.15
    elif intent == "promo":
        score -= 0.65

    deadlines = sorted({m.group(0).strip() for m in _DEADLINE_EXTRACT_RE.finditer(f"{msg.subject}\n{delta_text[:1500]}")})[:4]
    if deadlines and intent in ("request", "notice", "invite"):
        score += 0.10

    relevance = round(max(0.0, min(1.0, score)), 3)

    role_for_me = "sender" if i_am_sender else (
        "to" if me_in_to else ("cc" if me_in_cc else ("bcc" if me_in_bcc else "other"))
    )

    return {
        "scope": scope,
        "intent": intent,
        "trust_tier": trust_tier,
        "relevance_score": relevance,
        "role_for_me": role_for_me,
        "official_doc_no": official_doc_no,
        "deadlines": deadlines,
        "is_revision_hint": bool(_REVISION_HINT_RE.search(f"{msg.subject} {delta_text[:400]}")),
    }


@dataclass
class MailMemoryNode:
    node_id: str
    request_id: str
    memory_kind: str
    content: str
    valid_time: str
    subject_id: str
    visibility: str
    metadata: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node_id": self.node_id,
            "request_id": self.request_id,
            "memory_kind": self.memory_kind,
            "content": self.content,
            "valid_time": self.valid_time,
            "subject_id": self.subject_id,
            "visibility": self.visibility,
            "metadata": self.metadata,
        }


@dataclass
class MailMemoryEdge:
    source_node_id: str
    target_node_id: str
    rel_type: str  # SUPERSEDES | CONTRADICTS | RELATED_TO
    edge_role: str  # REPLY_TO | FORWARDED_FROM | QUOTES | SUPERSEDES_NOTICE | EXTRACTED_FROM

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_node_id": self.source_node_id,
            "target_node_id": self.target_node_id,
            "rel_type": self.rel_type,
            "edge_role": self.edge_role,
        }


@dataclass
class MailThreadState:
    topic: str
    summary_markdown: str
    working_state: Dict[str, Any]
    evidence_node_ids: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "topic": self.topic,
            "summary_markdown": self.summary_markdown,
            "working_state": self.working_state,
            "evidence_node_ids": list(self.evidence_node_ids),
        }


@dataclass
class MailGraphBatch:
    nodes: List[MailMemoryNode] = field(default_factory=list)
    edges: List[MailMemoryEdge] = field(default_factory=list)
    thread_states: List[MailThreadState] = field(default_factory=list)
    stats: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": MAIL_GRAPH_BATCH_SCHEMA_VERSION,
            "nodes": [n.to_dict() for n in self.nodes],
            "edges": [e.to_dict() for e in self.edges],
            "thread_states": [ts.to_dict() for ts in self.thread_states],
            "stats": dict(self.stats),
        }


class MailSink(Protocol):
    """Storage-agnostic sink protocol — implemented by LiteMailSink (SQLite) and future FullMailSink (PG+Neo4j)."""

    def write_batch(self, batch: MailGraphBatch, *, dry_run: bool = False) -> Dict[str, Any]:
        ...


def process_mail_batch(
    messages: Iterable[RawMailMessage | Mapping[str, Any]],
    *,
    my_emails: Optional[Sequence[str]] = None,
    internal_domains: Optional[Sequence[str]] = None,
    personal_emails: Optional[Sequence[str]] = None,
    min_relevance: float = 0.25,
    include_promos: bool = False,
    shingle_threshold: float = 0.75,
) -> MailGraphBatch:
    """Pure 0-LLM email threading, quote-containment, classification, and privacy-redaction engine.

    Zero storage dependencies — produces a portable `MailGraphBatch` for Lite OR Full sinks.
    """
    my_set = {_normalize_email_addr(a) for a in (my_emails or []) if _normalize_email_addr(a)}
    int_doms = {str(d or "").strip().lower().lstrip("@") for d in (internal_domains or []) if str(d or "").strip()}
    pers_set = {_normalize_email_addr(a) for a in (personal_emails or []) if _normalize_email_addr(a)}

    raw_list: List[RawMailMessage] = []
    for idx, item in enumerate(messages):
        if isinstance(item, RawMailMessage):
            raw_list.append(item)
        elif isinstance(item, Mapping):
            raw_list.append(RawMailMessage.from_mapping(item, default_source_ref=f"mem://{idx}"))
        else:
            raise PersonalLiteValidationError(f"Unsupported mail record type at index {idx}: {type(item).__name__}")

    # Sort chronologically so parent/original emails are indexed before replies/forwards
    raw_list.sort(key=lambda m: (m.sent_at, m.message_id, m.source_ref))

    my_sent_ids: Set[str] = {m.message_id for m in raw_list if m.message_id and m.sender in my_set}

    # JWZ / RFC 5256 root resolution
    msg_id_to_thread_root: Dict[str, str] = {}
    subject_to_thread_root: Dict[str, str] = {}
    msg_id_to_node_id: Dict[str, str] = {}
    node_shingles: List[Tuple[str, Set[str]]] = []  # index -> (node_id, shingles)
    shingle_postings: Dict[str, List[int]] = {}  # inverted shingle index (avoids O(N^2) scan)
    node_trust_rank: Dict[str, int] = {}
    official_doc_latest: Dict[str, Tuple[str, int]] = {}  # doc_base -> (node_id, trust_rank)
    thread_tracker: Dict[str, Dict[str, Any]] = {}

    nodes: List[MailMemoryNode] = []
    edges: List[MailMemoryEdge] = []
    edge_dedup: Set[Tuple[str, str, str, str]] = set()
    node_edge_roles: Dict[str, Dict[str, str]] = {}

    stats: Dict[str, int] = {
        "total_input": len(raw_list),
        "ingested_emails": 0,
        "ingested_quoted_segments": 0,
        "matched_quoted_links": 0,
        "supersedes_edges": 0,
        "blocked_untrusted_supersedes": 0,
        "quarantined_promo": 0,
        "skipped_low_relevance": 0,
        "redacted_messages": 0,
        "bcc_isolated_messages": 0,
    }

    def _add_edge(src: str, tgt: str, rel_type: str, role: str) -> None:
        if not src or not tgt or src == tgt:
            return
        key = (src, tgt, rel_type, role)
        if key in edge_dedup:
            return
        edge_dedup.add(key)
        edges.append(MailMemoryEdge(source_node_id=src, target_node_id=tgt, rel_type=rel_type, edge_role=role))
        node_edge_roles.setdefault(src, {})[tgt] = role

    for idx, msg in enumerate(raw_list):
        delta_raw, quotes = split_email_body_and_quotes(msg.body_text)
        cls = classify_email(
            msg,
            delta_raw,
            my_emails=my_set,
            internal_domains=int_doms,
            personal_emails=pers_set,
            my_sent_msg_ids=my_sent_ids,
        )

        if cls["trust_tier"] == "promo_quarantine" and not include_promos:
            stats["quarantined_promo"] += 1
            continue
        if float(cls["relevance_score"]) < float(min_relevance):
            stats["skipped_low_relevance"] += 1
            continue

        # Thread root via JWZ (References -> In-Reply-To -> Normalized Subject -> Message-ID)
        norm_subj = normalize_mail_subject(msg.subject)
        thread_root = ""
        for ref in msg.references:
            if ref in msg_id_to_thread_root:
                thread_root = msg_id_to_thread_root[ref]
                break
        if not thread_root and msg.in_reply_to and msg.in_reply_to in msg_id_to_thread_root:
            thread_root = msg_id_to_thread_root[msg.in_reply_to]
        if not thread_root and msg.references:
            thread_root = msg.references[0]
        if not thread_root and msg.in_reply_to:
            thread_root = msg.in_reply_to
        if not thread_root and norm_subj and norm_subj.lower() in subject_to_thread_root:
            thread_root = subject_to_thread_root[norm_subj.lower()]
        if not thread_root:
            thread_root = msg.message_id or msg.source_ref

        if msg.message_id:
            msg_id_to_thread_root[msg.message_id] = thread_root
        if norm_subj and norm_subj.lower() not in subject_to_thread_root:
            subject_to_thread_root[norm_subj.lower()] = thread_root

        # Redact PII/secrets & isolate Bcc (also redact source_ref, attachments, deadlines)
        clean_subj, subj_red = redact_mail_text(msg.subject)
        clean_delta, body_red = redact_mail_text(delta_raw or "(본문 없음)")
        clean_src_ref, ref_red = redact_mail_text(msg.source_ref)
        clean_attachments: List[Dict[str, str]] = []
        att_red: List[str] = []
        for att in msg.attachments:
            aname, ar = redact_mail_text(str(att.get("name") or ""))
            att_red.extend(ar)
            clean_attachments.append({"name": aname[:200], "mime": str(att.get("mime") or "")[:120]})
        clean_deadlines = sorted(
            {m.group(0).strip() for m in _DEADLINE_EXTRACT_RE.finditer(f"{clean_subj}\n{clean_delta[:1500]}")}
        )[:4]
        all_redactions = sorted(set(subj_red) | set(body_red) | set(ref_red) | set(att_red))
        if all_redactions:
            stats["redacted_messages"] += 1

        bcc_local = [a for a in msg.bcc if a]
        if bcc_local:
            stats["bcc_isolated_messages"] += 1

        msg_fp = hashlib.sha256(
            f"{msg.message_id or msg.source_ref}|{msg.sent_at}|{clean_subj}".encode("utf-8")
        ).hexdigest()[:24]
        node_id = f"mail_{msg_fp}"
        thread_hash = _opaque_hash("thread", thread_root)

        # Canonical doc_type & memory_kind selection
        is_official_or_action = cls["intent"] in ("notice", "request") and cls["relevance_score"] >= 0.5
        if cls["intent"] == "notice" and cls["trust_tier"] in ("official_verified", "internal_auth"):
            mem_kind = "decision" if cls["official_doc_no"] else "fact"
        elif is_official_or_action and cls["trust_tier"] in ("official_verified", "internal_auth"):
            mem_kind = "decision"
        else:
            mem_kind = "experience"

        # Opaque subject_id prevents plaintext subject/email leaks in encrypted SQLite columns
        if cls["official_doc_no"]:
            doc_base = re.sub(r"[-_ ]?(?:v|rev|개정)\d+$", "", cls["official_doc_no"], flags=re.IGNORECASE).upper()
            subj_id = _opaque_hash("policy", doc_base)
        else:
            doc_base = ""
            subj_id = thread_hash

        # Build compact, non-duplicated content (delta only — zero repeated quote chains!)
        header_line = f"[{cls['scope']}|{cls['intent']}|{cls['trust_tier']}] {clean_subj}"
        content_parts = [header_line]
        if cls["official_doc_no"]:
            content_parts.append(f"DocNo: {cls['official_doc_no']}")
        if clean_deadlines:
            content_parts.append(f"Deadlines: {', '.join(clean_deadlines)}")
        content_parts.append(clean_delta[:MAX_BODY_CHARS])
        final_content = "\n".join(content_parts).strip()[:MAX_BODY_CHARS]

        tags = [
            "mail_private",
            "confidential",
            f"scope:{cls['scope']}",
            f"intent:{cls['intent']}",
            f"role:{cls['role_for_me']}",
        ]
        if cls["official_doc_no"]:
            tags.append("official_notice")

        # Participants (NEVER includes Bcc!)
        participants = sorted({a for a in [msg.sender, *msg.to, *msg.cc] if a})

        meta: Dict[str, Any] = {
            "entity_type": "email",
            "doc_type": "decision" if mem_kind == "decision" else "history",
            "source_ref": clean_src_ref[:512],
            "message_id": msg.message_id,
            "thread_hash": thread_hash,
            "scope": cls["scope"],
            "intent": cls["intent"],
            "trust_tier": cls["trust_tier"],
            "relevance_score": cls["relevance_score"],
            "role_for_me": cls["role_for_me"],
            "from": msg.sender,
            "to": list(msg.to),
            "cc": list(msg.cc),
            "participants": participants,
            "official_doc_no": cls["official_doc_no"] or None,
            "deadlines": clean_deadlines,
            "attachments": clean_attachments,
            "tags": tags,
            "redactions": all_redactions,
            "edge_roles": {},
        }
        if bcc_local:
            # Isolated local-only field; NEVER put in content/participants/tags, auto-stripped on pack/promote
            meta["bcc_local_only"] = bcc_local

        node = MailMemoryNode(
            node_id=node_id,
            request_id=f"imp:mail:{msg_fp}",
            memory_kind=mem_kind,
            content=final_content,
            valid_time=msg.sent_at,
            subject_id=subj_id,
            visibility="shared_local",
            metadata=meta,
        )
        nodes.append(node)
        stats["ingested_emails"] += 1
        if msg.message_id:
            msg_id_to_node_id[msg.message_id] = node_id
        my_rank = TRUST_TIER_RANK.get(cls["trust_tier"], 0)
        node_trust_rank[node_id] = my_rank

        # Link header-based REPLY_TO edge
        parent_node_id = ""
        if msg.in_reply_to and msg.in_reply_to in msg_id_to_node_id:
            parent_node_id = msg_id_to_node_id[msg.in_reply_to]
        elif msg.references:
            for ref in reversed(msg.references):
                if ref in msg_id_to_node_id:
                    parent_node_id = msg_id_to_node_id[ref]
                    break
        if parent_node_id:
            _add_edge(node_id, parent_node_id, "RELATED_TO", "REPLY_TO")

        # Anti-Spoofing SUPERSEDES gate for revised Official Notices (공문)
        if doc_base:
            prev = official_doc_latest.get(doc_base)
            if prev is not None:
                prev_id, prev_rank = prev
                if cls["trust_tier"] in ("official_verified", "internal_auth") and my_rank >= prev_rank:
                    _add_edge(node_id, prev_id, "SUPERSEDES", "SUPERSEDES_NOTICE")
                    stats["supersedes_edges"] += 1
                    official_doc_latest[doc_base] = (node_id, my_rank)
                else:
                    # External or unverified mail CANNOT supersede a verified official notice!
                    _add_edge(node_id, prev_id, "RELATED_TO", "UNVERIFIED_CLAIM_REF")
                    stats["blocked_untrusted_supersedes"] += 1
            elif cls["trust_tier"] in ("official_verified", "internal_auth"):
                official_doc_latest[doc_base] = (node_id, my_rank)

        # Process embedded RFC 822 attachments as synthetic quoted blocks
        all_quotes: List[QuotedBlock] = list(quotes)
        for emb in msg.embedded_messages:
            emb_delta, _ = split_email_body_and_quotes(emb.body_text)
            all_quotes.append(
                QuotedBlock(
                    text=emb_delta or emb.body_text,
                    marker="embedded_rfc822",
                    header_from=emb.sender,
                    header_date=emb.sent_at,
                    header_subject=emb.subject,
                    is_forward=True,
                )
            )

        # Resolve quoted/forwarded blocks via inverted shingle index (sub-linear O(1) candidate lookup)
        for q_idx, qb in enumerate(all_quotes[:MAX_QUOTED_SEGMENTS_PER_MSG]):
            clean_q, _ = redact_mail_text(qb.text)
            q_shingles = _extract_shingles(clean_q)
            cand_counts: Dict[int, int] = {}
            for sh in q_shingles:
                for p_idx in shingle_postings.get(sh, ()):
                    cand_counts[p_idx] = cand_counts.get(p_idx, 0) + 1
            top_cands = sorted(cand_counts.items(), key=lambda kv: -kv[1])[:MAX_SHINGLE_CANDIDATES]
            best_match_id = ""
            best_score = 0.0
            for p_idx, _ in top_cands:
                prev_nid, prev_shingles = node_shingles[p_idx]
                if prev_nid == node_id:
                    continue
                ov = _shingle_containment(q_shingles, prev_shingles)
                if ov >= shingle_threshold and ov > best_score:
                    best_score = ov
                    best_match_id = prev_nid

            edge_role = "FORWARDED_FROM" if qb.is_forward else "QUOTES"
            if best_match_id:
                _add_edge(node_id, best_match_id, "RELATED_TO", edge_role)
                stats["matched_quoted_links"] += 1
            elif len(clean_q) >= 24:
                # Orphan external quote -> materialize as isolated `unverified_quote` node
                q_fp = hashlib.sha256(f"{node_id}|q{q_idx}|{clean_q[:256]}".encode("utf-8")).hexdigest()[:24]
                q_nid = f"mailq_{q_fp}"
                q_subj, _ = redact_mail_text(qb.header_subject or norm_subj or "(인용 본문)")
                q_content = f"[unverified_quote] {q_subj}\n{clean_q[:8000]}".strip()
                q_meta: Dict[str, Any] = {
                    "entity_type": "quoted_segment",
                    "doc_type": "history",
                    "source_ref": f"{clean_src_ref}#quote-{q_idx}",
                    "thread_hash": thread_hash,
                    "scope": cls["scope"],
                    "intent": "reference",
                    "trust_tier": "unverified_quote",
                    "relevance_score": round(max(0.1, cls["relevance_score"] * 0.6), 3),
                    "quoted_from_unverified": qb.header_from or None,
                    "quoted_date_unverified": qb.header_date or None,
                    "tags": ["mail_private", "confidential", "unverified_quote"],
                    "edge_roles": {},
                }
                nodes.append(
                    MailMemoryNode(
                        node_id=q_nid,
                        request_id=f"imp:mailq:{q_fp}",
                        memory_kind="experience",
                        content=q_content,
                        valid_time=msg.sent_at,
                        subject_id=thread_hash,
                        visibility="shared_local",
                        metadata=q_meta,
                    )
                )
                stats["ingested_quoted_segments"] += 1
                _add_edge(node_id, q_nid, "RELATED_TO", edge_role)

        # Register this email's delta shingles in the inverted index for future forwards/quotes
        delta_shingles = _extract_shingles(clean_delta)
        if delta_shingles:
            cur_idx = len(node_shingles)
            node_shingles.append((node_id, delta_shingles))
            for sh in delta_shingles:
                plist = shingle_postings.setdefault(sh, [])
                if len(plist) < MAX_SHINGLE_POSTING_LEN:
                    plist.append(cur_idx)

        # Gate thread working_state strictly on trusted/internal mail (prevents untrusted IPI poisoning!)
        if (
            cls["trust_tier"] in ("official_verified", "internal_auth")
            and cls["intent"] in ("request", "notice")
            and cls["relevance_score"] >= 0.45
        ):
            tr = thread_tracker.setdefault(
                thread_hash,
                {
                    "latest_subject": clean_subj[:140],
                    "latest_intent": cls["intent"],
                    "latest_sent_at": msg.sent_at,
                    "deadlines": [],
                    "evidence_ids": [],
                },
            )
            tr["latest_subject"] = clean_subj[:140]
            tr["latest_intent"] = cls["intent"]
            tr["latest_sent_at"] = msg.sent_at
            for dl in clean_deadlines:
                if dl not in tr["deadlines"]:
                    tr["deadlines"].append(dl)
            if node_id not in tr["evidence_ids"]:
                tr["evidence_ids"].append(node_id)

    # Populate encrypted metadata.edge_roles on each node (since lite_relations.reason is nulled in crypto mode)
    for node in nodes:
        roles_map = node_edge_roles.get(node.node_id)
        if roles_map:
            node.metadata["edge_roles"] = dict(roles_map)

    # Build positive-only Thread Working States (Anti-Pink-Elephant compliant)
    thread_states: List[MailThreadState] = []
    for thash, tr in thread_tracker.items():
        dl_str = f" (기한: {', '.join(tr['deadlines'][:3])})" if tr["deadlines"] else ""
        summary_md = f"[{tr['latest_intent']}] {tr['latest_subject']}{dl_str}"[:512]
        ws_payload: Dict[str, Any] = {
            "current_state": f"Active {tr['latest_intent']} thread updated at {tr['latest_sent_at']}",
            "next_actions": [f"Review/respond: {tr['latest_subject'][:100]}{dl_str}"],
            "discovered_rules": [],
            "blocked_paths": [],
        }
        thread_states.append(
            MailThreadState(
                topic=thash,
                summary_markdown=summary_md,
                working_state=ws_payload,
                evidence_node_ids=tr["evidence_ids"][:16],
            )
        )

    stats["edges_total"] = len(edges)
    stats["thread_states_total"] = len(thread_states)
    return MailGraphBatch(nodes=nodes, edges=edges, thread_states=thread_states, stats=stats)


class LiteMailSink:
    """Idempotent Mories Lite SQLite WAL sink for `MailGraphBatch`."""

    def __init__(self, store: MoriesPersonalLiteEngine, *, namespace: str = "default") -> None:
        self.store = store
        self.namespace = _validate_namespace(namespace)

    def write_batch(self, batch: MailGraphBatch, *, dry_run: bool = False) -> Dict[str, Any]:
        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "namespace": self.namespace,
                "crypto_enabled": bool(self.store.crypto_enabled),
                "kek_wrapping_enabled": bool(self.store.status().get("kek_wrapping_enabled")),
                "planned_nodes": len(batch.nodes),
                "planned_edges": len(batch.edges),
                "planned_thread_states": len(batch.thread_states),
                "stats": dict(batch.stats),
            }

        node_to_item_id: Dict[str, str] = {}
        created_items = 0
        replayed_items = 0
        created_edges = 0
        updated_threads = 0

        for node in batch.nodes:
            res = self.store.remember(
                node.content,
                namespace=self.namespace,
                memory_kind=node.memory_kind,
                valid_time=node.valid_time,
                subject_id=node.subject_id,
                agent_id="mories-mail",
                visibility=node.visibility,
                metadata=node.metadata,
                request_id=node.request_id,
                detect_lineage_hints=False,
            )
            iid = str(res["item_id"])
            node_to_item_id[node.node_id] = iid
            if res.get("idempotent_replay"):
                replayed_items += 1
            else:
                created_items += 1

        for edge in batch.edges:
            src_iid = node_to_item_id.get(edge.source_node_id)
            tgt_iid = node_to_item_id.get(edge.target_node_id)
            if not src_iid or not tgt_iid or src_iid == tgt_iid:
                continue
            try:
                rres = self.store.link_relation(
                    source_id=src_iid,
                    target_id=tgt_iid,
                    rel_type=edge.rel_type,
                    namespace=self.namespace,
                    reason=edge.edge_role,
                )
                if not rres.get("already_active"):
                    created_edges += 1
            except Exception:
                continue

        for ts in batch.thread_states:
            ev_ids = [node_to_item_id[nid] for nid in ts.evidence_node_ids if nid in node_to_item_id]
            self.store.memory_index(
                action="upsert_synthesis",
                namespace=self.namespace,
                topic=ts.topic,
                summary_markdown=ts.summary_markdown,
                working_state=ts.working_state,
                evidence_ids=ev_ids,
            )
            updated_threads += 1

        return {
            "ok": True,
            "dry_run": False,
            "namespace": self.namespace,
            "crypto_enabled": bool(self.store.crypto_enabled),
            "kek_wrapping_enabled": bool(self.store.status().get("kek_wrapping_enabled")),
            "created_items": created_items,
            "replayed_items": replayed_items,
            "created_edges": created_edges,
            "updated_thread_states": updated_threads,
            "stats": dict(batch.stats),
        }


def ingest_mail_records(
    store: MoriesPersonalLiteEngine,
    messages: Iterable[RawMailMessage | Mapping[str, Any]],
    *,
    namespace: str = "default",
    my_emails: Optional[Sequence[str]] = None,
    internal_domains: Optional[Sequence[str]] = None,
    personal_emails: Optional[Sequence[str]] = None,
    min_relevance: float = 0.25,
    include_promos: bool = False,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Convenience entry point: run Stage 1 0-LLM mail pipeline and ingest into Mories Lite."""
    batch = process_mail_batch(
        messages,
        my_emails=my_emails,
        internal_domains=internal_domains,
        personal_emails=personal_emails,
        min_relevance=min_relevance,
        include_promos=include_promos,
    )
    sink = LiteMailSink(store, namespace=namespace)
    return sink.write_batch(batch, dry_run=dry_run)


def build_mail_digest(
    store: MoriesPersonalLiteEngine,
    *,
    namespace: str = "default",
    scope: Optional[str] = None,
    intent: Optional[str] = None,
    min_relevance: float = 0.0,
    limit: int = 25,
) -> Dict[str, Any]:
    """0-LLM local digest of ingested emails grouped by Requests, Official Notices, Invites, and References."""
    ns = _validate_namespace(namespace)
    bundle = store.export_bundle(namespace=ns, include_revoked=False)
    superseded_ids: Set[str] = {
        str(r.get("target_id") or "")
        for r in (bundle.get("relations") or [])
        if str(r.get("rel_type") or "") == "SUPERSEDES"
    }

    groups: Dict[str, List[Dict[str, Any]]] = {
        "request": [],
        "notice": [],
        "invite": [],
        "reference": [],
        "other": [],
    }
    scope_norm = str(scope or "").strip().lower() or None
    intent_norm = str(intent or "").strip().lower() or None

    for it in bundle.get("items") or []:
        if str(it.get("state") or "") != "active":
            continue
        iid = str(it.get("item_id") or "")
        if iid in superseded_ids:
            continue  # Prune superseded old notices from active digest
        meta = it.get("metadata") if isinstance(it.get("metadata"), Mapping) else {}
        if str(meta.get("entity_type") or "") != "email":
            continue
        it_scope = str(meta.get("scope") or "")
        it_intent = str(meta.get("intent") or "other")
        it_rel = float(meta.get("relevance_score") or 0.0)
        if scope_norm and it_scope != scope_norm:
            continue
        if intent_norm and it_intent != intent_norm:
            continue
        if it_rel < float(min_relevance):
            continue
        entry = {
            "item_id": iid,
            "valid_time": str(it.get("valid_time") or ""),
            "scope": it_scope,
            "intent": it_intent,
            "trust_tier": str(meta.get("trust_tier") or ""),
            "relevance_score": it_rel,
            "role_for_me": str(meta.get("role_for_me") or ""),
            "from": str(meta.get("from") or ""),
            "official_doc_no": meta.get("official_doc_no"),
            "deadlines": list(meta.get("deadlines") or []),
            "source_ref": str(meta.get("source_ref") or ""),
            "preview": str(it.get("content") or "").splitlines()[0][:180],
        }
        bucket = it_intent if it_intent in groups else "other"
        groups[bucket].append(entry)

    for k in groups:
        groups[k].sort(key=lambda x: (-float(x["relevance_score"]), str(x["valid_time"])), reverse=False)
        groups[k] = groups[k][: max(1, int(limit))]

    return {
        "ok": True,
        "namespace": ns,
        "counts": {k: len(v) for k, v in groups.items()},
        "requests": groups["request"],
        "notices": groups["notice"],
        "invites": groups["invite"],
        "references": groups["reference"],
    }
