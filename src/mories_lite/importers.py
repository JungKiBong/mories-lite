"""Pure-Stdlib Safe Markdown / Obsidian / LLM-Wiki / CLAUDE.md Importer (0-LLM).

Parses local Markdown vaults and notes into structured Mories Lite records with:
  - Fail-closed symlink/traversal/FIFO protection (`O_NOFOLLOW | O_NONBLOCK`, ancestor checks).
  - Automatic exclusion of `.git`, `.obsidian`, `.venv`, and sensitive file patterns (`.env*`, `*.key`, etc.).
  - Bounded resource caps (512 KiB/file, 2,000 files, 50 MiB total, 8,000 chars/chunk).
  - Pure-stdlib YAML frontmatter parser (`title`, `date`/`valid_time`, `kind`, `status`, `supersedes`, `tags`).
  - Obsidian `[[WikiLink]]` extraction and `CLAUDE.md` Anti-Pink-Elephant `blocked_paths` separation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import stat
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
import urllib.parse

from .projects import _reject_symlinks_in_path
from .store import (
    ALLOWED_DOC_TYPES,
    ALLOWED_MEMORY_KINDS,
    PersonalLiteValidationError,
    _is_sensitive_attr,
    _SENSITIVE_VALUE_RE,
)

MAX_IMPORT_FILE_BYTES = 512 * 1024
MAX_IMPORT_FILES = 2_000
MAX_IMPORT_TOTAL_BYTES = 50 * 1024 * 1024
MAX_CHUNK_CHARS = 8_000

_SKIP_DIRS: frozenset[str] = frozenset({
    ".git",
    ".hg",
    ".svn",
    ".obsidian",
    ".trash",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
})
_SENSITIVE_NAME_RE = re.compile(
    r"(?:^\.env(?:[._-]|$)|\.(?:pem|key|p12|pfx|jks|kdbx)$|"
    r"(?:^|[_.-])(?:secret|secrets|credential|credentials|token|tokens|password|passwd|passphrase|pwd|"
    r"api[_-]?key|private[_-]?key|access[_-]?key|auth[_-]?key|signing[_-]?key|master[_-]?key|"
    r"jwt|cookie|id_rsa|id_ed25519)(?:[_.-]|$))",
    re.IGNORECASE,
)
_EXPERIENCE_DIR_NAMES: frozenset[str] = frozenset({"daily", "logs", "log", "journal", "journals", "diary", "lab", "labnotes", "meetings"})
_EXPERIENCE_FILE_STEMS: frozenset[str] = frozenset({"log", "logs", "changelog", "journal", "history", "activity", "daily"})
_DECISION_DIR_NAMES: frozenset[str] = frozenset({"decisions", "decision", "adr", "adrs", "rfcs", "policies", "rules", "specs"})
_PAPER_DIR_NAMES: frozenset[str] = frozenset({"paper", "papers", "literature", "refs", "references", "arxiv"})
_PATENT_DIR_NAMES: frozenset[str] = frozenset({"patent", "patents", "ip"})
_REPORT_DIR_NAMES: frozenset[str] = frozenset({"report", "reports", "benchmarks", "evaluation", "analysis"})
_HISTORY_DIR_NAMES: frozenset[str] = frozenset({"history", "histories", "changelog", "changelogs", "releases"})
_WIKILINK_RE = re.compile(r"\[\[([^\]|#]+)(?:#[^\]|]+)?(?:\|[^\]]+)?\]\]")
_MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]{1,160}\]\(([^)\s]+)\)")
_MD_IMAGE_RE = re.compile(r"!\[([^\]\n]{0,160})\]\(([^)\s]+)\)")
_WIKI_EMBED_IMAGE_RE = re.compile(r"!\[\[([^\]|\n]{1,160}\.(?:png|jpe?g|svg|webp|gif|pdf))(?:\|([^\]\n]{0,120}))?\]\]", re.IGNORECASE)
_PAGE_MARKER_RE = re.compile(r"^(?:<!--\s*page(?:\s*[:=]\s*|\s+)(\d{1,5})\s*-->|\[page\s+(\d{1,5})\]|#{1,3}\s+page\s+(\d{1,5}))$", re.IGNORECASE)
_LATEX_ENV_BEGIN_RE = re.compile(r"\\begin\{(equation\*?|align\*?|gather\*?|multline\*?)\}")
_LATEX_ENV_END_RE = re.compile(r"\\end\{(equation\*?|align\*?|gather\*?|multline\*?)\}")
_INLINE_MATH_RE = re.compile(r"(?<!\$)\$(?!\$)([^$\n]{3,120})(?<!\$)\$(?!\$)")
_TABLE_CAPTION_RE = re.compile(r"^(?:Table|Tab\.|표)\s*\d+[\w.-]*(?:\s*[:.\-–—]\s*|\s+)?.{0,120}$", re.IGNORECASE)
_MEASUREMENT_RE = re.compile(
    r"(?<![A-Za-z0-9_])([+-]?\d{1,7}(?:\.\d{1,6})?(?:[eE][+-]?\d{1,3})?)\s?"
    r"(mS/cm|S/cm|mAh/g|Wh/kg|Wh/L|mW/cm2|mA/cm2|mPa·s|mPa\.s|g/cm3|mg/cm2|"
    r"GPa|MPa|kPa|Pa|MeV|keV|eV|nm|μm|um|mm|cm|°C|℃|mV|kV|mA|mW|kW|GHz|MHz|kHz|Hz|"
    r"ms|μs|us|ns|wt%|vol%|at%|mol%|cycles|사이클|ppm|ppb|cP|mΩ|Ohm|Ω|F/g|%|[VKAW])(?![A-Za-z0-9_])"
)
_HEADING_RE = re.compile(r"^(#{1,3})\s+(.+)$")
_DATE_ONLY_RE = re.compile(r"\A(\d{4}-\d{2}-\d{2})\Z")
_INLINE_DATE_RE = re.compile(r"(?<!\d)(20\d{2}-\d{2}-\d{2})(?!\d)")
_INLINE_TAG_RE = re.compile(r"(?:^|[\s(,\[])#([A-Za-z가-힣][A-Za-z0-9가-힣_/-]{1,47})(?=$|[\s),.\];:!?])")
_URL_STRIP_RE = re.compile(r"https?://\S+", re.IGNORECASE)
_INLINE_CODE_RE = re.compile(r"`[^`\n]{1,200}`")
_KV_BULLET_RE = re.compile(
    r"^(?:[-*+]\s+)?(?:\*\*|__)?([A-Za-z가-힣][A-Za-z0-9가-힣 _/-]{0,38})(?:\*\*|__)?\s*[:：]\s*(.+)$"
)
_TABLE_SEP_RE = re.compile(r"^\|?\s*:?-{2,}:?(?:\s*\|\s*:?-{2,}:?)+\s*\|?$")
_DOI_RE = re.compile(r"\b(10\.\d{4,9}/[A-Za-z0-9._;()/-]{3,80})")
_ARXIV_RE = re.compile(r"\b(arXiv:\s*\d{4}\.\d{4,5}(?:v\d+)?)\b", re.IGNORECASE)
_PATENT_ID_RE = re.compile(
    r"\b((?:KR|US|EP|JP|CN|WO)[-\s]?(?:10[-\s]?)?(?:19|20)\d{2}[/-]?\d{4,8}[A-Z]?\d?|(?:US|EP|KR)\d{7,10}[A-Z]\d?)\b"
)
_STANDARD_ID_RE = re.compile(
    r"\b((?:ISO|IEC|IEEE|RFC|CVE|UL|UN|ASTM|KS)[-\s]?\d{2,5}(?:[-.:]\d{1,5})?)\b"
)
_TABLE_SKIP_HEADERS: frozenset[str] = frozenset({
    "key", "value", "field", "property", "parameter", "attribute", "item", "metric",
    "항목", "값", "속성", "구분", "내용", "키", "파라미터",
})
_NEGATIVE_BULLET_RE = re.compile(
    r"(?:\b(?:avoid|never|do\s+not|don't|must\s+not|forbidden|deprecated|exclude|skip)\b|금지|제외|하지\s*마|사용\s*안|쓰지\s*마)",
    re.IGNORECASE,
)


@dataclass
class ParsedRecord:
    """Normalized record ready for idempotent 2-pass ingestion into MoriesLiteStore."""

    source_file: str
    source_keys: List[str]
    chunk_index: int
    content: str
    memory_kind: str
    valid_time: Optional[str] = None
    subject_id: Optional[str] = None
    supersedes_refs: List[str] = field(default_factory=list)
    contradicts_refs: List[str] = field(default_factory=list)
    related_refs: List[str] = field(default_factory=list)
    deprecated: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)

    def idempotent_request_id(self, *, source_type: str = "wiki") -> str:
        path_h = hashlib.sha256(self.source_file.encode("utf-8")).hexdigest()[:12]
        body_h = hashlib.sha256(self.content.encode("utf-8")).hexdigest()[:12]
        return f"imp:{source_type}:{path_h}:{self.chunk_index}:{body_h}"


@dataclass
class ParsedWikiBundle:
    """Output of Stage 1 parsing for a Markdown/Obsidian/LLM-Wiki directory or file."""

    source_root: str
    profile: str
    files_scanned: int = 0
    files_skipped_sensitive: int = 0
    files_skipped_symlink: int = 0
    files_skipped_oversized: int = 0
    records: List[ParsedRecord] = field(default_factory=list)
    working_states: Dict[str, Dict[str, Any]] = field(default_factory=dict)


def _safe_read_text_file(path: Path, *, max_bytes: int = MAX_IMPORT_FILE_BYTES) -> Optional[str]:
    """Read a regular UTF-8 file with O_NOFOLLOW | O_NONBLOCK and bounded read cap; return None if oversized."""
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), open_flags)
    except OSError:
        return None
    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_size > max_bytes:
            return None
        fd_owned = False
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read(max_bytes + 1)
        if len(raw) > max_bytes:
            return None
        return raw.decode("utf-8-sig", errors="replace")
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass


def _strip_quotes(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        return s[1:-1].strip()
    return s


def parse_yaml_frontmatter(text: str) -> Tuple[Dict[str, Any], str]:
    """Pure-stdlib parser for common Markdown/Obsidian YAML frontmatter (scalars & lists)."""
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    if norm.startswith("\ufeff"):
        norm = norm[1:]
    open_m = re.match(r"^---[ \t]*\n", norm)
    if not open_m:
        return {}, norm
    close_m = re.search(r"\n---[ \t]*(?:\n|$)", norm[open_m.end() :])
    if not close_m:
        return {}, norm
    fm_block = norm[open_m.end() : open_m.end() + close_m.start()]
    body = norm[open_m.end() + close_m.end() :]

    meta: Dict[str, Any] = {}
    cur_list_key: Optional[str] = None
    for raw_line in fm_block.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        if cur_list_key is not None and re.match(r"^\s*-\s+", raw_line):
            item_val = _strip_quotes(re.sub(r"^\s*-\s+", "", raw_line, count=1))
            if item_val:
                meta.setdefault(cur_list_key, []).append(item_val)
            continue
        cur_list_key = None
        if ":" not in raw_line:
            continue
        k, v = raw_line.split(":", 1)
        key = k.strip().lower()
        val = v.strip()
        if not key:
            continue
        if not val:
            meta[key] = []
            cur_list_key = key
        elif val.startswith("[") and val.endswith("]"):
            inner = val[1:-1].strip()
            meta[key] = [_strip_quotes(x) for x in inner.split(",") if _strip_quotes(x)] if inner else []
        else:
            meta[key] = _strip_quotes(val)
    return meta, body


def _normalize_valid_time(raw: Any) -> Optional[str]:
    if not raw:
        return None
    s = str(raw).strip()
    if not s:
        return None
    m = _DATE_ONLY_RE.match(s)
    if m:
        return f"{m.group(1)}T00:00:00Z"
    if re.match(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?$", s):
        s = s.replace(" ", "T")
        if len(s) == 16:
            s += ":00"
        if not (s.endswith("Z") or re.search(r"[+-]\d{2}:\d{2}$", s)):
            s += "Z"
        return s
    return None


def _normalize_ref_list(raw: Any) -> List[str]:
    if raw is None:
        return []
    vals = raw if isinstance(raw, list) else [raw]
    out: List[str] = []
    for item in vals:
        s = str(item or "").strip()
        if not s:
            continue
        m = _WIKILINK_RE.search(s)
        if m:
            s = m.group(1).strip()
        s = s.removesuffix(".md").strip().lower()
        if s:
            out.append(s)
    return list(dict.fromkeys(out))


def _strip_fenced_code(body: str) -> str:
    """Remove fenced code blocks (``` / ~~~) before extracting inline tags, attributes, and links."""
    kept: List[str] = []
    in_fence = False
    for line in body.splitlines():
        st = line.strip()
        if st.startswith("```") or st.startswith("~~~"):
            in_fence = not in_fence
            continue
        if not in_fence:
            kept.append(line)
    return "\n".join(kept)


def _extract_first_h1(body: str) -> Optional[str]:
    in_fence = False
    for line in body.splitlines():
        st = line.strip()
        if st.startswith("```") or st.startswith("~~~"):
            in_fence = not in_fence
            continue
        if not in_fence and st.startswith("# ") and len(st) > 2:
            return st[2:].strip()[:160]
    return None


def _extract_rd_metadata(
    rel_path: Path,
    title: str,
    fm: Mapping[str, Any],
    body: str,
) -> Dict[str, Any]:
    """Deterministically extract R&D doc_type, inline tags, structured attributes, identifiers, date, and links (0-LLM)."""
    clean_body = _strip_fenced_code(body)
    no_url_body = _INLINE_CODE_RE.sub(" ", _URL_STRIP_RE.sub(" ", clean_body))

    # 1. Identifiers: DOI, arXiv, Patent IDs, Technical Standards
    identifiers: List[str] = []
    for m in _DOI_RE.finditer(clean_body):
        val = m.group(1).rstrip(".,;)]}")
        if val:
            identifiers.append(val)
    for m in _ARXIV_RE.finditer(clean_body):
        identifiers.append(re.sub(r"\s+", "", m.group(1)))
    patent_hits: List[str] = []
    for m in _PATENT_ID_RE.finditer(clean_body):
        val = re.sub(r"\s+", "-", m.group(1).strip())
        patent_hits.append(val)
        identifiers.append(val)
    for m in _STANDARD_ID_RE.finditer(clean_body):
        identifiers.append(re.sub(r"\s+", "-", m.group(1).strip()))
    identifiers = list(dict.fromkeys(identifiers))[:12]

    # 2. Inline #tags merged with frontmatter tags (excluding URL fragments, code blocks, and headings)
    raw_fm_tags = fm.get("tags") if isinstance(fm.get("tags"), list) else ([fm["tags"]] if fm.get("tags") else [])
    tags: List[str] = []
    for t in raw_fm_tags:
        ts = str(t or "").strip().lstrip("#")[:48]
        if ts:
            tags.append(ts)
    for line in no_url_body.splitlines():
        if line.lstrip().startswith("#"):
            # Markdown heading line — skip leading #s, still allow trailing inline tags after whitespace
            line = re.sub(r"^\s*#{1,6}\s+", "", line)
        for m in _INLINE_TAG_RE.finditer(line):
            tg = m.group(1).strip().strip("/-")[:48]
            if tg:
                tags.append(tg)
    # Deduplicate case-insensitively while preserving readable casing
    dedup_tags: List[str] = []
    seen_t: set[str] = set()
    for t in tags:
        tl = t.lower()
        if tl not in seen_t:
            seen_t.add(tl)
            dedup_tags.append(t)
        if len(dedup_tags) >= 20:
            break

    # 3. Structured attributes from Key: Value bullets/lines and 2-column Markdown tables
    attributes: Dict[str, str] = {}
    for k, v in fm.items():
        if k in ("title", "tags", "kind", "memory_kind", "doc_type", "type", "status", "supersedes", "contradicts", "related", "valid_time", "date", "updated", "subject_id", "id"):
            continue
        if isinstance(v, (str, int, float)):
            vs = str(v).strip()
            if vs and not _is_sensitive_attr(k, vs):
                attributes[k[:48]] = vs[:100]

    lines = clean_body.splitlines()
    for line in lines:
        if len(attributes) >= 16:
            break
        st = line.strip()
        if not st or len(st) > 256 or st.startswith("#") or st.startswith("|"):
            continue
        m = _KV_BULLET_RE.match(st)
        if not m:
            continue
        k_raw = m.group(1).strip()
        v_raw = m.group(2).strip()
        if not k_raw or not v_raw or len(v_raw) > 140:
            continue
        # Skip prose sentences containing colons or URL schemes
        if k_raw.lower() in ("http", "https", "mailto", "note", "warning", "tip", "important"):
            continue
        if _is_sensitive_attr(k_raw, v_raw):
            continue
        k_norm = re.sub(r"\s+", "_", k_raw.lower())[:48]
        if k_norm not in attributes:
            attributes[k_norm] = v_raw[:100]

    # 2-column Markdown property tables (| Parameter | Value |)
    for line in lines:
        if len(attributes) >= 16:
            break
        st = line.strip()
        if "|" not in st or len(st) > 256 or _TABLE_SEP_RE.match(st):
            continue
        cells = [c.strip() for c in st.strip("|").split("|")]
        if len(cells) != 2:
            continue
        k_cell = re.sub(r"[*_`]", "", cells[0]).strip()
        v_cell = re.sub(r"[*_`]", "", cells[1]).strip()
        if not k_cell or not v_cell or len(k_cell) > 48:
            continue
        if k_cell.lower() in _TABLE_SKIP_HEADERS and v_cell.lower() in _TABLE_SKIP_HEADERS:
            continue
        if _is_sensitive_attr(k_cell, v_cell):
            continue
        k_norm = re.sub(r"\s+", "_", k_cell.lower())[:48]
        if k_norm not in attributes:
            attributes[k_norm] = v_cell[:100]

    # 4. Inferred date from attributes or body (fallback when frontmatter lacks date/valid_time)
    inferred_date: Optional[str] = None
    for dk in ("date", "날짜", "작성일", "출원일", "발표일", "일자", "updated"):
        if dk in attributes:
            dm = _INLINE_DATE_RE.search(attributes[dk])
            if dm:
                inferred_date = _normalize_valid_time(dm.group(1))
                break
    if inferred_date is None:
        dm = _INLINE_DATE_RE.search(rel_path.stem) or _INLINE_DATE_RE.search(clean_body[:600])
        if dm:
            inferred_date = _normalize_valid_time(dm.group(1))

    # 5. Links: [[WikiLink]] + relative Markdown links [label](other.md) + frontmatter related:
    wikilinks = list(dict.fromkeys(m.group(1).strip() for m in _WIKILINK_RE.finditer(clean_body)))[:32]
    related_refs: List[str] = _normalize_ref_list(fm.get("related"))
    for wl in wikilinks:
        norm = wl.removesuffix(".md").removesuffix(".txt").strip().lower()
        if norm and ".." not in norm:
            related_refs.append(norm)
    for m in _MD_LINK_RE.finditer(clean_body):
        href = m.group(1).strip()
        if not href or href.startswith(("#", "/", "http://", "https://", "mailto:", "file://")):
            continue
        href = href.split("#", 1)[0].split("?", 1)[0].strip()
        if not href:
            continue
        href_p = Path(href)
        if href_p.suffix.lower() not in (".md", ".markdown", ".txt", ""):
            continue
        # Lexically resolve intra-vault relative paths (e.g. ../papers/foo.md) while rejecting vault escapes
        parent_posix = rel_path.parent.as_posix()
        joined = posixpath.normpath(posixpath.join("" if parent_posix == "." else parent_posix, href.replace("\\", "/")))
        if not joined or joined == "." or joined == ".." or joined.startswith(("../", "/")):
            continue
        norm_rel = joined.removesuffix(".md").removesuffix(".markdown").removesuffix(".txt").lower()
        if norm_rel:
            related_refs.append(norm_rel)
        if href_p.stem:
            related_refs.append(href_p.stem.lower())
    related_refs = list(dict.fromkeys(related_refs))[:32]

    # 6. R&D doc_type classification: explicit frontmatter > directory > filename/title > body identifiers/keywords
    # (prevents a report/log that merely cites a patent ID or DOI from being misclassified as a patent/paper)
    explicit_dt = str(fm.get("doc_type") or fm.get("type") or "").strip().lower()
    parts_low = {p.lower() for p in rel_path.parts[:-1]}
    stem_low = rel_path.stem.lower()
    title_probe = f"{stem_low} {title.lower()}"
    head_probe = f"{title}\n{clean_body[:800]}".lower()
    if explicit_dt in ALLOWED_DOC_TYPES:
        doc_type = explicit_dt
    elif parts_low & _PATENT_DIR_NAMES:
        doc_type = "patent"
    elif parts_low & _PAPER_DIR_NAMES:
        doc_type = "paper"
    elif parts_low & _REPORT_DIR_NAMES:
        doc_type = "report"
    elif parts_low & _HISTORY_DIR_NAMES or stem_low in ("changelog", "history"):
        doc_type = "history"
    elif parts_low & _EXPERIENCE_DIR_NAMES or stem_low in _EXPERIENCE_FILE_STEMS:
        doc_type = "log"
    elif parts_low & _DECISION_DIR_NAMES or stem_low.startswith(("adr-", "adr_", "decision-")):
        doc_type = "decision"
    elif any(kw in title_probe for kw in ("특허", "patent")):
        doc_type = "patent"
    elif any(kw in title_probe for kw in ("보고서", "결과보고", "평가보고", "벤치마크", "report", "benchmark")):
        doc_type = "report"
    elif any(kw in title_probe for kw in ("변경이력", "이력", "changelog", "history", "release note")):
        doc_type = "history"
    elif any(kw in title_probe for kw in ("일지", "연구노트", "실험일지", "회의록", "daily", "journal", "lab note", "log")):
        doc_type = "log"
    elif any(kw in title_probe for kw in ("결정", "표준화", "확정", "adr", "decision", "rfc", "규격")):
        doc_type = "decision"
    elif any(kw in title_probe for kw in ("논문", "paper", "arxiv")):
        doc_type = "paper"
    elif patent_hits or any(kw in head_probe for kw in ("청구항", "출원번호", "등록번호", "prior art", "patent no")):
        doc_type = "patent"
    elif any(ident.lower().startswith(("10.", "arxiv:")) for ident in identifiers) or any(
        kw in head_probe for kw in ("초록", "참고문헌", "abstract", "et al.", "doi:")
    ):
        doc_type = "paper"
    else:
        doc_type = "knowledge"

    return {
        "doc_type": doc_type,
        "tags": dedup_tags,
        "attributes": attributes,
        "identifiers": identifiers,
        "wikilinks": wikilinks,
        "related_refs": related_refs,
        "inferred_date": inferred_date,
    }


def _infer_memory_kind(
    rel_path: Path,
    fm: Mapping[str, Any],
    default_kind: str,
    *,
    doc_type: Optional[str] = None,
) -> str:
    explicit = str(fm.get("memory_kind") or fm.get("kind") or fm.get("type") or "").strip().lower()
    if explicit in ALLOWED_MEMORY_KINDS:
        return explicit
    if explicit in ("adr", "rule", "policy", "spec"):
        return "decision"
    if explicit in ("log", "journal", "daily", "note_log", "history"):
        return "experience"
    if explicit in ("report", "summary", "moc"):
        return "synthesis"
    parts_low = {p.lower() for p in rel_path.parts[:-1]}
    stem_low = rel_path.stem.lower()
    if stem_low in _EXPERIENCE_FILE_STEMS or (parts_low & _EXPERIENCE_DIR_NAMES):
        return "experience"
    if parts_low & _DECISION_DIR_NAMES or stem_low.startswith(("adr-", "adr_", "decision-")):
        return "decision"
    if doc_type == "decision":
        return "decision"
    if doc_type in ("log", "history"):
        return "experience"
    if doc_type == "report":
        return "synthesis"
    if doc_type in ("paper", "patent", "knowledge"):
        return "fact"
    return default_kind if default_kind in ALLOWED_MEMORY_KINDS else "fact"


def _extract_page_marker(stripped_line: str) -> Optional[int]:
    if len(stripped_line) > 80:
        return None
    m = _PAGE_MARKER_RE.match(stripped_line)
    if not m:
        return None
    for grp in m.groups():
        if grp:
            try:
                return int(grp)
            except ValueError:
                return None
    return None


def _group_atomic_blocks(
    numbered_lines: Sequence[Tuple[int, str, Optional[int]]],
) -> List[List[Tuple[int, str, Optional[int]]]]:
    """Group lines into atomic Markdown blocks so fenced code, LaTeX math, and tables are never split mid-block."""
    blocks: List[List[Tuple[int, str, Optional[int]]]] = []
    n = len(numbered_lines)
    i = 0
    while i < n:
        ln, text, pg = numbered_lines[i]
        st = text.strip()
        # 1. Fenced code block (``` / ~~~)
        if st.startswith("```") or st.startswith("~~~"):
            fence = st[:3]
            blk = [(ln, text, pg)]
            i += 1
            while i < n:
                blk.append(numbered_lines[i])
                if numbered_lines[i][1].strip().startswith(fence):
                    i += 1
                    break
                i += 1
            blocks.append(blk)
            continue
        # 2. Display LaTeX $$ ... $$ block
        if st.startswith("$$"):
            blk = [(ln, text, pg)]
            if len(st) >= 4 and st.endswith("$$"):
                i += 1
            else:
                i += 1
                while i < n:
                    blk.append(numbered_lines[i])
                    if numbered_lines[i][1].strip().endswith("$$"):
                        i += 1
                        break
                    i += 1
            blocks.append(blk)
            continue
        # 3. Display LaTeX \begin{equation|align|gather|multline} ... \end{...}
        if _LATEX_ENV_BEGIN_RE.search(st):
            blk = [(ln, text, pg)]
            if _LATEX_ENV_END_RE.search(st):
                i += 1
            else:
                i += 1
                while i < n:
                    blk.append(numbered_lines[i])
                    if _LATEX_ENV_END_RE.search(numbered_lines[i][1]):
                        i += 1
                        break
                    i += 1
            blocks.append(blk)
            continue
        # 4. Contiguous Markdown table block (header + |---| separator + data rows)
        if (
            "|" in st
            and len(st) <= 512
            and i + 1 < n
            and len(numbered_lines[i + 1][1].strip()) <= 512
            and _TABLE_SEP_RE.match(numbered_lines[i + 1][1].strip())
        ):
            blk = [numbered_lines[i], numbered_lines[i + 1]]
            i += 2
            while i < n:
                nxt_st = numbered_lines[i][1].strip()
                if not nxt_st or "|" not in nxt_st:
                    break
                blk.append(numbered_lines[i])
                i += 1
            blocks.append(blk)
            continue
        # 5. Ordinary single line
        blocks.append([(ln, text, pg)])
        i += 1
    return blocks


def _pack_blocks_into_chunks(
    heading: str,
    blocks: Sequence[Sequence[Tuple[int, str, Optional[int]]]],
    *,
    max_chars: int = MAX_CHUNK_CHARS,
) -> List[Tuple[str, str, int, int, Optional[int]]]:
    """Pack atomic blocks into <= max_chars chunks, repeating table headers if a single giant table must split."""
    chunks: List[Tuple[str, str, int, int, Optional[int]]] = []
    cur_lines: List[Tuple[int, str, Optional[int]]] = []
    cur_len = 0

    def _flush() -> None:
        nonlocal cur_lines, cur_len
        if not cur_lines:
            return
        # Trim leading/trailing blank lines before recording line_start/line_end provenance
        s_i = 0
        e_i = len(cur_lines)
        while s_i < e_i and not cur_lines[s_i][1].strip():
            s_i += 1
        while e_i > s_i and not cur_lines[e_i - 1][1].strip():
            e_i -= 1
        trimmed = cur_lines[s_i:e_i]
        if trimmed:
            txt = "\n".join(x[1] for x in trimmed).strip()
            if txt:
                l_start = trimmed[0][0]
                l_end = trimmed[-1][0]
                page = next((x[2] for x in trimmed if x[2] is not None), None)
                chunks.append((heading, txt, l_start, l_end, page))
        cur_lines = []
        cur_len = 0

    for blk in blocks:
        blk_text = "\n".join(x[1] for x in blk)
        blk_len = len(blk_text) + (1 if cur_lines else 0)
        if cur_lines and (cur_len + blk_len) > max_chars:
            _flush()
        if len(blk_text) <= max_chars:
            cur_lines.extend(blk)
            cur_len += len(blk_text) + (1 if len(cur_lines) > len(blk) else 0)
            continue
        # Oversized single block: if Markdown table, split on row boundaries repeating header+separator
        is_table = (
            len(blk) >= 3
            and "|" in blk[0][1]
            and len(blk[1][1].strip()) <= 512
            and bool(_TABLE_SEP_RE.match(blk[1][1].strip()))
        )
        if is_table:
            hdr_pair = [blk[0], blk[1]]
            hdr_len = len(blk[0][1]) + len(blk[1][1]) + 2
            cur_lines = list(hdr_pair)
            cur_len = hdr_len
            for row in blk[2:]:
                rlen = len(row[1]) + 1
                if len(cur_lines) > 2 and (cur_len + rlen) > max_chars:
                    _flush()
                    cur_lines = list(hdr_pair)
                    cur_len = hdr_len
                row_cap = max(64, max_chars - hdr_len - 1)
                cur_lines.append((row[0], row[1][:row_cap], row[2]))
                cur_len += min(rlen, row_cap + 1)
            _flush()
            continue
        # Oversized non-table block: split cleanly by lines (falling back to char slicing on giant single line)
        for ln, text, pg in blk:
            if len(text) > max_chars:
                _flush()
                pos = 0
                while pos < len(text):
                    piece = text[pos : pos + max_chars].strip()
                    if piece:
                        chunks.append((heading, piece, ln, ln, pg))
                    pos += max_chars
                continue
            if cur_lines and (cur_len + len(text) + 1) > max_chars:
                _flush()
            cur_lines.append((ln, text, pg))
            cur_len += len(text) + 1
        _flush()
    _flush()

    if len(chunks) <= 1:
        return chunks
    return [
        (f"{h} (part {i})", txt, ls, le, pg)
        for i, (h, txt, ls, le, pg) in enumerate(chunks, 1)
    ]


def _split_markdown_sections(
    body: str,
    *,
    default_title: str,
    body_start_line: int = 1,
    max_chunk_chars: int = MAX_CHUNK_CHARS,
) -> List[Tuple[str, str, int, int, Optional[int]]]:
    """Split Markdown body by H1/H2 headings with block-safe chunking and exact 1-based line/page provenance."""
    # Split strictly on '\n' (matching body_start_line) so PDF '\x0c' form-feeds never drift line numbers
    lines = body.split("\n")
    sections: List[Tuple[str, List[Tuple[int, str, Optional[int]]]]] = []
    cur_heading = default_title
    cur_buf: List[Tuple[int, str, Optional[int]]] = []
    in_fence = False
    cur_page: Optional[int] = None

    for offset, line in enumerate(lines):
        lineno = body_start_line + offset
        stripped = line.strip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            in_fence = not in_fence
            cur_buf.append((lineno, line, cur_page))
            continue
        if not in_fence:
            pm = _extract_page_marker(stripped)
            if pm is not None:
                cur_page = pm
                continue
            m = _HEADING_RE.match(line.rstrip())
            if m and len(m.group(1)) <= 2:
                if any(x[1].strip() for x in cur_buf):
                    sections.append((cur_heading, cur_buf))
                cur_heading = m.group(2).strip()[:200]
                cur_buf = []
                continue
        cur_buf.append((lineno, line, cur_page))
    if any(x[1].strip() for x in cur_buf):
        sections.append((cur_heading, cur_buf))

    out: List[Tuple[str, str, int, int, Optional[int]]] = []
    for heading, buf in sections:
        # Trim leading/trailing blank lines while preserving exact line numbers
        start_i = 0
        end_i = len(buf)
        while start_i < end_i and not buf[start_i][1].strip():
            start_i += 1
        while end_i > start_i and not buf[end_i - 1][1].strip():
            end_i -= 1
        trimmed = buf[start_i:end_i]
        if not trimmed:
            continue
        full_text = "\n".join(x[1] for x in trimmed)
        if len(full_text) <= max_chunk_chars:
            page = next((x[2] for x in trimmed if x[2] is not None), None)
            out.append((heading, full_text, trimmed[0][0], trimmed[-1][0], page))
        else:
            blocks = _group_atomic_blocks(trimmed)
            out.extend(_pack_blocks_into_chunks(heading, blocks, max_chars=max_chunk_chars))
    return out


def _extract_chunk_rd_artifacts(sec_text: str, rel_path: Path) -> Dict[str, Any]:
    """Extract multi-column tables, physical measurements, LaTeX formulas, and figure refs from a chunk (0-LLM, O(N))."""
    clean_text = _strip_fenced_code(sec_text)
    lines = clean_text.splitlines()
    parent_posix = rel_path.parent.as_posix()

    # 1. Multi-column Markdown tables (N >= 2 columns, focusing on structured data tables)
    tables: List[Dict[str, Any]] = []
    i = 0
    n = len(lines)
    while i < n and len(tables) < 4:
        st = lines[i].strip()
        if (
            "|" in st
            and len(st) <= 512
            and i + 1 < n
            and len(lines[i + 1].strip()) <= 512
            and _TABLE_SEP_RE.match(lines[i + 1].strip())
        ):
            headers = [re.sub(r"[*_`]", "", c).strip()[:48] for c in st.strip("|").split("|")][:8]
            headers = [("" if _SENSITIVE_VALUE_RE.search(h) else h) for h in headers]
            caption = ""
            if i > 0:
                prev = lines[i - 1].strip()
                if prev and len(prev) <= 160 and _TABLE_CAPTION_RE.match(prev) and not _SENSITIVE_VALUE_RE.search(prev):
                    caption = prev[:120]
            i += 2
            sample_rows: List[List[str]] = []
            row_count = 0
            while i < n:
                rst = lines[i].strip()
                if not rst or "|" not in rst:
                    break
                row_count += 1
                if len(sample_rows) < 3 and len(rst) <= 512:
                    cells = [re.sub(r"[*_`]", "", c).strip()[:48] for c in rst.strip("|").split("|")][:8]
                    if not any(
                        _is_sensitive_attr(headers[ci] if ci < len(headers) else "", c)
                        for ci, c in enumerate(cells)
                    ):
                        sample_rows.append(cells)
                i += 1
            if len(headers) >= 3 or (len(headers) == 2 and any(_MEASUREMENT_RE.search(" ".join(r)) for r in sample_rows)):
                tbl: Dict[str, Any] = {"headers": headers, "row_count": row_count}
                if caption:
                    tbl["caption"] = caption
                if sample_rows:
                    tbl["sample_rows"] = sample_rows
                tables.append(tbl)
            continue
        i += 1

    # 2. LaTeX formulas: $$...$$, \begin{equation|align|gather|multline}, and math-like inline $...$
    formulas: List[str] = []
    seen_f: set[str] = set()

    def _add_formula(expr: str) -> None:
        norm = re.sub(r"\s+", " ", expr).strip()
        if len(norm) < 3 or len(norm) > 220 or _SENSITIVE_VALUE_RE.search(norm):
            return
        if norm not in seen_f and len(formulas) < 8:
            seen_f.add(norm)
            formulas.append(norm)

    j = 0
    while j < n and len(formulas) < 8:
        st = lines[j].strip()
        if st.startswith("$$"):
            if len(st) >= 4 and st.endswith("$$"):
                _add_formula(st[2:-2])
                j += 1
            else:
                buf_f = [st[2:]]
                j += 1
                while j < n:
                    nst = lines[j].strip()
                    if nst.endswith("$$"):
                        buf_f.append(nst[:-2])
                        j += 1
                        break
                    buf_f.append(nst)
                    j += 1
                _add_formula(" ".join(buf_f))
            continue
        if _LATEX_ENV_BEGIN_RE.search(st):
            buf_f = [st]
            if _LATEX_ENV_END_RE.search(st):
                j += 1
            else:
                j += 1
                while j < n:
                    buf_f.append(lines[j].strip())
                    if _LATEX_ENV_END_RE.search(lines[j]):
                        j += 1
                        break
                    j += 1
            _add_formula(" ".join(buf_f))
            continue
        # Inline $...$ containing a LaTeX macro (\...) or equation operator (=, ^, _) — skips currency like $100
        if "$" in st and len(st) <= 1024:
            for mm in _INLINE_MATH_RE.finditer(st):
                inner = mm.group(1).strip()
                if any(ch in inner for ch in ("\\", "=", "^", "_")):
                    _add_formula(inner)
        j += 1

    # 3. Physical / engineering measurements with units
    measurements: List[str] = []
    seen_m: set[str] = set()
    no_url = _INLINE_CODE_RE.sub(" ", _URL_STRIP_RE.sub(" ", clean_text))
    for mm in _MEASUREMENT_RE.finditer(no_url):
        val = f"{mm.group(1)} {mm.group(2)}" if mm.group(2) not in ("%", "°C", "℃") else f"{mm.group(1)}{mm.group(2)}"
        if val not in seen_m:
            seen_m.add(val)
            measurements.append(val[:48])
        if len(measurements) >= 16:
            break

    # 4. Figure / chart references (![caption](path) and ![[image.png|caption]])
    figures: List[Dict[str, str]] = []
    seen_fig: set[str] = set()

    def _register_figure(caption_raw: str, raw_href: str) -> None:
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_href):
            return
        href = raw_href.strip().split("#", 1)[0].split("?", 1)[0].strip()
        if not href or "<" in href or ">" in href:
            return
        # Reject ANY URI scheme (case-insensitive javascript:/data:/http:/file:/vbscript:) or Windows drive letter
        if ":" in href or href.startswith(("/", "\\")):
            return
        unquoted = urllib.parse.unquote(href)
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in unquoted) or ":" in unquoted or "<" in unquoted or ">" in unquoted:
            return
        if unquoted.startswith(("/", "\\")):
            return
        # Lexically normalize both raw and URL-unquoted paths to reject encoded '..' traversal
        norm_raw = posixpath.normpath(posixpath.join("" if parent_posix == "." else parent_posix, href.replace("\\", "/")))
        norm = posixpath.normpath(posixpath.join("" if parent_posix == "." else parent_posix, unquoted.replace("\\", "/")))
        for cand in (norm_raw, norm):
            if not cand or cand in (".", "..") or cand.startswith(("../", "/")):
                return
        # Inspect EVERY path segment against hidden dotfiles, _SKIP_DIRS, sensitive names, and secret values
        parts = Path(norm).parts
        if not parts:
            return
        for seg in parts:
            if not seg or seg.startswith(".") or seg.lower() in _SKIP_DIRS or _SENSITIVE_NAME_RE.search(seg):
                return
        if _SENSITIVE_VALUE_RE.search(norm) or _SENSITIVE_VALUE_RE.search(norm_raw):
            return
        if norm in seen_fig or len(figures) >= 8:
            return
        seen_fig.add(norm)
        cap_clean = "".join(ch for ch in str(caption_raw or "") if ord(ch) >= 32 and ord(ch) != 127)
        cap = re.sub(r"\s+", " ", cap_clean).strip()[:120]
        if _SENSITIVE_VALUE_RE.search(cap):
            cap = ""
        entry: Dict[str, str] = {"path": norm[:160]}
        if cap:
            entry["caption"] = cap
        figures.append(entry)

    for fm_img in _MD_IMAGE_RE.finditer(clean_text):
        _register_figure(fm_img.group(1), fm_img.group(2))
    for fw_img in _WIKI_EMBED_IMAGE_RE.finditer(clean_text):
        _register_figure(fw_img.group(2) or "", fw_img.group(1))

    out: Dict[str, Any] = {}
    if tables:
        out["tables"] = tables
    if formulas:
        out["formulas"] = formulas
    if measurements:
        out["measurements"] = measurements
    if figures:
        out["figures"] = figures
    return out


def _fit_metadata_budget(meta: Dict[str, Any], *, budget_bytes: int = 7_000) -> Dict[str, Any]:
    """Strictly guarantee serialized metadata JSON <= budget_bytes (well under MAX_METADATA_BYTES = 8,192 B)."""
    def _size(obj: Mapping[str, Any]) -> int:
        return len(json.dumps(obj, ensure_ascii=False, sort_keys=True).encode("utf-8"))

    if _size(meta) <= budget_bytes:
        return meta
    trimmed = dict(meta)
    # 1. Trim optional secondary payloads in priority order
    if "tables" in trimmed and isinstance(trimmed["tables"], list):
        trimmed["tables"] = [
            {k: v for k, v in t.items() if k != "sample_rows"}
            for t in trimmed["tables"]
            if isinstance(t, Mapping)
        ]
    for drop_key in ("formulas", "measurements", "tables", "figures", "attributes", "wikilinks"):
        if _size(trimmed) <= budget_bytes:
            return trimmed
        trimmed.pop(drop_key, None)
    # 2. Iteratively shrink identifiers and tags if still over budget (e.g. heavy CJK/escaped frontmatter tags)
    for list_key in ("identifiers", "tags"):
        if _size(trimmed) <= budget_bytes:
            return trimmed
        vals = trimmed.get(list_key)
        if isinstance(vals, list):
            kept = list(vals)
            while kept and _size({**trimmed, list_key: kept}) > budget_bytes:
                kept.pop()
            if kept:
                trimmed[list_key] = kept
            else:
                trimmed.pop(list_key, None)
    # 3. Byte-bound heading and source_file as final safety guarantee
    if _size(trimmed) > budget_bytes and isinstance(trimmed.get("heading"), str):
        h = trimmed["heading"]
        while h and _size({**trimmed, "heading": h}) > budget_bytes:
            h = h[: max(0, len(h) // 2)]
        trimmed["heading"] = h
    if _size(trimmed) > budget_bytes and isinstance(trimmed.get("source_file"), str):
        sf = trimmed["source_file"]
        sf_hash = hashlib.sha256(sf.encode("utf-8")).hexdigest()[:12]
        trimmed["source_file"] = f".../{Path(sf).name[-64:]}#{sf_hash}"
        while len(trimmed["source_file"]) > 16 and _size(trimmed) > budget_bytes:
            trimmed["source_file"] = trimmed["source_file"][-len(trimmed["source_file"]) // 2 :]
    return trimmed


def _parse_claude_md_profile(
    rel_str: str,
    title: str,
    body: str,
    *,
    valid_time: Optional[str],
    source_keys: List[str],
    bundle: ParsedWikiBundle,
) -> None:
    """Extract CLAUDE.md / MEMORY.md rules, routing negative constraints into out-of-band working_state."""
    blocked_paths: List[str] = []
    discovered_rules: List[str] = []
    positive_chunks: List[str] = []

    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        bullet = re.sub(r"^(?:[-*+]|\d+\.)\s+", "", line).strip()
        if not bullet:
            continue
        if _NEGATIVE_BULLET_RE.search(bullet):
            if len(blocked_paths) < 12:
                blocked_paths.append(bullet[:180])
        else:
            positive_chunks.append(bullet)
            if len(discovered_rules) < 8:
                discovered_rules.append(bullet[:180])

    for idx, rule in enumerate(positive_chunks):
        text = f"[{title}] {rule}"[:MAX_CHUNK_CHARS]
        bundle.records.append(
            ParsedRecord(
                source_file=rel_str,
                source_keys=source_keys if idx == 0 else [],
                chunk_index=idx,
                content=text,
                memory_kind="decision",
                valid_time=valid_time,
                metadata={"source_file": rel_str, "profile": "claude-md"},
            )
        )

    if blocked_paths or discovered_rules:
        import json as _json

        topic_name = f"imported/{Path(rel_str).stem.lower()}"
        ws_obj: Dict[str, Any] = {
            "current_state": f"Imported {len(positive_chunks)} rules from {rel_str}"[:160],
            "discovered_rules": [],
            "blocked_paths": [],
            "next_actions": ["Run `mories-lite audit` to verify consistency with existing project decisions"],
        }
        # Enforce strict UTF-8 byte budget well under MAX_WORKING_STATE_BYTES (2,048 B)
        budget_bytes = 1_850
        for field_name, items in (("blocked_paths", blocked_paths[:8]), ("discovered_rules", discovered_rules[:6])):
            for entry in items:
                trimmed = entry[:140]
                ws_obj[field_name].append(trimmed)
                encoded = len(_json.dumps(ws_obj, ensure_ascii=False, sort_keys=True).encode("utf-8"))
                if encoded > budget_bytes:
                    ws_obj[field_name].pop()
                    break
        bundle.working_states[topic_name] = {
            "summary_markdown": f"Imported guardrails and rules from {rel_str} (0-LLM deterministic parse).",
            "working_state": ws_obj,
        }


_STRICT_SENSITIVE_ANCESTORS: frozenset[str] = frozenset(
    {".ssh", ".gnupg", ".aws", ".kube", "secrets", "credentials"}
)


def is_safe_wiki_relpath(rel_posix: str, *, profile: str = "obsidian") -> Tuple[bool, str]:
    """Validate a relative POSIX path across local, GitHub, and S3 adapters identically.

    Returns `(True, "ok")` or `(False, reason)` where reason is `"invalid" | "sensitive" | "ext"`.
    """
    raw = str(rel_posix or "").strip()
    if not raw or len(raw) > 1024:
        return False, "invalid"
    if raw.startswith("/") or "\\" in raw or "\x00" in raw:
        return False, "invalid"
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return False, "invalid"
    parts = raw.split("/")
    if any(not seg or seg in (".", "..") for seg in parts):
        return False, "invalid"
    for seg in parts[:-1]:
        low = seg.lower()
        if seg.startswith(".") or low in _SKIP_DIRS or low in _STRICT_SENSITIVE_ANCESTORS or _SENSITIVE_NAME_RE.search(seg):
            return False, "sensitive"
    fname = parts[-1]
    if fname.startswith(".") or _SENSITIVE_NAME_RE.search(fname):
        return False, "sensitive"
    prof = str(profile or "obsidian").strip().lower()
    allowed_exts = (".md", ".markdown", ".txt") if prof == "rd" else (".md", ".markdown")
    low_name = fname.lower()
    if not any(low_name.endswith(ext) for ext in allowed_exts):
        return False, "ext"
    return True, "ok"


def build_scoped_source_file(rel_posix: str, source_id: Optional[str] = None) -> str:
    """Build a viewer-safe `source_file` (<= 200 chars) scoped by `source_id` when syncing multiple wikis."""
    clean_rel = str(rel_posix or "").strip().lstrip("/")
    if not source_id:
        return clean_rel[:200]
    scoped = f"{source_id}/{clean_rel}"
    if len(scoped) <= 200:
        return scoped
    digest = hashlib.sha256(scoped.encode("utf-8")).hexdigest()[:10]
    ext = Path(clean_rel).suffix[:16]
    keep = max(1, 200 - len(source_id) - 1 - 1 - len(digest) - len(ext))
    return f"{source_id}/{clean_rel[:keep]}_{digest}{ext}"[:200]


def parse_wiki_document_text(
    rel_posix: str,
    raw_text: str,
    *,
    profile: str = "obsidian",
    default_kind: str = "fact",
    source_id: Optional[str] = None,
    source_uri: Optional[str] = None,
    bundle: Optional[ParsedWikiBundle] = None,
) -> ParsedWikiBundle:
    """Parse a single Markdown/text wiki document in memory (0-LLM) into `ParsedWikiBundle`.

    Reused identically by local `parse_wiki_source` and remote `local`/`github`/`s3` sync adapters.
    """
    prof = str(profile or "obsidian").strip().lower()
    if prof not in ("obsidian", "llm-wiki", "claude-md", "rd"):
        raise PersonalLiteValidationError(
            f"Unsupported import profile {profile!r}; expected 'obsidian', 'llm-wiki', 'rd', or 'claude-md'"
        )
    out_bundle = bundle if bundle is not None else ParsedWikiBundle(source_root=str(source_id or rel_posix), profile=prof)
    rel = Path(rel_posix)
    scoped_source_file = build_scoped_source_file(rel_posix, source_id=source_id)
    clean_uri = str(source_uri or "").strip()[:300] or None

    fm, body = parse_yaml_frontmatter(raw_text)
    norm_raw = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    if norm_raw.startswith("\ufeff"):
        norm_raw = norm_raw[1:]
    body_start_line = 1
    if fm or (bool(re.match(r"^---[ \t]*\n", norm_raw)) and body != norm_raw):
        prefix_raw = norm_raw[: len(norm_raw) - len(body)]
        body_start_line = prefix_raw.count("\n") + 1
    rel_no_ext = rel.with_suffix("").as_posix().lower()
    stem_low = rel.stem.lower()
    title = str(fm.get("title") or _extract_first_h1(body) or rel.stem).strip()[:160]
    rd_meta = _extract_rd_metadata(rel, title, fm, body)
    valid_time = _normalize_valid_time(fm.get("valid_time") or fm.get("date") or fm.get("updated")) or rd_meta["inferred_date"]
    subject_id = str(fm.get("subject_id") or "").strip() or None
    status_low = str(fm.get("status") or "").strip().lower()
    is_deprecated = status_low in ("deprecated", "superseded", "revoked", "archived")
    sup_refs = _normalize_ref_list(fm.get("supersedes"))
    con_refs = _normalize_ref_list(fm.get("contradicts"))

    source_keys = list(dict.fromkeys([
        k for k in (rel_no_ext, stem_low, str(fm.get("id") or "").strip().lower(), title.lower()) if k
    ]))
    if source_id:
        scoped_no_ext = f"{source_id}/{rel_no_ext}".lower()
        if scoped_no_ext not in source_keys:
            source_keys.insert(0, scoped_no_ext)
    for ident in rd_meta["identifiers"]:
        il = ident.lower()
        if il not in source_keys:
            source_keys.append(il)

    if prof == "claude-md":
        _parse_claude_md_profile(
            scoped_source_file,
            title,
            body,
            valid_time=valid_time,
            source_keys=source_keys,
            bundle=out_bundle,
        )
        if source_id:
            for rec in out_bundle.records:
                if rec.source_file == scoped_source_file:
                    rec.metadata.setdefault("source_id", source_id)
                    rec.metadata.setdefault("source_rel_path", rel_posix[:200])
                    if clean_uri:
                        rec.metadata.setdefault("source_uri", clean_uri)
        return out_bundle

    kind = _infer_memory_kind(rel, fm, default_kind, doc_type=rd_meta["doc_type"])
    wikilinks = rd_meta["wikilinks"]
    tags = rd_meta["tags"]
    # Reserve exact max space for "[title / heading (part NN)] " prefix so content never slices off a table/formula tail
    max_sec_chars = max(1024, MAX_CHUNK_CHARS - (len(title) + 230))
    sections = _split_markdown_sections(
        body,
        default_title=title,
        body_start_line=body_start_line,
        max_chunk_chars=max_sec_chars,
    )
    if not sections:
        return out_bundle

    for idx, (heading, sec_text, line_start, line_end, page_num) in enumerate(sections):
        prefix = f"[{title}]" if heading.lower() == title.lower() else f"[{title} / {heading}]"
        content = f"{prefix} {sec_text}".strip()
        if len(content) > MAX_CHUNK_CHARS:
            content = content[:MAX_CHUNK_CHARS]
        chunk_rd = _extract_chunk_rd_artifacts(sec_text, rel)
        meta: Dict[str, Any] = {
            "source_file": scoped_source_file,
            "heading": heading[:200],
            "line_start": line_start,
            "line_end": line_end,
            "profile": prof,
            "doc_type": rd_meta["doc_type"],
        }
        if source_id:
            meta["source_id"] = source_id
            meta["source_rel_path"] = rel_posix[:200]
        if clean_uri:
            meta["source_uri"] = clean_uri
        if page_num is not None:
            meta["page"] = page_num
        if tags:
            meta["tags"] = tags
        if rd_meta["identifiers"]:
            meta["identifiers"] = rd_meta["identifiers"]
        if rd_meta["attributes"]:
            meta["attributes"] = rd_meta["attributes"]
        if wikilinks:
            meta["wikilinks"] = [str(w)[:128] for w in wikilinks]
        meta.update(chunk_rd)
        meta = _fit_metadata_budget(meta)
        out_bundle.records.append(
            ParsedRecord(
                source_file=scoped_source_file,
                source_keys=source_keys,
                chunk_index=idx,
                content=content,
                memory_kind=kind,
                valid_time=valid_time,
                subject_id=subject_id,
                supersedes_refs=sup_refs if idx == 0 else [],
                contradicts_refs=con_refs if idx == 0 else [],
                related_refs=rd_meta["related_refs"] if idx == 0 else [],
                deprecated=is_deprecated,
                metadata=meta,
            )
        )

    return out_bundle


def parse_wiki_source(
    source_path: str | Path,
    *,
    profile: str = "obsidian",
    default_kind: str = "fact",
    max_files: int = MAX_IMPORT_FILES,
) -> ParsedWikiBundle:
    """Safely scan and parse an Obsidian / LLM-Wiki directory or single Markdown file (0-LLM)."""
    prof = str(profile or "obsidian").strip().lower()
    if prof not in ("obsidian", "llm-wiki", "claude-md", "rd"):
        raise PersonalLiteValidationError(
            f"Unsupported import profile {profile!r}; expected 'obsidian', 'llm-wiki', 'rd', or 'claude-md'"
        )
    p = Path(source_path).expanduser()
    _reject_symlinks_in_path(p, label="import source")
    resolved = p.resolve()
    if not resolved.exists():
        raise PersonalLiteValidationError(f"Import source does not exist: {resolved}")

    bundle = ParsedWikiBundle(source_root=str(resolved), profile=prof)
    file_cap = max(1, min(int(max_files), MAX_IMPORT_FILES))
    total_bytes = 0

    md_files: List[Tuple[Path, Path]] = []
    if resolved.is_file():
        parent_sensitive = (
            resolved.parent.name.lower() in _SKIP_DIRS
            or bool(_SENSITIVE_NAME_RE.search(resolved.parent.name))
            or any(part.lower() in _STRICT_SENSITIVE_ANCESTORS for part in resolved.parent.parts)
        )
        if resolved.name.startswith(".") or _SENSITIVE_NAME_RE.search(resolved.name) or parent_sensitive:
            bundle.files_skipped_sensitive += 1
            return bundle
        allowed_exts = (".md", ".markdown", ".txt") if prof == "rd" else (".md", ".markdown")
        if resolved.suffix.lower() not in allowed_exts:
            raise PersonalLiteValidationError(
                f"Unsupported single-file extension {resolved.suffix!r}; allowed: {allowed_exts}"
            )
        md_files.append((resolved, Path(resolved.name)))
    elif resolved.is_dir():
        for dirpath, dirnames, filenames in os.walk(resolved, topdown=True, followlinks=False):
            dp = Path(dirpath)
            # Prune skipped, hidden, or symlink subdirectories in-place
            kept_dirs: List[str] = []
            for d in sorted(dirnames):
                child = dp / d
                if d in _SKIP_DIRS or d.startswith(".") or _SENSITIVE_NAME_RE.search(d):
                    if _SENSITIVE_NAME_RE.search(d):
                        bundle.files_skipped_sensitive += 1
                    continue
                if child.is_symlink():
                    bundle.files_skipped_symlink += 1
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                fpath = dp / fname
                if fpath.is_symlink():
                    bundle.files_skipped_symlink += 1
                    continue
                if fname.startswith(".") or _SENSITIVE_NAME_RE.search(fname):
                    bundle.files_skipped_sensitive += 1
                    continue
                allowed_exts = (".md", ".markdown", ".txt") if prof == "rd" else (".md", ".markdown")
                if fpath.suffix.lower() not in allowed_exts:
                    continue
                if len(md_files) >= file_cap:
                    break
                md_files.append((fpath, fpath.relative_to(resolved)))
            if len(md_files) >= file_cap:
                break
    else:
        raise PersonalLiteValidationError(f"Import source must be a file or directory: {resolved}")

    for fpath, rel in md_files:
        try:
            fsize = fpath.stat().st_size
        except OSError:
            continue
        if fsize > MAX_IMPORT_FILE_BYTES or (total_bytes + fsize) > MAX_IMPORT_TOTAL_BYTES:
            bundle.files_skipped_oversized += 1
            continue
        raw_text = _safe_read_text_file(fpath, max_bytes=MAX_IMPORT_FILE_BYTES)
        if raw_text is None:
            bundle.files_skipped_oversized += 1
            continue
        total_bytes += fsize
        bundle.files_scanned += 1
        parse_wiki_document_text(
            rel.as_posix(),
            raw_text,
            profile=prof,
            default_kind=default_kind,
            bundle=bundle,
        )

    return bundle
