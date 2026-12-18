"""Dual-Lane Corpus RAG Adapter for Mories Lite (RAM-only BM25 + RRF + optional Cross-Encoder).

Design guarantees:
  1. Zero on-disk plaintext leak: `OkapiBM25Index` lives strictly in RAM and
     supports incremental add/remove/clear (safe under AES-256-GCM crypto mode).
  2. Bilingual tokenization: lowercase alphanumeric tokens + Korean/CJK 2-grams
     with English/Korean stopword filtering.
  3. Hybrid Reciprocal Rank Fusion (RRF): fuses Okapi BM25 + dense cosine vectors;
     gracefully degrades to pure BM25 when dense vectors are absent (`--local-ml off`).
  4. Full-chunk Cross-Encoder reranking (`<= 3200` chars, Top-N up to 20):
     supports loopback `:18421 /score_pairs` (strict loopback-only URL validation,
     forced `no_cache=True` under crypto mode) or an injected local callable
     (e.g. embedded `BAAI/bge-reranker-v2-m3`).
  5. Calibrated optional Cross-Encoder OOD logit gate (`ood_logit_floor`, e.g. `-2.0`)
     for rejecting unanswerable out-of-domain queries cleanly.
"""
from __future__ import annotations

from collections import Counter, OrderedDict
import hashlib
import http.client
import json
import math
import os
import re
import sys
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

# Never import `numpy` at module top level: Windows + Python 3.13 can deadlock inside
# numpy's C-extension / OpenBLAS DLL loader when first imported from a background thread
# (e.g., `asyncio.to_thread` in MCP or `ThreadingHTTPServer` in Web UI).
_NP_IMPORT_FAILED = False


def _get_numpy_if_safe() -> Any:
    """Return `numpy` only if already loaded or safely importable on the main thread."""
    global _NP_IMPORT_FAILED
    existing = sys.modules.get("numpy")
    if existing is not None:
        return existing
    if _NP_IMPORT_FAILED:
        return None
    if threading.current_thread() is not threading.main_thread():
        # Avoid first-time C-extension import on a worker thread (Windows Py3.13 DLL deadlock);
        # callers fall back seamlessly to pure-stdlib cosine scoring.
        return None
    try:
        import numpy as _np  # type: ignore[import-not-found]
        return _np
    except ImportError:
        _NP_IMPORT_FAILED = True
        return None

CORPUS_ADAPTER_VERSION = "1.3.0"
VALID_RETRIEVAL_LANES: frozenset[str] = frozenset({"memory", "corpus", "auto", "ephemeral"})
VALID_CORPUS_RERANK_MODES: frozenset[str] = frozenset({"none", "auto", "cross_encoder"})
DEFAULT_CORPUS_RERANK_TOP_N = 12
MAX_CORPUS_RERANK_TOP_N = 20
MAX_CORPUS_EXPAND_HOPS = 2
DEFAULT_MAX_CHUNK_CHARS = 3200
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
DEFAULT_RERANK_TIMEOUT_SEC = 10.0
MAX_FULL_CORPUS_BM25_CACHE_ENTRIES = 8
MAX_TRIGRAM_SCAN_DOCS = 500
MAX_TRIGRAM_SCAN_SEC = 0.05

_ALNUM_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,255}")
_CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])|([A-Z]+)([A-Z][a-z])")
_HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_ASCII_WORD_RE = re.compile(r"[a-z0-9]{4,64}")
_CJK_RUN_RE = re.compile(r"[\uac00-\ud7a3\u4e00-\u9fff\u3040-\u30ff]+")
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})

_EN_STOPWORDS: frozenset[str] = frozenset({
    "a", "an", "the", "is", "are", "was", "were", "be", "been", "being",
    "in", "on", "at", "to", "for", "of", "with", "by", "from", "as", "into",
    "about", "that", "this", "these", "those", "it", "its", "he", "she",
    "they", "them", "his", "her", "their", "him", "who", "whom", "whose",
    "what", "which", "when", "where", "why", "how", "do", "does", "did",
    "has", "have", "had", "and", "or", "but", "not", "no", "so", "if",
    "then", "than", "out", "up", "down", "over", "under", "can", "could",
    "will", "would", "shall", "should", "may", "might", "must", "very",
})

_KO_STOPWORDS: frozenset[str] = frozenset({
    "은", "는", "이", "가", "을", "를", "의", "에", "에서", "으로", "로",
    "와", "과", "도", "만", "부터", "까지", "보다", "처럼", "같이", "및",
    "또는", "그리고", "하지만", "그러나", "무엇", "어디", "언제", "누구",
    "어떻게", "왜", "인가", "인가요", "있나", "있는", "하는", "되는",
})


def validate_retrieval_lane(lane: Optional[str]) -> str:
    raw = str(lane if lane is not None else "memory").strip().lower() or "memory"
    if raw not in VALID_RETRIEVAL_LANES:
        raise ValueError(f"Invalid retrieval_lane {lane!r}; expected one of {sorted(VALID_RETRIEVAL_LANES)}")
    return raw


def validate_corpus_rerank(mode: Optional[str]) -> str:
    raw = str(mode if mode is not None else "none").strip().lower() or "none"
    if raw not in VALID_CORPUS_RERANK_MODES:
        raise ValueError(f"Invalid rerank {mode!r}; expected one of {sorted(VALID_CORPUS_RERANK_MODES)}")
    return raw


def tokenize_corpus_text(text: str) -> List[str]:
    """Extract lowercase EN/alphanumeric tokens, case-aware code identifier parts, and Korean/CJK 2-grams."""
    raw_s = str(text or "").strip()
    if not raw_s:
        return []
    tokens: List[str] = []
    for raw_tok in _ALNUM_TOKEN_RE.findall(raw_s):
        stripped_raw = raw_tok.strip("._-")
        if not stripped_raw:
            continue
        tok = stripped_raw.lower()
        if len(tok) == 1 and not tok.isdigit():
            continue
        if len(tok) <= 64 and tok not in _EN_STOPWORDS:
            tokens.append(tok)
        # Skip splitting pure hex hashes (e.g. git SHAs / sha256 digests)
        if _HEX_HASH_RE.match(stripped_raw):
            continue
        sub_seen: Set[str] = {tok}
        # 1) Split hyphenated / snake_case / dotted technical IDs (e.g. 'iso-26262', 'v2.84', 'mories_lite_search')
        has_sep = any(sep in stripped_raw for sep in ("-", "_", "."))
        parts = re.split(r"[-_.]+", stripped_raw) if has_sep else [stripped_raw]
        for part in parts:
            if not part:
                continue
            part_low = part.lower()
            if has_sep and (2 <= len(part_low) <= 64 or part_low.isdigit()) and part_low not in _EN_STOPWORDS and part_low not in sub_seen:
                tokens.append(part_low)
                sub_seen.add(part_low)
            # 2) Case-aware camelCase / PascalCase / Acronym splitting (e.g. 'getUserById', 'HTTPServer')
            if len(part) <= 64 and not _HEX_HASH_RE.match(part):
                camel_expanded = _CAMEL_SPLIT_RE.sub(r"\1\3 \2\4", part)
                if " " in camel_expanded:
                    for cp in camel_expanded.split():
                        cp_low = cp.lower()
                        if len(cp_low) >= 2 and cp_low not in _EN_STOPWORDS and cp_low not in sub_seen:
                            tokens.append(cp_low)
                            sub_seen.add(cp_low)
    s_low = raw_s.lower()
    for run in _CJK_RUN_RE.findall(s_low):
        if len(run) == 1:
            if run not in _KO_STOPWORDS:
                tokens.append(run)
            continue
        if run not in _KO_STOPWORDS:
            tokens.append(run)
        # Add character 2-grams so Korean agglutinative morphology matches robustly
        if len(run) >= 2:
            for i in range(len(run) - 1):
                bg = run[i : i + 2]
                if bg not in _KO_STOPWORDS:
                    tokens.append(bg)
    return tokens


def _ascii_trigrams(terms: Iterable[str], *, max_trigrams: int = 128) -> Set[str]:
    out: Set[str] = set()
    for t in terms:
        for w in _ASCII_WORD_RE.findall(str(t or "").lower()):
            if _HEX_HASH_RE.match(w):
                continue
            for i in range(len(w) - 2):
                out.add(w[i : i + 3])
                if len(out) >= max_trigrams:
                    return out
    return out


class OkapiBM25Index:
    """In-memory incremental Okapi BM25 inverted index (k1=1.5, b=0.75).

    Stores only tokenized term frequencies in RAM (zero on-disk plaintext).
    """

    def __init__(self, *, k1: float = 1.5, b: float = 0.75) -> None:
        self.k1 = float(k1)
        self.b = float(b)
        self._doc_tfs: Dict[str, Counter[str]] = {}
        self._doc_lens: Dict[str, int] = {}
        self._postings: Dict[str, Dict[str, int]] = {}
        self._total_len: int = 0

    def __len__(self) -> int:
        return len(self._doc_lens)

    def clear(self) -> None:
        self._doc_tfs.clear()
        self._doc_lens.clear()
        self._postings.clear()
        self._total_len = 0

    def remove(self, item_id: str) -> None:
        old_tf = self._doc_tfs.pop(item_id, None)
        old_len = self._doc_lens.pop(item_id, 0)
        if old_tf is None:
            return
        self._total_len = max(0, self._total_len - old_len)
        for term in old_tf:
            plist = self._postings.get(term)
            if plist is not None:
                plist.pop(item_id, None)
                if not plist:
                    self._postings.pop(term, None)

    def upsert(self, item_id: str, text: str) -> None:
        if item_id in self._doc_tfs:
            self.remove(item_id)
        toks = tokenize_corpus_text(text)
        tf = Counter(toks)
        dlen = len(toks)
        self._doc_tfs[item_id] = tf
        self._doc_lens[item_id] = dlen
        self._total_len += dlen
        for term, cnt in tf.items():
            plist = self._postings.get(term)
            if plist is None:
                plist = {}
                self._postings[term] = plist
            plist[item_id] = cnt

    def search(
        self,
        query: str,
        *,
        allowed_ids: Optional[Set[str]] = None,
        top_k: int = 40,
        fuzzy: bool = False,
    ) -> List[Tuple[str, float]]:
        if not self._doc_lens or top_k <= 0:
            return []
        q_toks = tokenize_corpus_text(query)
        if not q_toks:
            return []
        unique_q = list(dict.fromkeys(q_toks))

        if allowed_ids is not None:
            # Restrict corpus statistics (N, avgdl, df) strictly to allowed_ids so
            # private/hidden items cannot leak via BM25 IDF/DF side-channel.
            n_docs = 0
            total_len = 0
            for doc_id in allowed_ids:
                dl_opt = self._doc_lens.get(doc_id)
                if dl_opt is not None:
                    n_docs += 1
                    total_len += dl_opt
            if n_docs == 0:
                return []
            avgdl = max(1.0, total_len / n_docs)
        else:
            n_docs = len(self._doc_lens)
            avgdl = max(1.0, self._total_len / n_docs)

        k1 = self.k1
        b = self.b

        scores: Dict[str, float] = {}
        for term in unique_q:
            plist = self._postings.get(term)
            if not plist:
                continue
            if allowed_ids is not None:
                filtered_items = [(d, tf) for d, tf in plist.items() if d in allowed_ids]
                df = len(filtered_items)
                if df == 0:
                    continue
            else:
                filtered_items = list(plist.items())
                df = len(filtered_items)
            # Robertson-Sparck Jones IDF with +1 smoothing (strictly positive)
            idf = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
            if idf <= 0.0:
                continue
            for doc_id, tf in filtered_items:
                dl = self._doc_lens[doc_id]
                denom = tf + k1 * (1.0 - b + b * (dl / avgdl))
                scores[doc_id] = scores.get(doc_id, 0.0) + idf * ((tf * (k1 + 1.0)) / denom)

        if scores:
            ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
            return ranked[:top_k]

        if not fuzzy:
            return []

        # Bounded deterministic ASCII 3-gram substring fallback (opt-in or ephemeral lane only; zero Korean/OOD regression)
        q_tri = _ascii_trigrams(unique_q, max_trigrams=128)
        if not q_tri:
            return []
        deadline = time.monotonic() + MAX_TRIGRAM_SCAN_SEC
        # Preserve insertion order (callers insert newest-first) so recency is never discarded by UUID sorting
        if allowed_ids is not None:
            cand_ids = [d for d in self._doc_tfs if d in allowed_ids]
        else:
            cand_ids = list(self._doc_tfs.keys())
        fuzzy_scores: Dict[str, float] = {}
        for doc_id in cand_ids[:MAX_TRIGRAM_SCAN_DOCS]:
            if time.monotonic() > deadline:
                break
            dtf = self._doc_tfs.get(doc_id)
            if not dtf:
                continue
            d_tri = _ascii_trigrams(dtf.keys(), max_trigrams=4096)
            if not d_tri:
                continue
            overlap = len(q_tri & d_tri) / float(len(q_tri))
            if overlap >= 0.35:
                # Strictly bounded below exact BM25 matches (<= 0.25)
                fuzzy_scores[doc_id] = round(0.25 * overlap, 6)
        if not fuzzy_scores:
            return []
        return sorted(fuzzy_scores.items(), key=lambda kv: (-kv[1], kv[0]))[:top_k]


def score_bm25_ephemeral(
    items: Sequence[Mapping[str, Any]],
    query: str,
    *,
    top_k: int = 40,
    id_key: str = "item_id",
    text_key: str = "content",
    text_fn: Optional[Callable[[Mapping[str, Any]], str]] = None,
    fuzzy: bool = False,
) -> List[Tuple[str, float]]:
    idx = OkapiBM25Index()
    for it in items:
        iid = str(it.get(id_key) or "").strip()
        if iid:
            txt = text_fn(it) if text_fn is not None else str(it.get(text_key) or "")
            idx.upsert(iid, txt)
    return idx.search(query, top_k=top_k, fuzzy=fuzzy)


_FULL_CORPUS_BM25_LOCK = threading.Lock()
_FULL_CORPUS_BM25_CACHE: "OrderedDict[Tuple[Any, ...], OkapiBM25Index]" = OrderedDict()


def clear_full_corpus_bm25_cache() -> int:
    """Clear all in-RAM Full-Mode corpus BM25 indices (zero disk state)."""
    with _FULL_CORPUS_BM25_LOCK:
        n = len(_FULL_CORPUS_BM25_CACHE)
        _FULL_CORPUS_BM25_CACHE.clear()
        return n


def _is_crypto_mode_active(bm: Any) -> bool:
    if bool(getattr(bm, "crypto_enabled", False)) or bool(getattr(bm, "_crypto_enabled", False)):
        return True
    for attr in ("crypto_ctx", "_crypto_ctx", "crypto_ledger", "_crypto_ledger"):
        if getattr(bm, attr, None) is not None:
            return True
    for env_key in ("MORIES_CRYPTO_MODE", "MORIES_ENABLE_CRYPTO_ENVELOPE"):
        if os.environ.get(env_key, "").strip().lower() in ("1", "true", "yes"):
            return True
    for dsn_key in ("MORIES_CRYPTO_LEDGER_PG_DSN", "MORIES_CRYPTO_LEDGER_DB"):
        if os.environ.get(dsn_key, "").strip():
            return True
    return False


def _compute_corpus_ram_fingerprint(items: Sequence[Mapping[str, Any]]) -> str:
    """Deterministic length-prefixed in-RAM fingerprint over active visible items (C-level blake2b)."""
    h = hashlib.blake2b(digest_size=16)
    entries: List[Tuple[str, str, str]] = []
    for it in items:
        iid = str(it.get("item_id") or "").strip()
        if not iid:
            continue
        rev = str(it.get("revision") or "")
        txt = str(it.get("content") or "")
        entries.append((iid, rev, txt))
    entries.sort(key=lambda t: t[0])
    for iid, rev, txt in entries:
        for field in (iid, rev, txt):
            b = field.encode("utf-8", errors="replace")
            h.update(f"{len(b)}:".encode("ascii"))
            h.update(b)
    return h.hexdigest()


def _score_bm25_full_corpus_cached(
    items: Sequence[Mapping[str, Any]],
    query: str,
    *,
    scope_key: Tuple[Any, ...],
    top_k: int = 40,
    bypass_reason: Optional[str] = None,
) -> Tuple[List[Tuple[str, float]], bool, Optional[str]]:
    """Score Full-Mode corpus items using a bounded in-RAM LRU BM25 cache.

    Security invariant: strictly RAM-only (0 disk writes) and bypassed whenever
    `bypass_reason` is set (e.g. crypto_mode, as_of_snapshot, recall_fallback).
    """
    if not items:
        return [], False, bypass_reason or "empty"
    if bypass_reason is not None:
        return score_bm25_ephemeral(items, query, top_k=top_k), False, bypass_reason

    fp = _compute_corpus_ram_fingerprint(items)
    cache_key = scope_key + (len(items), fp)
    with _FULL_CORPUS_BM25_LOCK:
        cached_idx = _FULL_CORPUS_BM25_CACHE.get(cache_key)
        if cached_idx is not None:
            _FULL_CORPUS_BM25_CACHE.move_to_end(cache_key)
            return cached_idx.search(query, top_k=top_k), True, None

    idx = OkapiBM25Index()
    for it in items:
        iid = str(it.get("item_id") or "").strip()
        if iid:
            idx.upsert(iid, str(it.get("content") or ""))

    with _FULL_CORPUS_BM25_LOCK:
        # Evict any superseded pre-mutation indices sharing the same (owner, project, namespace) scope
        stale_keys = [k for k in _FULL_CORPUS_BM25_CACHE if k[: len(scope_key)] == scope_key and k != cache_key]
        for sk in stale_keys:
            _FULL_CORPUS_BM25_CACHE.pop(sk, None)
        _FULL_CORPUS_BM25_CACHE[cache_key] = idx
        _FULL_CORPUS_BM25_CACHE.move_to_end(cache_key)
        while len(_FULL_CORPUS_BM25_CACHE) > MAX_FULL_CORPUS_BM25_CACHE_ENTRIES:
            _FULL_CORPUS_BM25_CACHE.popitem(last=False)

    return idx.search(query, top_k=top_k), False, None


def rank_dense_vectors(
    query_vector: Optional[Sequence[float]],
    vectors_by_id: Mapping[str, Sequence[float]],
    *,
    allowed_ids: Optional[Set[str]] = None,
    top_k: int = 40,
) -> List[Tuple[str, float]]:
    if query_vector is None or not vectors_by_id or top_k <= 0:
        return []
    np_mod = _get_numpy_if_safe()
    if np_mod is None:
        # Pure-stdlib cosine fallback when numpy is not installed or unavailable safely on worker thread
        qv_list = [float(x) for x in query_vector]
        if not qv_list or not all(math.isfinite(x) for x in qv_list):
            return []
        q_norm = math.sqrt(sum(x * x for x in qv_list))
        if q_norm <= 1e-12:
            return []
        scored: List[Tuple[str, float]] = []
        for iid, raw_v in vectors_by_id.items():
            if allowed_ids is not None and iid not in allowed_ids:
                continue
            vec = [float(x) for x in raw_v]
            if len(vec) != len(qv_list) or not all(math.isfinite(x) for x in vec):
                continue
            v_norm = math.sqrt(sum(x * x for x in vec))
            if v_norm <= 1e-12:
                continue
            dot = sum(a * b for a, b in zip(qv_list, vec))
            scored.append((iid, dot / (q_norm * v_norm)))
        scored.sort(key=lambda kv: (-kv[1], kv[0]))
        return scored[:top_k]

    qv = np_mod.asarray(query_vector, dtype=np_mod.float32).reshape(-1)
    if qv.size == 0 or not np_mod.all(np_mod.isfinite(qv)):
        return []
    q_norm = float(np_mod.linalg.norm(qv))
    if q_norm <= 1e-12:
        return []
    qv = qv / q_norm

    ids: List[str] = []
    rows: List[Any] = []
    for iid, raw_v in vectors_by_id.items():
        if allowed_ids is not None and iid not in allowed_ids:
            continue
        arr = np_mod.asarray(raw_v, dtype=np_mod.float32).reshape(-1)
        if arr.size != qv.size or not np_mod.all(np_mod.isfinite(arr)):
            continue
        ids.append(iid)
        rows.append(arr)
    if not rows:
        return []
    mat = np_mod.vstack(rows)
    norms = np_mod.linalg.norm(mat, axis=1, keepdims=True)
    valid = norms[:, 0] > 1e-12
    if not np_mod.any(valid):
        return []
    mat = mat[valid] / norms[valid]
    ids = [ids[i] for i, ok in enumerate(valid) if ok]
    sims = mat @ qv
    order = np_mod.argsort(-sims)[:top_k]
    return [(ids[int(i)], float(sims[int(i)])) for i in order]


def fuse_hybrid_rrf(
    bm25_ranked: Sequence[Tuple[str, float]],
    dense_ranked: Sequence[Tuple[str, float]],
    *,
    top_k: int = 20,
    rrf_k: int = 60,
    w_bm25: float = 1.0,
    w_dense: float = 1.0,
) -> List[Dict[str, Any]]:
    """Reciprocal Rank Fusion over BM25 and Dense ranked lists (gracefully handles empty dense or BM25)."""
    if top_k <= 0:
        return []
    rrf_scores: Dict[str, float] = {}
    bm25_info: Dict[str, Tuple[int, float]] = {}
    dense_info: Dict[str, Tuple[int, float]] = {}

    for rank, (iid, sc) in enumerate(bm25_ranked, 1):
        rrf_scores[iid] = rrf_scores.get(iid, 0.0) + w_bm25 / (rrf_k + rank)
        bm25_info[iid] = (rank, float(sc))
    for rank, (iid, sc) in enumerate(dense_ranked, 1):
        rrf_scores[iid] = rrf_scores.get(iid, 0.0) + w_dense / (rrf_k + rank)
        dense_info[iid] = (rank, float(sc))

    ordered = sorted(
        rrf_scores.items(),
        key=lambda kv: (
            -kv[1],
            -(dense_info.get(kv[0], (999999, -999.0))[1]),
            -(bm25_info.get(kv[0], (999999, -999.0))[1]),
            kv[0],
        ),
    )[:top_k]

    out: List[Dict[str, Any]] = []
    for iid, rrf_sc in ordered:
        b_rank, b_sc = bm25_info.get(iid, (None, None))
        d_rank, d_sc = dense_info.get(iid, (None, None))
        out.append(
            {
                "item_id": iid,
                "rrf_score": round(float(rrf_sc), 6),
                "bm25_rank": b_rank,
                "bm25_score": round(float(b_sc), 4) if b_sc is not None else None,
                "dense_rank": d_rank,
                "dense_cosine": round(float(d_sc), 4) if d_sc is not None else None,
            }
        )
    return out


def _is_degraded_ce_backend(backend: Any) -> bool:
    s = str(backend or "").strip().lower()
    if not s:
        return False
    return s.startswith("fallback") or "hdc_0mib" in s or s == "uninitialized"


def _validate_loopback_score_pairs_url(base_url: str) -> Tuple[str, int, str]:
    raw = str(base_url or "").strip()
    if not raw or any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise ValueError("Invalid sidecar URL")
    parsed = urlparse(raw)
    if parsed.scheme != "http" or (parsed.hostname or "").lower() not in _LOOPBACK_HOSTS:
        raise ValueError(f"Corpus Cross-Encoder sidecar URL must be loopback http:// only (got {base_url!r})")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Sidecar URL must not contain credentials, query strings, or fragments")
    port = int(parsed.port) if parsed.port is not None else 80
    if not (1 <= port <= 65535):
        raise ValueError("Invalid sidecar port")
    base_path = (parsed.path or "").rstrip("/")
    for suffix in ("/score_pairs", "/certify_claims", "/certify", "/health"):
        if base_path.endswith(suffix):
            base_path = base_path[: -len(suffix)]
            break
    return parsed.hostname or "127.0.0.1", port, f"{base_path}/score_pairs"


def score_pairs_loopback_sidecar(
    pairs: Sequence[Tuple[str, str]],
    *,
    sidecar_url: str,
    no_cache: bool = True,
    timeout_sec: float = DEFAULT_RERANK_TIMEOUT_SEC,
) -> List[float]:
    if not pairs:
        return []
    host, port, path = _validate_loopback_score_pairs_url(sidecar_url)
    payload = json.dumps(
        {"pairs": [[str(q), str(d)] for q, d in pairs], "no_cache": bool(no_cache)},
        ensure_ascii=False,
    ).encode("utf-8")
    conn = http.client.HTTPConnection(host, port, timeout=max(0.5, float(timeout_sec)))
    try:
        conn.request("POST", path, body=payload, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        body = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            raise RuntimeError("Cross-Encoder sidecar response exceeded safety cap")
        if resp.status != 200:
            raise RuntimeError(f"Cross-Encoder sidecar HTTP {resp.status}")
        data = json.loads(body.decode("utf-8"))
        if not isinstance(data, dict):
            raise RuntimeError("Cross-Encoder sidecar returned non-object JSON")
        if no_cache and data.get("no_cache") is not True:
            raise RuntimeError("Cross-Encoder sidecar did not acknowledge no_cache=true")
        if _is_degraded_ce_backend(data.get("backend")):
            raise RuntimeError(f"Degraded Cross-Encoder backend rejected: {data.get('backend')!r}")
        logits = data.get("logits")
        if not isinstance(logits, list) or len(logits) != len(pairs):
            raise RuntimeError("Cross-Encoder sidecar returned malformed logits")
        out: List[float] = []
        for x in logits:
            val = float(x)
            if not math.isfinite(val):
                raise RuntimeError("Cross-Encoder sidecar returned non-finite logit")
            out.append(val)
        return out
    finally:
        conn.close()


def _truncate_full_chunk(text: str, max_chars: int = DEFAULT_MAX_CHUNK_CHARS) -> str:
    s = str(text or "").strip()
    if len(s) <= max_chars:
        return s
    return s[:max_chars].strip()


def rerank_corpus_with_cross_encoder(
    candidates: Sequence[Dict[str, Any]],
    query: str,
    *,
    top_n: int = DEFAULT_CORPUS_RERANK_TOP_N,
    max_chunk_chars: int = DEFAULT_MAX_CHUNK_CHARS,
    sidecar_url: Optional[str] = None,
    score_pairs_fn: Optional[Callable[[Sequence[Tuple[str, str]]], Sequence[float]]] = None,
    no_cache: bool = True,
    ood_logit_floor: Optional[float] = None,
    timeout_sec: float = DEFAULT_RERANK_TIMEOUT_SEC,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any], bool]:
    """Rerank up to `top_n` full-chunk corpus candidates via Cross-Encoder.

    Returns `(reordered_items, telemetry_meta, ood_abstained)`.
    Fail-safe: on sidecar error, returns original RRF order with `fallback=True` (never crashes).
    """
    t0 = time.perf_counter()
    cands = [dict(c) for c in candidates]
    if not cands:
        return [], {
            "applied": False,
            "fallback": False,
            "reason": "empty_candidates",
            "evaluated_count": 0,
            "no_cache": bool(no_cache),
            "elapsed_ms": 0.0,
        }, False

    eff_n = max(1, min(MAX_CORPUS_RERANK_TOP_N, int(top_n)))
    head = cands[:eff_n]
    tail = cands[eff_n:]
    pairs = [(str(query), _truncate_full_chunk(str(it.get("content") or ""), max_chunk_chars)) for it in head]

    logits: Optional[List[float]] = None
    backend = "none"
    err_reason: Optional[str] = None
    try:
        if score_pairs_fn is not None:
            raw_logits = score_pairs_fn(pairs)
            if raw_logits is None:
                err_reason = "score_pairs_unavailable"
            else:
                logits = [float(x) for x in raw_logits]
                if len(logits) != len(head) or not all(math.isfinite(x) for x in logits):
                    raise RuntimeError("score_pairs_fn returned invalid logits")
                backend = "injected_cross_encoder"
        if logits is None and sidecar_url:
            logits = score_pairs_loopback_sidecar(
                pairs, sidecar_url=sidecar_url, no_cache=no_cache, timeout_sec=timeout_sec
            )
            backend = "loopback_sidecar"
            err_reason = None
        if logits is None and err_reason is None:
            err_reason = "no_cross_encoder_configured"
    except Exception as exc:
        err_reason = f"cross_encoder_error:{type(exc).__name__}"
        logits = None

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    if logits is None:
        return cands, {
            "applied": False,
            "fallback": err_reason != "no_cross_encoder_configured",
            "reason": err_reason or "unavailable",
            "backend": backend,
            "evaluated_count": 0,
            "no_cache": bool(no_cache),
            "elapsed_ms": elapsed_ms,
        }, False

    scored_head: List[Tuple[float, int, Dict[str, Any]]] = []
    for idx, (it, logit) in enumerate(zip(head, logits)):
        it_copy = dict(it)
        it_copy["ce_logit"] = round(float(logit), 4)
        it_copy["score"] = round(float(logit), 4)
        scored_head.append((float(logit), idx, it_copy))
    scored_head.sort(key=lambda t: (-t[0], t[1]))
    top1_logit = scored_head[0][0]

    ood_abstained = False
    if ood_logit_floor is not None:
        floor_val = float(ood_logit_floor)
        if not math.isfinite(floor_val):
            raise ValueError("ood_logit_floor must be finite")
        if top1_logit < floor_val:
            ood_abstained = True

    reordered = [] if ood_abstained else ([t[2] for t in scored_head] + tail)
    meta = {
        "applied": True,
        "fallback": False,
        "backend": backend,
        "evaluated_count": len(head),
        "max_chunk_chars": int(max_chunk_chars),
        "top1_logit": round(top1_logit, 4),
        "ood_logit_floor": float(ood_logit_floor) if ood_logit_floor is not None else None,
        "ood_abstained": ood_abstained,
        "no_cache": bool(no_cache),
        "elapsed_ms": elapsed_ms,
    }
    return reordered, meta, ood_abstained


def detect_corpus_auto_lane(
    items: Sequence[Mapping[str, Any]],
    *,
    long_word_threshold: int = 80,
) -> Tuple[str, Dict[str, Any]]:
    """Deterministic auto-routing between `memory` (short facts/decisions) and `corpus` (long R&D passages)."""
    if not items:
        return "memory", {"reason": "empty_scope", "median_words": 0, "corpus_tagged_ratio": 0.0}
    sample = items[:200]
    word_counts = sorted(len(str(it.get("content") or "").split()) for it in sample)
    char_counts = sorted(len(str(it.get("content") or "")) for it in sample)
    median_words = word_counts[len(word_counts) // 2]
    median_chars = char_counts[len(char_counts) // 2]
    corpus_doc_types = {"document", "paper", "patent", "report", "wiki", "ontology", "simulation", "tool_spec"}
    tagged = 0
    for it in sample:
        md = it.get("metadata")
        if isinstance(md, Mapping) and str(md.get("doc_type") or "").strip().lower() in corpus_doc_types:
            tagged += 1
    tagged_ratio = tagged / len(sample)
    if median_words >= long_word_threshold or median_chars >= 500 or tagged_ratio >= 0.30:
        return "corpus", {
            "reason": "long_passage_or_doc_type_corpus",
            "median_words": median_words,
            "median_chars": median_chars,
            "corpus_tagged_ratio": round(tagged_ratio, 3),
        }
    return "memory", {
        "reason": "short_fact_memory_scope",
        "median_words": median_words,
        "median_chars": median_chars,
        "corpus_tagged_ratio": round(tagged_ratio, 3),
    }


_TECH_ID_RE = re.compile(r"\b(?:[A-Z]{2,}[0-9][A-Za-z0-9._-]*|[A-Za-z]+-[0-9][A-Za-z0-9._-]*|[A-Z][a-z]*[0-9]+[A-Za-z0-9]*)\b")
_PROPER_NOUN_RE = re.compile(r"\b[A-Z][a-z]{2,}(?:\s+[A-Z][a-z]{2,}){0,2}\b")
_SECTION_HEADING_RE = re.compile(
    r"(?m)^(?:#{1,4}\s+.+|(?:ACT|SCENE|CHAPTER|SECTION|PART)\s+[A-Z0-9IVXLCM.-]+.*|(?:INT|EXT)\.\s+[A-Z0-9 .,'-]{3,80}|(?:ABSTRACT|INTRODUCTION|METHODS|RESULTS|DISCUSSION|CONCLUSION|CLAIMS|BACKGROUND)\b.*)$"
)
_GENERIC_PROPER_SKIP: frozenset[str] = frozenset({
    "The", "This", "That", "These", "Those", "There", "Here", "When", "Where",
    "What", "Which", "Who", "Whom", "Whose", "Why", "How", "And", "But", "For",
    "Not", "With", "From", "Into", "Over", "Under", "After", "Before", "While",
    "Then", "Than", "Now", "Just", "Only", "Also", "Even", "Still", "Well",
    "Yes", "No", "Hey", "Oh", "Ah", "Sir", "Madam", "Act", "Scene", "Enter",
    "Exit", "Exeunt", "Cut", "Fade", "Int", "Ext", "Day", "Night", "Cont",
    "Section", "Chapter", "Figure", "Table", "Doc", "Type", "Chunk", "Entities",
})


def extract_salient_entities(text: str, *, max_entities: int = 8) -> List[str]:
    """Deterministic zero-LLM extractor for technical IDs, proper nouns, and Korean domain terms."""
    s = str(text or "")
    if not s.strip() or max_entities <= 0:
        return []
    counts: Counter[str] = Counter()
    # 1. Technical IDs, formulas, patent/standard codes (highest priority weight=3)
    for m in _TECH_ID_RE.findall(s):
        tok = m.strip("._-")
        if len(tok) >= 2:
            counts[tok] += 3
    # 2. Capitalized proper nouns / character & compound names (weight=2)
    for m in _PROPER_NOUN_RE.findall(s):
        clean = " ".join(m.split())
        first_word = clean.split()[0]
        if first_word in _GENERIC_PROPER_SKIP and len(clean.split()) == 1:
            continue
        if clean not in _GENERIC_PROPER_SKIP and len(clean) >= 3:
            counts[clean] += 2
    # 3. Korean technical/entity nouns >=2 chars (weight=1)
    for run in _CJK_RUN_RE.findall(s):
        if len(run) >= 2 and run not in _KO_STOPWORDS:
            counts[run] += 1
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], -len(kv[0]), kv[0]))
    return [k for k, _ in ranked[:max_entities]]


def _extract_extractive_overview(
    cleaned_text: str,
    *,
    title: str,
    doc_type: str,
    sections: Sequence[str],
    top_entities: Sequence[str],
    max_chars: int = 1600,
) -> str:
    """Build a strictly extractive document skeleton purely from `cleaned_text` (zero external summary)."""
    sents = [s.strip() for s in re.split(r"(?<=[.!?])\s+", cleaned_text) if 35 <= len(s.strip()) <= 320]
    ent_low = {e.lower() for e in top_entities[:15]}
    chosen: List[str] = []
    if sents:
        chosen.append(sents[0])
        if len(sents) > 2:
            scored_mid: List[Tuple[int, int, str]] = []
            for idx, sent in enumerate(sents[1:-1], 1):
                low = sent.lower()
                hits = sum(1 for e in ent_low if e in low)
                if hits > 0:
                    scored_mid.append((hits, -idx, sent))
            scored_mid.sort(reverse=True)
            for _, _, sent in scored_mid[:4]:
                if sent not in chosen:
                    chosen.append(sent)
        if len(sents) > 1 and sents[-1] not in chosen:
            chosen.append(sents[-1])

    sec_str = ", ".join(sections[:8]) if sections else "body"
    ent_str = ", ".join(top_entities[:18]) if top_entities else "none"
    header = (
        f"[Doc:{title} | Type:{doc_type} | Overview | Sections:{sec_str} | "
        f"KeyEntities:{ent_str}] "
    )
    body = " ".join(chosen)
    out = (header + body).strip()
    return out[:max_chars].strip()


def build_contextual_document_chunks(
    text: str,
    *,
    doc_id: str,
    title: str,
    doc_type: str = "document",
    chunk_words: int = 250,
    overlap_words: int = 50,
    include_overview: bool = True,
) -> List[Dict[str, Any]]:
    """Contextual + Hierarchical zero-LLM document chunker for papers, patents, wikis, simulations.

    Each chunk gets a compact contextual header (`Doc`, `Type`, `Section`, `Chunk`, `Entities`)
    and structured metadata (`doc_id`, `chunk_idx`, `entities`, `section`) for 1-2 hop expansion.
    """
    raw = str(text or "")
    if not raw.strip():
        return []
    clean_doc_id = str(doc_id or "").strip() or hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    clean_title = " ".join(str(title or clean_doc_id).split())[:140]
    clean_type = str(doc_type or "document").strip().lower() or "document"
    c_words = max(40, min(1000, int(chunk_words)))
    ov_words = max(0, min(c_words - 10, int(overlap_words)))
    stride = max(1, c_words - ov_words)

    # Track coarse section headings before collapsing whitespace
    raw_no_html = re.sub(r"<[^>]+>", "\n", raw)
    heading_positions: List[Tuple[int, str]] = []
    seen_sections: List[str] = []
    for m in _SECTION_HEADING_RE.finditer(raw_no_html):
        h_clean = " ".join(m.group(0).strip().lstrip("#").split())[:64]
        if h_clean:
            heading_positions.append((m.start(), h_clean))
            if h_clean not in seen_sections:
                seen_sections.append(h_clean)

    # Map word index to active section using cumulative char offsets
    words_with_pos: List[Tuple[int, str]] = [(m.start(), m.group(0)) for m in re.finditer(r"\S+", raw_no_html)]
    if not words_with_pos:
        return []
    words = [w for _, w in words_with_pos]

    raw_chunks: List[Tuple[int, str, str]] = []
    h_cursor = 0
    cur_section = "intro"
    for start in range(0, len(words), stride):
        char_pos = words_with_pos[start][0]
        while h_cursor < len(heading_positions) and heading_positions[h_cursor][0] <= char_pos:
            cur_section = heading_positions[h_cursor][1]
            h_cursor += 1
        seg = " ".join(words[start : start + c_words]).strip()
        if seg:
            raw_chunks.append((len(raw_chunks), cur_section, seg))
        if start + c_words >= len(words):
            break

    total_chunks = len(raw_chunks)
    chunk_entities_list: List[List[str]] = [extract_salient_entities(seg, max_entities=8) for _, _, seg in raw_chunks]

    # Compute document-level entity frequency to pick distinctive doc-wide entities
    ent_df: Counter[str] = Counter()
    for ents in chunk_entities_list:
        for e in set(ents):
            ent_df[e] += 1
    top_doc_entities = [e for e, _ in ent_df.most_common(20)]

    records: List[Dict[str, Any]] = []
    for (c_idx, sec_name, seg), c_ents in zip(raw_chunks, chunk_entities_list):
        ent_hdr = ", ".join(c_ents[:6]) if c_ents else ""
        header = (
            f"[Doc:{clean_title} | Type:{clean_type} | Section:{sec_name} | "
            f"Chunk:{c_idx + 1}/{total_chunks}"
            + (f" | Entities:{ent_hdr}" if ent_hdr else "")
            + "] "
        )
        records.append(
            {
                "content": header + seg,
                "memory_kind": "fact",
                "metadata": {
                    "doc_id": clean_doc_id,
                    "doc_title": clean_title,
                    "doc_type": clean_type,
                    "section": sec_name,
                    "chunk_idx": c_idx,
                    "total_chunks": total_chunks,
                    "entities": c_ents[:8],
                    "is_overview": False,
                },
            }
        )

    if include_overview and total_chunks > 1:
        cleaned_full = " ".join(words)
        overview_text = _extract_extractive_overview(
            cleaned_full,
            title=clean_title,
            doc_type=clean_type,
            sections=seen_sections,
            top_entities=top_doc_entities,
        )
        records.append(
            {
                "content": overview_text,
                "memory_kind": "synthesis",
                "metadata": {
                    "doc_id": clean_doc_id,
                    "doc_title": clean_title,
                    "doc_type": clean_type,
                    "section": "overview",
                    "chunk_idx": -1,
                    "total_chunks": total_chunks,
                    "entities": top_doc_entities[:12],
                    "is_overview": True,
                },
            }
        )
    return records


def expand_corpus_candidates(
    seed_candidates: Sequence[Dict[str, Any]],
    items_by_id: Mapping[str, Mapping[str, Any]],
    *,
    query: str,
    expand_hops: int = 1,
    max_extra: int = 8,
    max_seeds: int = 3,
    hub_df_ratio: float = 0.15,
    excluded_ids: Optional[Set[str]] = None,
    allow_unbounded_hops: bool = False,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Bounded 1-2 hop structural (chunk±1, overview) + anti-hub high-IDF entity expansion.

    Operates strictly over `items_by_id` (already visibility-filtered) so hidden/private items
    can never leak. Caps hub entities (`df > max(3, int(N * hub_df_ratio))`) to prevent fan-out noise.
    """
    hops = int(expand_hops)
    if hops <= 0 or not seed_candidates or not items_by_id or max_extra <= 0:
        return list(seed_candidates), {
            "expand_hops": max(0, hops),
            "expanded_count": 0,
            "neighbor_added": 0,
            "overview_added": 0,
            "entity_added": 0,
        }
    if not allow_unbounded_hops:
        hops = min(MAX_CORPUS_EXPAND_HOPS, hops)

    excl = set(excluded_ids or ())
    present_ids: Set[str] = {str(it.get("item_id") or "") for it in seed_candidates}
    n_visible = len(items_by_id)
    q_toks = set(tokenize_corpus_text(query))

    # Build lightweight per-call lookup tables strictly over visible items_by_id
    by_doc_chunk: Dict[Tuple[str, int], str] = {}
    ent_to_ids: Dict[str, Set[str]] = {}
    id_to_ents: Dict[str, List[str]] = {}
    for iid, row in items_by_id.items():
        if iid in excl:
            continue
        md = row.get("metadata") if isinstance(row.get("metadata"), Mapping) else {}
        d_id = str(md.get("doc_id") or "").strip()
        c_idx = md.get("chunk_idx")
        if d_id and isinstance(c_idx, int) and not isinstance(c_idx, bool):
            by_doc_chunk[(d_id, c_idx)] = iid
        raw_ents = md.get("entities")
        if isinstance(raw_ents, list) and raw_ents:
            ents = [str(e).strip().lower() for e in raw_ents if str(e).strip()]
        else:
            ents = [e.lower() for e in extract_salient_entities(str(row.get("content") or ""), max_entities=6)]
        id_to_ents[iid] = ents
        for e in set(ents):
            ent_to_ids.setdefault(e, set()).add(iid)

    # Anti-hub ceiling: block generic high-degree entities unless allow_unbounded_hops testing hub explosion
    max_df = max(3, int(n_visible * hub_df_ratio)) if not allow_unbounded_hops else n_visible
    valid_ent_idf: Dict[str, float] = {}
    for e, ids in ent_to_ids.items():
        df = len(ids)
        if 2 <= df <= max_df:
            valid_ent_idf[e] = math.log(1.0 + (n_visible - df + 0.5) / (df + 0.5))

    extra_items: List[Dict[str, Any]] = []
    neighbor_added = 0
    overview_added = 0
    entity_added = 0

    def _try_add(target_id: str, hop_num: int, via: str, score_hint: float) -> bool:
        if not target_id or target_id in present_ids or target_id in excl or target_id not in items_by_id:
            return False
        if len(extra_items) >= max_extra:
            return False
        present_ids.add(target_id)
        item_copy = dict(items_by_id[target_id])
        item_copy["score"] = round(float(score_hint), 6)
        item_copy["corpus_expanded_hop"] = hop_num
        item_copy["corpus_expand_via"] = via
        extra_items.append(item_copy)
        return True

    seeds = list(seed_candidates[: max(1, int(max_seeds))])
    # Hop 1a: Structural adjacency (chunk_idx ± 1) + document overview (-1)
    for seed in seeds:
        md = seed.get("metadata") if isinstance(seed.get("metadata"), Mapping) else {}
        d_id = str(md.get("doc_id") or "").strip()
        c_idx = md.get("chunk_idx")
        base_sc = float(seed.get("score") or 0.0) * 0.85
        if d_id and isinstance(c_idx, int) and not isinstance(c_idx, bool):
            for delta in (-1, 1):
                nb_id = by_doc_chunk.get((d_id, c_idx + delta))
                if nb_id and _try_add(nb_id, 1, "neighbor", base_sc):
                    neighbor_added += 1
            ov_id = by_doc_chunk.get((d_id, -1))
            if ov_id and _try_add(ov_id, 1, "overview", base_sc * 0.95):
                overview_added += 1

    # Hop 1b..K: High-IDF entity hops
    frontier_ids = [str(s.get("item_id") or "") for s in seeds if s.get("item_id")]
    for hop_num in range(1, hops + 1):
        if len(extra_items) >= max_extra or not frontier_ids:
            break
        peer_scores: Dict[str, float] = {}
        for fid in frontier_ids:
            for e in set(id_to_ents.get(fid, ())):
                idf = valid_ent_idf.get(e)
                if idf is None:
                    continue
                for peer_id in ent_to_ids.get(e, ()):
                    if peer_id in present_ids or peer_id in excl:
                        continue
                    peer_scores[peer_id] = peer_scores.get(peer_id, 0.0) + idf
        if not peer_scores:
            break
        # Boost peers that also share query tokens
        scored_peers: List[Tuple[float, str]] = []
        for pid, ent_sc in peer_scores.items():
            p_toks = set(tokenize_corpus_text(str(items_by_id[pid].get("content") or "")))
            q_ov = len(q_toks & p_toks) / max(1, len(q_toks))
            scored_peers.append((ent_sc * (1.0 + 2.0 * q_ov), pid))
        scored_peers.sort(key=lambda x: (-x[0], x[1]))

        next_frontier: List[str] = []
        hop_budget = max(2, (max_extra - len(extra_items)) // max(1, hops - hop_num + 1))
        for p_sc, pid in scored_peers[:hop_budget]:
            if _try_add(pid, hop_num, "entity", p_sc * 0.001):
                entity_added += 1
                next_frontier.append(pid)
        frontier_ids = next_frontier[:3]

    return list(seed_candidates) + extra_items, {
        "expand_hops": hops,
        "expanded_count": len(extra_items),
        "neighbor_added": neighbor_added,
        "overview_added": overview_added,
        "entity_added": entity_added,
        "anti_hub_max_df": max_df,
    }


def _parse_iso_dt_utc(raw: Optional[str]) -> Optional[str]:
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
        return None
    from datetime import datetime, timezone

    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _row_visible_at_as_of(row: Mapping[str, Any], as_of_iso: Optional[str]) -> bool:
    if row.get("state") != "active" or row.get("deleted_at") is not None:
        return False
    if row.get("withdrawn") is True or row.get("superseded_by"):
        return False
    if str(row.get("content_retention") or "").strip().lower() == "purged":
        return False
    if as_of_iso is None:
        return True
    for k_start in ("tx_from", "valid_from", "created_at"):
        v = row.get(k_start)
        if isinstance(v, str) and v.strip():
            try:
                v_iso = _parse_iso_dt_utc(v)
                if v_iso is not None and v_iso > as_of_iso:
                    return False
            except ValueError:
                pass
    for k_end in ("tx_to", "valid_to"):
        v = row.get(k_end)
        if isinstance(v, str) and v.strip():
            try:
                v_iso = _parse_iso_dt_utc(v)
                if v_iso is not None and v_iso <= as_of_iso:
                    return False
            except ValueError:
                pass
    return True
