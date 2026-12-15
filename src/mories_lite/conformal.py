"""Self-contained Split-Conformal NLI Grounding Verifier for Mories Lite.

Implements distribution-free finite-sample Split-Conformal Prediction
(Vovk et al., 2005; Angelopoulos & Bates, 2023) over a Cross-Encoder entailment
scorer (`BAAI/bge-reranker-v2-m3` by default):

  1. Given `n` calibration non-entailed (negative/hallucinated) pairs with raw
     scores `s_1, ..., s_n`, the split-conformal quantile at risk level `alpha` is:
       k = ceil((n + 1) * (1 - alpha))
       q_hat = k-th order statistic of sorted calibration negative scores
     Under exchangeability, for any new unsupported/hallucinated claim:
       P(score(new_negative) > q_hat) <= alpha
  2. A claim is emitted as `certified=True` ONLY if EVERY atomic sentence in the
     claim exceeds `q_hat` against its cited active evidence; otherwise the verifier
     fails closed (`certified=False`, abstain).
  3. Strictly stateless (`no_cache=True` semantics): zero plaintext retained in RAM.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import stat
import tempfile
import threading
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

DEFAULT_CONFORMAL_MODEL = "BAAI/bge-reranker-v2-m3"
CALIBRATION_SCHEMA_VERSION = "mories.lite.calibration.v1"
MAX_CALIBRATION_FILE_BYTES = 1024 * 1024
_OS_SYSTEM_ROOT_SYMLINKS: frozenset[str] = frozenset({"/var", "/tmp", "/etc"})
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?。！？])\s+")


def _validate_calibration_path(path: str | Path) -> Path:
    p = Path(path).expanduser()
    if ".." in p.parts:
        raise ValueError(f"Path traversal '..' is forbidden in calibration path: {p}")
    if p.is_symlink():
        raise ValueError(f"Symlink calibration path is forbidden: {p}")
    for anc in p.parents:
        if str(anc) in _OS_SYSTEM_ROOT_SYMLINKS:
            continue
        if anc.is_symlink():
            raise ValueError(f"Symlink parent directory is forbidden in calibration path: {anc}")
    return p


def save_calibration_file(
    path: str | Path,
    *,
    model_name: str,
    thresholds: Mapping[float, float],
    pair_order: str = "auto",
    n_cal_negatives: Optional[int] = None,
) -> Dict[str, Any]:
    """Persist Split-Conformal thresholds atomically to JSON (`mories.lite.calibration.v1`)."""
    target = _validate_calibration_path(path)
    clean_thresholds: Dict[str, float] = {}
    uncalibrated_alphas: List[float] = []
    for k, v in thresholds.items():
        kf, vf = float(k), float(v)
        if not (0.0 < kf <= 0.5) or math.isnan(vf):
            raise ValueError(f"Invalid calibration entry alpha={k!r}, q_hat={v!r}")
        if math.isinf(vf):
            # Finite-sample guarantee requires n >= ceil(1/alpha) - 1; keep uncalibrated fail-closed.
            uncalibrated_alphas.append(kf)
            continue
        clean_thresholds[f"{kf:g}"] = vf
    if not clean_thresholds:
        raise ValueError(
            "Cannot save calibration: no finite thresholds (need at least ceil(1/alpha) - 1 negative calibration pairs)"
        )
    payload: Dict[str, Any] = {
        "schema_version": CALIBRATION_SCHEMA_VERSION,
        "calibrated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "model_name": str(model_name or DEFAULT_CONFORMAL_MODEL).strip(),
        "pair_order": str(pair_order or "auto").strip().lower(),
        "n_cal_negatives": int(n_cal_negatives) if n_cal_negatives is not None else None,
        "thresholds": clean_thresholds,
        "uncalibrated_alphas": sorted(uncalibrated_alphas),
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".cal_", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2, sort_keys=True)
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
    return payload


def load_calibration_file(path: str | Path) -> Dict[str, Any]:
    """Load and validate a Split-Conformal calibration JSON file Fail-Closed."""
    target = _validate_calibration_path(path)
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(target), open_flags)
    except FileNotFoundError:
        raise FileNotFoundError(f"Calibration file not found: {target}") from None
    except OSError as exc:
        raise ValueError(f"Refusing to open calibration file {target}: {exc}") from exc
    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Calibration path must be a regular file: {target}")
        if st.st_size > MAX_CALIBRATION_FILE_BYTES:
            raise ValueError(
                f"Calibration file exceeds {MAX_CALIBRATION_FILE_BYTES} bytes: {target}"
            )
        fd_owned = False
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
    if not isinstance(raw, Mapping) or raw.get("schema_version") != CALIBRATION_SCHEMA_VERSION:
        raise ValueError(f"Unsupported calibration schema in {target}")
    raw_th = raw.get("thresholds")
    if not isinstance(raw_th, Mapping) or not raw_th:
        raise ValueError(f"Calibration file {target} contains no valid thresholds")
    parsed: Dict[float, float] = {}
    for k, v in raw_th.items():
        kf, vf = float(k), float(v)
        if not (0.0 < kf <= 0.5) or not math.isfinite(vf):
            raise ValueError(f"Invalid threshold entry in {target}: {k!r}={v!r}")
        parsed[kf] = vf
    pair_order_val = str(raw.get("pair_order") or "auto").strip().lower()
    if pair_order_val not in ("auto", "premise_hypothesis", "query_passage"):
        raise ValueError(
            f"Unsupported pair_order {pair_order_val!r} in {target}; "
            "expected 'auto', 'premise_hypothesis', or 'query_passage'"
        )
    return {
        "schema_version": CALIBRATION_SCHEMA_VERSION,
        "calibrated_at": str(raw.get("calibrated_at") or ""),
        "model_name": str(raw.get("model_name") or DEFAULT_CONFORMAL_MODEL),
        "pair_order": pair_order_val,
        "n_cal_negatives": raw.get("n_cal_negatives"),
        "thresholds": parsed,
    }


def split_conformal_quantile(negative_scores: Sequence[float], alpha: float = 0.01) -> float:
    """Compute finite-sample split-conformal threshold q_hat bounding P(FP) <= alpha."""
    if not (0.0 < float(alpha) <= 0.5):
        raise ValueError("alpha must be in (0.0, 0.5]")
    vals = sorted(float(x) for x in negative_scores if math.isfinite(float(x)))
    n = len(vals)
    if n < 10:
        raise ValueError(f"Need at least 10 calibration negative scores, got {n}")
    rank = int(math.ceil((n + 1) * (1.0 - float(alpha))))
    if rank > n:
        return float("inf")
    idx = max(0, min(n - 1, rank - 1))
    return float(vals[idx])


def _split_atomic_clauses(text: str) -> List[str]:
    clean = str(text or "").strip()
    if not clean:
        return []
    parts = [p.strip() for p in _SENTENCE_SPLIT_RE.split(clean) if p.strip()]
    return parts or [clean]


def _resolve_device(preferred: str = "auto") -> str:
    pref = str(preferred or "auto").strip().lower()
    if pref in ("cpu", "cuda", "mps"):
        return pref
    try:
        import torch  # type: ignore[import-not-found]

        if torch.cuda.is_available():
            return "cuda"
        if getattr(torch.backends, "mps", None) is not None and torch.backends.mps.is_available():
            return "mps"
    except Exception:
        pass
    return "cpu"


class SplitConformalVerifier:
    """Stateless Cross-Encoder + Split-Conformal grounding gate (`alpha`-bounded FP)."""

    def __init__(
        self,
        *,
        model_name: str = DEFAULT_CONFORMAL_MODEL,
        model_path: Optional[str | Path] = None,
        device: str = "auto",
        local_files_only: bool = True,
        max_length: int = 512,
        batch_size: int = 32,
        thresholds: Optional[Mapping[float, float]] = None,
        scorer_fn: Optional[Callable[[Sequence[Tuple[str, str]]], Sequence[float]]] = None,
        pair_order: str = "auto",
    ) -> None:
        self.model_name = str(model_name or DEFAULT_CONFORMAL_MODEL).strip()
        self.model_path = str(model_path) if model_path is not None else self.model_name
        self.device = _resolve_device(device)
        self.local_files_only = bool(local_files_only)
        self.max_length = max(64, min(2048, int(max_length)))
        self.batch_size = max(1, min(128, int(batch_size)))
        po = str(pair_order or "auto").strip().lower()
        if po not in ("auto", "premise_hypothesis", "query_passage"):
            raise ValueError(f"Invalid pair_order {pair_order!r}; expected auto|premise_hypothesis|query_passage")
        self.pair_order = po
        self._thresholds: Dict[float, float] = {float(k): float(v) for k, v in (thresholds or {}).items()}
        self._scorer_fn = scorer_fn
        self._lock = threading.Lock()
        self._tokenizer: Any = None
        self._model: Any = None
        self._load_failed = False

    def uses_premise_hypothesis_order(self) -> bool:
        """Return True when pairs must be ordered `(premise=evidence, hypothesis=claim)` (3-class NLI)."""
        if self.pair_order == "premise_hypothesis":
            return True
        if self.pair_order == "query_passage":
            return False
        if self._model is not None:
            num_labels = getattr(getattr(self._model, "config", None), "num_labels", 1)
            if isinstance(num_labels, int) and num_labels >= 2:
                return True
        low = self.model_name.lower()
        return any(tok in low for tok in ("mnli", "nli", "fever", "anli"))

    def set_threshold(self, alpha: float, q_hat: float) -> None:
        self._thresholds[float(alpha)] = float(q_hat)

    def calibrate_from_scores(
        self,
        negative_scores: Sequence[float],
        alphas: Sequence[float] = (0.01, 0.05),
    ) -> Dict[float, float]:
        out: Dict[float, float] = {}
        for a in alphas:
            q_hat = split_conformal_quantile(negative_scores, alpha=float(a))
            self._thresholds[float(a)] = q_hat
            out[float(a)] = q_hat
        return out

    def calibrate_from_pairs(
        self,
        negative_pairs: Sequence[Tuple[str, str]],
        alphas: Sequence[float] = (0.01, 0.05),
    ) -> Dict[float, float]:
        scores = self.score_pairs(negative_pairs)
        self._last_n_cal = len(scores)
        return self.calibrate_from_scores(scores, alphas=alphas)

    def save_calibration(self, path: str | Path) -> Dict[str, Any]:
        return save_calibration_file(
            path,
            model_name=self.model_name,
            thresholds=self._thresholds,
            pair_order=self.pair_order,
            n_cal_negatives=getattr(self, "_last_n_cal", None),
        )

    def load_calibration(self, path: str | Path) -> Dict[float, float]:
        data = load_calibration_file(path)
        cal_model = str(data.get("model_name") or "").strip()
        if cal_model and self.model_name and cal_model != self.model_name:
            raise ValueError(
                f"Calibration model mismatch: file calibrated for {cal_model!r}, verifier uses {self.model_name!r}"
            )
        cal_order = str(data.get("pair_order") or "").strip()
        if cal_order in ("auto", "premise_hypothesis", "query_passage"):
            self.pair_order = cal_order
        self._thresholds = dict(data["thresholds"])
        return dict(self._thresholds)

    def _ensure_loaded_locked(self) -> bool:
        if self._scorer_fn is not None:
            return True
        if self._model is not None and self._tokenizer is not None:
            return True
        if self._load_failed:
            return False
        try:
            import torch  # type: ignore[import-not-found]
            from transformers import AutoModelForSequenceClassification, AutoTokenizer  # type: ignore[import-not-found]

            allow_pickle = os.environ.get("MORIES_LITE_ALLOW_PICKLE_WEIGHTS", "0").strip().lower() in ("1", "true", "yes")
            tok = AutoTokenizer.from_pretrained(self.model_path, local_files_only=self.local_files_only)
            mdl = AutoModelForSequenceClassification.from_pretrained(
                self.model_path, local_files_only=self.local_files_only, use_safetensors=(not allow_pickle)
            )
            mdl.eval()
            mdl.to(self.device)
            self._tokenizer = tok
            self._model = mdl
            return True
        except Exception:
            self._load_failed = True
            return False

    def score_pairs(self, pairs: Sequence[Tuple[str, str]]) -> List[float]:
        if not pairs:
            return []
        if self._scorer_fn is not None:
            return [float(x) for x in self._scorer_fn(pairs)]
        with self._lock:
            if not self._ensure_loaded_locked():
                raise RuntimeError(f"Conformal verifier model unavailable locally: {self.model_name}")
            import torch  # type: ignore[import-not-found]

            out: List[float] = []
            with torch.no_grad():
                for start in range(0, len(pairs), self.batch_size):
                    chunk = pairs[start : start + self.batch_size]
                    left = [str(a) for a, _ in chunk]
                    right = [str(b) for _, b in chunk]
                    enc = self._tokenizer(
                        left,
                        right,
                        padding=True,
                        truncation=True,
                        max_length=self.max_length,
                        return_tensors="pt",
                    )
                    enc = {k: v.to(self.device) for k, v in enc.items()}
                    raw_logits = self._model(**enc).logits
                    if raw_logits.ndim == 2 and raw_logits.shape[-1] == 1:
                        scores = raw_logits.view(-1)
                    elif raw_logits.ndim == 2 and raw_logits.shape[-1] >= 2:
                        # Support 3-class NLI models (e.g. DeBERTa-v3 MNLI/FEVER/ANLI):
                        # compute log-odds of entailment vs max(non-entailment) for sharp calibration.
                        id2label = getattr(self._model.config, "id2label", {}) or {}
                        ent_idx = 0
                        for idx_k, lbl in id2label.items():
                            if "entail" in str(lbl).lower():
                                ent_idx = int(idx_k)
                                break
                        other_indices = [i for i in range(raw_logits.shape[-1]) if i != ent_idx]
                        ent_logit = raw_logits[:, ent_idx]
                        other_max = raw_logits[:, other_indices].max(dim=-1).values
                        scores = ent_logit - other_max
                    else:
                        scores = raw_logits.view(-1)
                    out.extend(float(x) for x in scores.detach().cpu().tolist())
            return out

    def _resolve_threshold(self, alpha: float) -> Optional[float]:
        a = float(alpha)
        if a in self._thresholds:
            return self._thresholds[a]
        # Fail-closed: only accept a stricter calibrated threshold (smaller alpha -> higher threshold)
        stricter = [k for k in self._thresholds if k <= a]
        if stricter:
            return self._thresholds[max(stricter)]
        return None

    def certify_claims(
        self,
        question: str,
        claims: Sequence[Mapping[str, Any]],
        evidence_by_id: Mapping[str, str],
        *,
        alpha: float = 0.01,
        strict_atomic_split: bool = True,
    ) -> Dict[str, Any]:
        if isinstance(alpha, bool) or not isinstance(alpha, (int, float)) or not math.isfinite(float(alpha)) or not (0.0 < float(alpha) <= 0.5):
            raise ValueError(f"alpha must be finite and in (0.0, 0.5], got {alpha!r}")
        q_hat = self._resolve_threshold(alpha)
        if q_hat is None:
            return {
                "certified": False,
                "calibration_status": "uncalibrated_fail_closed",
                "alpha": float(alpha),
                "threshold": None,
                "results": [
                    {
                        "text": str(c.get("text") or ""),
                        "certified": False,
                        "reject_reason": "uncalibrated_threshold",
                    }
                    for c in claims
                ],
            }

        results: List[Dict[str, Any]] = []
        all_ok = True
        for c in claims:
            ctext = str(c.get("text") or "").strip()
            eids = [str(e) for e in (c.get("evidence_ids") or [])]
            ev_texts = [str(evidence_by_id[eid]) for eid in eids if eid in evidence_by_id]
            if not ctext or not ev_texts:
                all_ok = False
                results.append({"text": ctext, "certified": False, "reject_reason": "missing_evidence"})
                continue
            combined_evidence = "\n".join(ev_texts)
            clauses = _split_atomic_clauses(ctext) if strict_atomic_split else [ctext]
            if self._scorer_fn is None:
                with self._lock:
                    self._ensure_loaded_locked()
            if self.uses_premise_hypothesis_order():
                # Dedicated 3-class NLI models expect (premise=evidence, hypothesis=claim).
                pairs = [(combined_evidence, f"{question}\nClaim: {clause}" if question else clause) for clause in clauses]
            else:
                # 1-logit cross-encoder rerankers expect (query=claim, passage=evidence).
                pairs = [(f"{question}\nClaim: {clause}" if question else clause, combined_evidence) for clause in clauses]
            scores = self.score_pairs(pairs)
            min_score = min(scores) if scores else float("-inf")
            passed = bool(math.isfinite(min_score) and min_score > q_hat)
            if not passed:
                all_ok = False
            results.append(
                {
                    "text": ctext,
                    "certified": passed,
                    "min_logit": round(min_score, 4),
                    "threshold": round(q_hat, 4) if math.isfinite(q_hat) else None,
                    "atomic_clause_count": len(clauses),
                    "reject_reason": None if passed else "below_conformal_threshold",
                }
            )
        return {
            "certified": bool(all_ok and len(results) > 0),
            "calibration_status": "calibrated_split_conformal",
            "model": self.model_name,
            "alpha": float(alpha),
            "threshold": round(q_hat, 4) if math.isfinite(q_hat) else None,
            "results": results,
        }


__all__ = [
    "CALIBRATION_SCHEMA_VERSION",
    "DEFAULT_CONFORMAL_MODEL",
    "SplitConformalVerifier",
    "load_calibration_file",
    "save_calibration_file",
    "split_conformal_quantile",
]
