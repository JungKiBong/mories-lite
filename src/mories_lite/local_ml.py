"""Zero-Sidecar Embedded Local ML Backend for Mories Lite (ONNX + Offline HF).
Purpose:
  Allows `MoriesPersonalLiteEngine` to run multilingual dense embeddings (`BAAI/bge-m3` or
  a local ONNX model directory) and Split-Conformal NLI certification strictly in-process
  with ZERO separate sidecar servers, ZERO Docker, and ZERO outbound network downloads
  (`local_files_only=True` enforced by default).

Security & Epistemic Invariants:
  1. Lazy loading: 0 MiB extra RAM and 0 ms startup overhead until first actual ML call.
  2. Offline-by-default: never contacts HuggingFace Hub or external hosts unless explicitly
     allowed; validates local ONNX directories against symlink/path traversal.
  3. Stateless: zero plaintext embedding or NLI logit caching (`no_cache=True`).
  4. Calibration honesty (Fail-Closed): uncalibrated models (empty `thresholds`) ALWAYS
     return `certified=False` with `calibration_status="uncalibrated_fail_closed"`. Callers
     must pass domain-calibrated thresholds (via `thresholds=` or `SplitConformalVerifier.calibrate_from_scores()`).
"""
from __future__ import annotations

import importlib.util
import math
import os
from pathlib import Path
import sys
import threading
from typing import Any, Dict, List, Mapping, Optional, Sequence

DEFAULT_EMBED_MODEL = "BAAI/bge-m3"
DEFAULT_CONFORMAL_MODEL = "BAAI/bge-reranker-v2-m3"
ALLOWED_LOCAL_ML_MODES: frozenset[str] = frozenset({"off", "auto", "embedded"})
MAX_EMBED_INPUT_CHARS = 16_384


def _has_symlink_ancestor(path: Path) -> bool:
    if path.is_symlink():
        return True
    for anc in path.parents:
        if str(anc) in ("/var", "/tmp", "/etc"):
            continue
        if anc.is_symlink():
            return True
    return False


def _resolve_hf_local_snapshot(model_name: str) -> Optional[Path]:
    """Return local directory or cached HuggingFace Hub snapshot path without network I/O."""
    raw = str(model_name or "").strip()
    if not raw or "\x00" in raw or ".." in Path(raw).parts:
        return None
    direct = Path(raw).expanduser()
    if direct.is_dir() and not _has_symlink_ancestor(direct):
        if (direct / "config.json").is_file() or (direct / "model.onnx").is_file():
            return direct.resolve()
    cache_dir_name = "models--" + raw.replace("/", "--")
    hub_root = Path(os.environ.get("HF_HUB_CACHE") or (Path.home() / ".cache" / "huggingface" / "hub"))
    snap_root = hub_root / cache_dir_name / "snapshots"
    if snap_root.is_dir() and not _has_symlink_ancestor(snap_root):
        snaps = sorted(
            [d for d in snap_root.iterdir() if d.is_dir() and not d.is_symlink() and (d / "config.json").is_file()],
            key=lambda d: d.stat().st_mtime,
            reverse=True,
        )
        allow_pickle = os.environ.get("MORIES_LITE_ALLOW_PICKLE_WEIGHTS", "0").strip().lower() in ("1", "true", "yes")
        for snap in snaps:
            if (
                (snap / "model.safetensors").is_file()
                or (snap / "model.onnx").is_file()
                or (allow_pickle and (snap / "pytorch_model.bin").is_file())
            ):
                return snap.resolve()
    return None


def _validate_onnx_dir(onnx_dir: Optional[str | Path]) -> Optional[Path]:
    if onnx_dir is None or not str(onnx_dir).strip():
        return None
    p = Path(str(onnx_dir).strip()).expanduser()
    if ".." in p.parts or _has_symlink_ancestor(p):
        raise ValueError("onnx_model_dir must not contain '..' or symlinks")
    resolved = p.resolve()
    if not resolved.is_dir():
        raise ValueError(f"onnx_model_dir does not exist: {resolved}")
    model_file = resolved / "model.onnx"
    tok_file = resolved / "tokenizer.json"
    if model_file.is_symlink() or tok_file.is_symlink():
        raise ValueError("ONNX model/tokenizer files must not be symlinks")
    for shard_name in ("model.onnx.data", "model.onnx_data"):
        shard_path = resolved / shard_name
        if shard_path.is_symlink():
            raise ValueError(f"ONNX external weight shard {shard_name} must not be a symlink")
    if not model_file.is_file() or not tok_file.is_file():
        raise ValueError("onnx_model_dir must contain both model.onnx and tokenizer.json")
    return resolved


def probe_local_ml_capabilities(
    *,
    embed_model: str = DEFAULT_EMBED_MODEL,
    conformal_model: str = DEFAULT_CONFORMAL_MODEL,
    onnx_embed_dir: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Non-invasive capability probe (does NOT load weights or allocate GPU/MPS memory)."""
    has_onnxruntime = importlib.util.find_spec("onnxruntime") is not None
    has_tokenizers = importlib.util.find_spec("tokenizers") is not None
    has_torch = importlib.util.find_spec("torch") is not None
    has_transformers = importlib.util.find_spec("transformers") is not None

    onnx_valid = False
    if onnx_embed_dir is not None:
        try:
            onnx_valid = _validate_onnx_dir(onnx_embed_dir) is not None
        except ValueError:
            onnx_valid = False

    embed_snap = _resolve_hf_local_snapshot(embed_model)
    conf_snap = _resolve_hf_local_snapshot(conformal_model)

    embed_backend = "none"
    if onnx_valid and has_onnxruntime and has_tokenizers:
        embed_backend = "onnxruntime"
    elif embed_snap is not None and has_torch and has_transformers:
        embed_backend = "transformers_local"

    conformal_backend = "none"
    if conf_snap is not None and has_torch and has_transformers:
        conformal_backend = "transformers_local"

    return {
        "onnxruntime_installed": has_onnxruntime,
        "tokenizers_installed": has_tokenizers,
        "torch_installed": has_torch,
        "transformers_installed": has_transformers,
        "onnx_embed_dir_ready": onnx_valid,
        "embed_model": embed_model,
        "embed_snapshot_cached": embed_snap is not None,
        "embed_backend": embed_backend,
        "conformal_model": conformal_model,
        "conformal_snapshot_cached": conf_snap is not None,
        "conformal_backend": conformal_backend,
    }


class LocalEmbeddedEmbedder:
    """Lazy, thread-safe, strictly stateless offline embedder (ONNX or local HF Transformers)."""

    def __init__(
        self,
        *,
        model_name: str = DEFAULT_EMBED_MODEL,
        onnx_model_dir: Optional[str | Path] = None,
        device: str = "auto",
        pooling: str = "cls",
        max_length: int = 512,
    ) -> None:
        self.model_name = str(model_name or DEFAULT_EMBED_MODEL).strip()
        self.onnx_model_dir = _validate_onnx_dir(onnx_model_dir) if onnx_model_dir else None
        self.device = str(device or "auto").strip()
        self.pooling = str(pooling or "cls").strip().lower()
        if self.pooling not in ("cls", "mean"):
            raise ValueError("pooling must be 'cls' or 'mean'")
        self.max_length = max(32, min(8192, int(max_length)))
        self._lock = threading.Lock()
        self._backend_kind: Optional[str] = None
        self._ort_session: Any = None
        self._ort_tokenizer: Any = None
        self._hf_engine: Any = None
        self._load_failed = False

    @property
    def backend_kind(self) -> Optional[str]:
        return self._backend_kind

    def _ensure_loaded_locked(self) -> bool:
        if self._backend_kind is not None:
            return True
        if self._load_failed:
            return False

        # Path A: Zero-PyTorch ONNX Runtime backend when explicit ONNX dir is provided
        if self.onnx_model_dir is not None:
            try:
                import onnxruntime as ort  # type: ignore[import-not-found]
                from tokenizers import Tokenizer  # type: ignore[import-not-found]

                tok = Tokenizer.from_file(str(self.onnx_model_dir / "tokenizer.json"))
                tok.enable_truncation(max_length=self.max_length)
                pad_tok = "<pad>"
                pad_id = tok.token_to_id("<pad>")
                if pad_id is None:
                    pad_tok = "[PAD]"
                    pad_id = tok.token_to_id("[PAD]")
                if pad_id is None:
                    pad_id = 0
                tok.enable_padding(pad_id=int(pad_id), pad_token=pad_tok)
                sess = ort.InferenceSession(
                    str(self.onnx_model_dir / "model.onnx"),
                    providers=["CPUExecutionProvider"],
                )
                self._ort_tokenizer = tok
                self._ort_session = sess
                self._backend_kind = "onnxruntime"
                return True
            except Exception:
                self._load_failed = True
                return False

        # Path B: Local cached HF Transformers snapshot (strictly local_files_only=True, 100% self-contained)
        snap = _resolve_hf_local_snapshot(self.model_name)
        if snap is None:
            self._load_failed = True
            return False
        try:
            import torch  # type: ignore[import-not-found]
            from transformers import AutoModel, AutoTokenizer  # type: ignore[import-not-found]

            dev = self.device.lower()
            if dev not in ("cpu", "cuda", "mps"):
                if torch.cuda.is_available():
                    dev = "cuda"
                elif getattr(torch.backends, "mps", None) is not None and torch.backends.mps.is_available():
                    dev = "mps"
                else:
                    dev = "cpu"
            allow_pickle = os.environ.get("MORIES_LITE_ALLOW_PICKLE_WEIGHTS", "0").strip().lower() in ("1", "true", "yes")
            tok = AutoTokenizer.from_pretrained(str(snap), local_files_only=True)
            mdl = AutoModel.from_pretrained(str(snap), local_files_only=True, use_safetensors=(not allow_pickle))
            mdl.eval()
            mdl.to(dev)
            self._hf_engine = (tok, mdl, dev)
            self._backend_kind = "transformers_local"
            return True
        except Exception:
            self._load_failed = True
            return False

    def embed(self, texts: Sequence[str]) -> Optional[List[List[float]]]:
        if not texts:
            return []
        cleaned = [str(t or "")[:MAX_EMBED_INPUT_CHARS] for t in texts]
        with self._lock:
            if not self._ensure_loaded_locked():
                return None
            if self._backend_kind == "onnxruntime":
                import numpy as np  # type: ignore[import-not-found]

                encs = self._ort_tokenizer.encode_batch(cleaned)
                input_ids = np.asarray([e.ids for e in encs], dtype=np.int64)
                attention_mask = np.asarray([e.attention_mask for e in encs], dtype=np.int64)
                feeds: Dict[str, Any] = {}
                input_names = {inp.name for inp in self._ort_session.get_inputs()}
                if "input_ids" in input_names:
                    feeds["input_ids"] = input_ids
                if "attention_mask" in input_names:
                    feeds["attention_mask"] = attention_mask
                if "token_type_ids" in input_names:
                    feeds["token_type_ids"] = np.zeros_like(input_ids, dtype=np.int64)
                outputs = self._ort_session.run(None, feeds)
                hidden = np.asarray(outputs[0], dtype=np.float32)
                if hidden.ndim == 3:
                    if self.pooling == "cls":
                        pooled = hidden[:, 0, :]
                    else:
                        mask = attention_mask[:, :, None].astype(np.float32)
                        denom = np.clip(mask.sum(axis=1), 1e-9, None)
                        pooled = (hidden * mask).sum(axis=1) / denom
                else:
                    pooled = hidden
                norms = np.linalg.norm(pooled, axis=1, keepdims=True)
                norms = np.where(norms > 0.0, norms, 1.0)
                normed = pooled / norms
                out: List[List[float]] = []
                for row in normed.tolist():
                    if not all(math.isfinite(float(x)) for x in row):
                        return None
                    out.append([float(x) for x in row])
                return out

            if self._backend_kind == "transformers_local" and self._hf_engine is not None:
                import torch  # type: ignore[import-not-found]
                import torch.nn.functional as F  # type: ignore[import-not-found]

                tok, mdl, dev = self._hf_engine
                out_vecs: List[List[float]] = []
                batch_sz = 32
                with torch.no_grad():
                    for start in range(0, len(cleaned), batch_sz):
                        chunk = cleaned[start : start + batch_sz]
                        enc = tok(
                            chunk,
                            padding=True,
                            truncation=True,
                            max_length=self.max_length,
                            return_tensors="pt",
                        )
                        enc = {k: v.to(dev) for k, v in enc.items()}
                        hidden = mdl(**enc).last_hidden_state
                        if self.pooling == "cls":
                            pooled = hidden[:, 0, :]
                        else:
                            mask = enc["attention_mask"].unsqueeze(-1).float()
                            pooled = (hidden * mask).sum(dim=1) / mask.sum(dim=1).clamp(min=1e-9)
                        normed = F.normalize(pooled.float(), p=2, dim=-1)
                        for row in normed.detach().cpu().tolist():
                            if not all(math.isfinite(float(x)) for x in row):
                                return None
                            out_vecs.append([float(x) for x in row])
                return out_vecs
        return None


class LocalEmbeddedConformalCertifier:
    """Lazy, stateless in-process Split-Conformal verifier (100% self-contained OSS)."""

    def __init__(
        self,
        *,
        model_name: str = DEFAULT_CONFORMAL_MODEL,
        thresholds: Optional[Mapping[float, float]] = None,
        pair_order: str = "auto",
    ) -> None:
        self.model_name = str(model_name or DEFAULT_CONFORMAL_MODEL).strip()
        self._thresholds = dict(thresholds or {})
        self.pair_order = str(pair_order or "auto").strip().lower()
        self._lock = threading.Lock()
        self._verifier: Any = None
        self._load_failed = False

    def _ensure_loaded_locked(self) -> bool:
        if self._verifier is not None:
            return True
        if self._load_failed:
            return False
        snap = _resolve_hf_local_snapshot(self.model_name)
        if snap is None:
            self._load_failed = True
            return False
        try:
            from .conformal import SplitConformalVerifier

            self._verifier = SplitConformalVerifier(
                model_name=self.model_name,
                model_path=snap,
                local_files_only=True,
                thresholds=self._thresholds,
                pair_order=self.pair_order,
            )
            return True
        except Exception:
            self._load_failed = True
            return False

    def certify_claims(
        self,
        question: str,
        claims: List[Dict[str, Any]],
        evidence_by_id: Dict[str, str],
        *,
        alpha: float = 0.01,
    ) -> Optional[Dict[str, Any]]:
        with self._lock:
            if not self._ensure_loaded_locked():
                return None
            return self._verifier.certify_claims(
                question,
                claims,
                evidence_by_id,
                alpha=float(alpha),
                strict_atomic_split=True,
            )

    def score_pairs(self, pairs: Sequence[tuple[str, str]]) -> Optional[List[float]]:
        """Score `(query, passage)` pairs with in-process Cross-Encoder (`no_cache=True`)."""
        if not pairs:
            return []
        with self._lock:
            if not self._ensure_loaded_locked():
                return None
            try:
                return self._verifier.score_pairs([(str(q), str(p)) for q, p in pairs])
            except Exception:
                return None
