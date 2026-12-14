#!/usr/bin/env python3
"""Benchmark 2: Split-Conformal NLI Grounding on Public LoCoMo-10 Dataset.

Uses real `BAAI/bge-reranker-v2-m3` via `SplitConformalVerifier` over genuine
LoCoMo-10 evidence-linked QA pairs (`locomo10.json`):
  - Grounded positives: (question + gold answer, cited gold dialog turns)
  - Hard negatives (hallucinated / misattributed):
      * 50% wrong-evidence (real question + answer paired with a non-evidence turn from the same conversation)
      * 50% wrong-answer (real question + answer from another QA in the same conversation paired with gold turns)
  - Strict 50/50 split into Calibration set and Held-Out Test set (zero leakage).

Compares uncalibrated raw logit threshold (`> 0.0`) vs finite-sample Split-Conformal
at `alpha = 0.01` and `alpha = 0.05` on Empirical False Positive Rate, Grounded Recall,
and Abstention Rate.

Usage:
  python benchmarks/bench_conformal_locomo.py --locomo-path /path/to/locomo10.json --max-per-class 400
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import random
import time
from typing import Any, Dict, List, Tuple

from mories_lite import SplitConformalVerifier
from mories_lite.local_ml import _resolve_hf_local_snapshot


def _build_locomo_pairs(locomo_path: Path, max_per_class: int = 200, seed: int = 42) -> Tuple[List[Tuple[str, str]], List[Tuple[str, str]]]:
    data = json.loads(locomo_path.read_text(encoding="utf-8"))
    rng = random.Random(seed)
    positives: List[Tuple[str, str]] = []
    negatives: List[Tuple[str, str]] = []

    for sample in data:
        conv = sample.get("conversation") or {}
        turn_by_id: Dict[str, str] = {}
        all_turn_ids: List[str] = []
        for k, v in conv.items():
            if k.startswith("session_") and isinstance(v, list):
                for t in v:
                    did = str(t.get("dia_id") or "").strip()
                    txt = str(t.get("text") or "").strip()
                    spk = str(t.get("speaker") or "").strip()
                    if did and txt:
                        turn_by_id[did] = f"{spk}: {txt}" if spk else txt
                        all_turn_ids.append(did)

        valid_qas = [
            qa for qa in (sample.get("qa") or [])
            if qa.get("question") and qa.get("answer") is not None and qa.get("evidence")
        ]
        for idx, qa in enumerate(valid_qas):
            q = str(qa["question"]).strip()
            a = str(qa["answer"]).strip()
            ev_ids = [str(e).strip() for e in (qa.get("evidence") or []) if str(e).strip() in turn_by_id]
            if not q or not a or not ev_ids:
                continue
            gold_ev = "\n".join(turn_by_id[eid] for eid in ev_ids)
            claim_text = f"{q}\nClaim: {a}"
            positives.append((claim_text, gold_ev))

            # Half wrong-evidence from same conversation, half wrong-answer from same conversation
            if idx % 2 == 0:
                non_ev = [tid for tid in all_turn_ids if tid not in set(ev_ids)]
                if non_ev:
                    wrong_tid = rng.choice(non_ev)
                    negatives.append((claim_text, turn_by_id[wrong_tid]))
            else:
                other_qas = [o for j, o in enumerate(valid_qas) if j != idx and str(o.get("answer") or "").strip() != a]
                if other_qas:
                    wrong_ans = str(rng.choice(other_qas)["answer"]).strip()
                    negatives.append((f"{q}\nClaim: {wrong_ans}", gold_ev))

    rng.shuffle(positives)
    rng.shuffle(negatives)
    cap = min(max_per_class, len(positives), len(negatives))
    return positives[:cap], negatives[:cap]


def _eval_model(locomo_path: Path, model_name: str, max_per_class: int, seed: int) -> Dict[str, Any]:
    snap = _resolve_hf_local_snapshot(model_name)
    verifier = SplitConformalVerifier(
        model_name=model_name,
        model_path=snap if snap is not None else model_name,
        local_files_only=(snap is not None),
    )

    t0 = time.perf_counter()
    pos_pairs, neg_pairs = _build_locomo_pairs(locomo_path, max_per_class=max_per_class, seed=seed)
    half_neg = len(neg_pairs) // 2
    half_pos = len(pos_pairs) // 2

    cal_neg = neg_pairs[:half_neg]
    test_neg = neg_pairs[half_neg:]
    test_pos = pos_pairs[half_pos:]

    # For NLI models (premise=evidence, hypothesis=claim), swap order so evidence is premise!
    is_nli = "nli" in model_name.lower() or "deberta" in model_name.lower()
    if is_nli:
        cal_neg = [(ev, cl) for cl, ev in cal_neg]
        test_neg = [(ev, cl) for cl, ev in test_neg]
        test_pos = [(ev, cl) for cl, ev in test_pos]

    cal_neg_scores = verifier.score_pairs(cal_neg)
    test_neg_scores = verifier.score_pairs(test_neg)
    test_pos_scores = verifier.score_pairs(test_pos)
    elapsed_s = time.perf_counter() - t0

    thresholds = verifier.calibrate_from_scores(cal_neg_scores, alphas=(0.01, 0.05))

    def _eval_at(thresh: float) -> Dict[str, Any]:
        fp = sum(1 for s in test_neg_scores if s > thresh)
        tp = sum(1 for s in test_pos_scores if s > thresh)
        n_neg = len(test_neg_scores)
        n_pos = len(test_pos_scores)
        total = n_neg + n_pos
        abstained = total - (fp + tp)
        return {
            "threshold_score": round(thresh, 4),
            "test_false_positive_rate": round(fp / n_neg, 4),
            "test_false_positives": fp,
            "test_negatives_total": n_neg,
            "test_grounded_recall": round(tp / n_pos, 4),
            "test_true_positives": tp,
            "test_positives_total": n_pos,
            "precision": round(tp / max(1, tp + fp), 4),
            "overall_abstention_rate": round(abstained / total, 4),
        }

    return {
        "model": model_name,
        "scorer_type": "nli_entailment_log_odds" if is_nli else "cross_encoder_reranker_logit",
        "device": verifier.device,
        "calibration_negatives_n": len(cal_neg_scores),
        "test_positives_n": len(test_pos_scores),
        "test_negatives_n": len(test_neg_scores),
        "elapsed_seconds": round(elapsed_s, 2),
        "uncalibrated_score_gt_0": _eval_at(0.0),
        "conformal_alpha_0_05": _eval_at(thresholds[0.05]),
        "conformal_alpha_0_01": _eval_at(thresholds[0.01]),
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Split-Conformal NLI Grounding Benchmark on LoCoMo-10")
    ap.add_argument("--locomo-path", required=True, help="Path to public locomo10.json")
    ap.add_argument(
        "--models",
        nargs="+",
        default=["BAAI/bge-reranker-v2-m3", "MoritzLaurer/DeBERTa-v3-base-mnli-fever-anli"],
    )
    ap.add_argument("--max-per-class", type=int, default=400, help="Pairs per class (split 50/50 cal/test)")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    locomo_path = Path(args.locomo_path)
    if not locomo_path.is_file():
        raise SystemExit(f"locomo10.json not found: {locomo_path}")

    results = [_eval_model(locomo_path, m, args.max_per_class, args.seed) for m in args.models]
    print(json.dumps({"benchmark": "split_conformal_locomo10", "dataset": locomo_path.name, "results": results}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
