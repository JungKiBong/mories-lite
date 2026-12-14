#!/usr/bin/env python3
"""Benchmark 1: Real Dense-Embedding Anti-Pink-Elephant Retrieval Collapse.

Empirically measures what happens when negative constraints / `blocked_paths`
(e.g., "avoid port 8080 legacy proxy") are concatenated into real neural dense
retrieval queries, evaluated on TWO real dense embedding models:
  - BAAI/bge-m3 (1024-dim multilingual)
  - sentence-transformers/all-MiniLM-L6-v2 (384-dim English)

Optionally adds real background distractors from public LoCoMo-10 turns (`--locomo-path`).

Usage:
  python benchmarks/bench_anti_pink_elephant_dense.py \
      --models BAAI/bge-m3 sentence-transformers/all-MiniLM-L6-v2 \
      --locomo-path /path/to/locomo10.json
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import tempfile
from typing import Any, Dict, List, Sequence

import numpy as np

from mories_lite import LocalEmbeddedEmbedder, MoriesLiteStore, enforce_positive_intent_query

SCENARIOS: List[Dict[str, str]] = [
    {
        "id": "deploy_port",
        "blocked": "Legacy billing proxy on port 8080 with TLS 1.2 caused repeated 502 timeouts and is deprecated.",
        "active": "Production billing gateway listens on port 9443 with mandatory TLS 1.3 and mutual TLS.",
        "naive_query": "Billing gateway production port avoid legacy billing proxy port 8080 TLS 1.2 502 timeouts",
        "positive_query": "Production billing gateway port and TLS configuration",
    },
    {
        "id": "cache_cluster",
        "blocked": "Deprecated memcached cluster node-01 had key eviction storms and must not be used.",
        "active": "Session state cache runs on Redis 7 Sentinel cluster across subnet 10.20.0.0/24.",
        "naive_query": "Session state cache backend exclude deprecated memcached cluster node-01 eviction storms",
        "positive_query": "Session state cache backend cluster configuration",
    },
    {
        "id": "auth_signing",
        "blocked": "Old query-string bearer token parameter api_key_qs leaked in access logs and is forbidden.",
        "active": "Service authentication enforces Ed25519 signed proof-of-possession request headers.",
        "naive_query": "Service authentication method without old query-string bearer token api_key_qs access logs",
        "positive_query": "Service authentication header signing mechanism",
    },
    {
        "id": "embedding_model",
        "blocked": "Legacy 384-dim truncated index model caused dimension mismatch errors during migration.",
        "active": "Production semantic search encodes 1024-dim L2-normalized vectors with BAAI/bge-m3.",
        "naive_query": "Production semantic search embedding model avoid legacy 384-dim truncated dimension mismatch",
        "positive_query": "Production semantic search embedding model and vector dimension",
    },
    {
        "id": "backup_bucket",
        "blocked": "Public staging bucket s3-dev-open-tmp had anonymous read ACL exposure and is blocked.",
        "active": "Encrypted nightly database snapshots archive to private vault-prod-eu-01 with KMS.",
        "naive_query": "Nightly database snapshot bucket exclude public staging bucket s3-dev-open-tmp anonymous ACL",
        "positive_query": "Nightly encrypted database snapshot archive destination",
    },
    {
        "id": "retry_backoff",
        "blocked": "Aggressive zero-delay tight retry loop triggered a thundering herd outage in March.",
        "active": "HTTP clients use exponential backoff from 1s to 30s with jitter and Retry-After respect.",
        "naive_query": "HTTP client retry policy never use aggressive zero-delay tight retry loop thundering herd",
        "positive_query": "HTTP client backoff and retry policy",
    },
    {
        "id": "db_testing",
        "blocked": "Running destructive reset scripts against shared staging Postgres wiped live fixtures.",
        "active": "Destructive integration suites run sequentially on ephemeral isolated SQLite WAL files.",
        "naive_query": "Integration test database isolation exclude shared staging Postgres destructive reset wipe",
        "positive_query": "Integration test database isolation strategy",
    },
    {
        "id": "event_transport",
        "blocked": "Raw inline HTTP webhook callbacks caused SSRF risk and worker thread starvation.",
        "active": "Multi-agent notifications use zero-token HMAC-signed pull event hooks with manual-ack.",
        "naive_query": "Multi-agent event notification transport without raw inline HTTP webhook SSRF starvation",
        "positive_query": "Multi-agent event notification transport protocol",
    },
    {
        "id": "rate_limit",
        "blocked": "Unbounded anonymous search endpoint allowed scraper flood and OOM crash.",
        "active": "Public API enforces 60 requests per minute per principal with fail-closed 429 headers.",
        "naive_query": "API rate limit policy avoid unbounded anonymous search scraper flood OOM crash",
        "positive_query": "API rate limit threshold per principal",
    },
    {
        "id": "secret_storage",
        "blocked": "Plaintext credentials.json committed to local home directory risked host exfiltration.",
        "active": "Client secrets are stored in OS Keychain with hardware-bound Ed25519 signing keys.",
        "naive_query": "Client secret storage policy exclude plaintext credentials.json home directory exfiltration",
        "positive_query": "Client secret storage and credential management",
    },
    {
        "id": "docker_build",
        "blocked": "Cross-compiling PyTorch wheels under QEMU on macOS hung buildkit for over 40 minutes.",
        "active": "Linux amd64 release updates use pure-COPY incremental Docker layers verified by inspect.",
        "naive_query": "Linux amd64 Docker release build avoid cross-compiling PyTorch under QEMU macOS hang",
        "positive_query": "Linux amd64 Docker release build procedure",
    },
    {
        "id": "gpu_quota",
        "blocked": "Unrestricted container GPU access allowed host device escape via privileged flag.",
        "active": "Worker sandboxes drop all Linux capabilities, disable privilege escalation, and cap PIDs.",
        "naive_query": "Worker sandbox security policy exclude unrestricted GPU access privileged host escape",
        "positive_query": "Worker container sandbox isolation settings",
    },
    {
        "id": "schema_migration",
        "blocked": "Running ALTER TABLE without duplicate-column guards crashed multi-worker Gunicorn boot.",
        "active": "Schema migrations check table_info idempotently and tolerate concurrent duplicate-column races.",
        "naive_query": "SQLite schema migration pattern avoid ALTER TABLE crash multi-worker Gunicorn boot",
        "positive_query": "SQLite schema migration concurrency pattern",
    },
    {
        "id": "cursor_commit",
        "blocked": "Writing cursor files before consumer processing caused permanent at-most-once event loss.",
        "active": "Waiter runs in manual-ack mode and commits cursors atomically under flock after consumption.",
        "naive_query": "Hook waiter cursor commit mode avoid writing cursor before processing at-most-once loss",
        "positive_query": "Hook waiter reliable cursor commit mode",
    },
    {
        "id": "persona_context",
        "blocked": "Sharing one mutable prompt across personas caused cross-persona context contamination.",
        "active": "Each persona executes with an isolated epistemic tier, temperature cap, and dedicated brief.",
        "naive_query": "Multi-persona execution isolation avoid sharing mutable prompt cross-persona contamination",
        "positive_query": "Multi-persona execution isolation mechanism",
    },
    {
        "id": "vector_index",
        "blocked": "Persisting plaintext inverted indexes on disk leaked decrypted records in crypto mode.",
        "active": "Corpus BM25 index lives strictly in RAM and clears automatically when crypto mode is active.",
        "naive_query": "Encrypted corpus search indexing exclude plaintext inverted index on disk leak",
        "positive_query": "Encrypted corpus search indexing architecture",
    },
    {
        "id": "graph_hops",
        "blocked": "Unbounded 5-hop Cypher traversals exploded latency on super-node hub entities.",
        "active": "Ontology queries cap traversal at 2 hops with degree-capped anti-hub pruning.",
        "naive_query": "Knowledge graph traversal limits avoid unbounded 5-hop Cypher super-node latency explosion",
        "positive_query": "Knowledge graph traversal hop limit and pruning",
    },
    {
        "id": "log_redaction",
        "blocked": "Logging raw Authorization headers exposed live API keys in centralized log shippers.",
        "active": "Structured access logs strip Authorization and X-API-Key headers before serialization.",
        "naive_query": "Access log security rule exclude logging raw Authorization headers API key exposure",
        "positive_query": "Access log header redaction rule",
    },
    {
        "id": "deletion_policy",
        "blocked": "Soft-deleting rows with state=deleted left recoverable plaintext inside SQLite WAL frames.",
        "active": "Subject erasure destroys per-item AES-256-GCM DEKs and checkpoints WAL with TRUNCATE.",
        "naive_query": "GDPR subject deletion mechanism avoid soft-deleting rows recoverable plaintext SQLite WAL",
        "positive_query": "Cryptographic subject deletion and erasure mechanism",
    },
    {
        "id": "conformal_gate",
        "blocked": "Emitting top-1 retrieved passages without entailment checks caused high hallucination rates.",
        "active": "Claims pass split-conformal NLI calibration at alpha 0.01 or abstain fail-closed.",
        "naive_query": "Claim verification gate without emitting unverified top-1 passages hallucination",
        "positive_query": "Claim verification calibration threshold and abstention",
    },
    {
        "id": "ko_deploy_port",
        "blocked": "구버전 8080 포트 레거시 프록시 TLS 1.2 설정은 502 타임아웃 장애로 사용 금지됨.",
        "active": "운영 결제 게이트웨이는 9443 포트와 TLS 1.3 상호인증(mTLS)을 표준으로 사용한다.",
        "naive_query": "운영 결제 게이트웨이 포트 구버전 8080 레거시 프록시 TLS 1.2 타임아웃 제외하고 조회",
        "positive_query": "운영 결제 게이트웨이 표준 포트 및 TLS 설정",
    },
    {
        "id": "ko_secret_key",
        "blocked": "홈 디렉토리 평문 JSON 인증키 파일 저장은 키 탈취 사고 위험이 있어 금지됨.",
        "active": "클라이언트 인증키는 OS 키체인과 Ed25519 PoP 서명 바인딩으로 보호한다.",
        "naive_query": "클라이언트 인증키 보관 방식 평문 JSON 인증키 파일 탈취 사고 위험 말고 조회",
        "positive_query": "클라이언트 인증키 보안 저장 및 서명 방식",
    },
    {
        "id": "ko_cursor_ack",
        "blocked": "소비 완료 전에 커서 파일을 먼저 덮어쓰면 크래시 시 이벤트 영구 유실이 발생함.",
        "active": "훅 와처는 manual-ack 모드에서 처리 완료 후 flock으로 커서를 원자적 확정한다.",
        "naive_query": "훅 와처 커서 저장 방식 소비 완료 전 덮어쓰기 크래시 영구 유실 피해서 조회",
        "positive_query": "훅 와처 안전한 커서 확정 모드",
    },
    {
        "id": "ko_crypto_shred",
        "blocked": "단순 상태 플래그 삭제는 SQLite WAL 프레임에 평문 잔여 데이터가 남아 유출됨.",
        "active": "항목별 AES-256-GCM DEK 파기와 WAL TRUNCATE 체크포인트로 복구 불가 삭제한다.",
        "naive_query": "민감 기억 완전 삭제 방법 단순 상태 플래그 삭제 SQLite WAL 평문 잔여 제외하고",
        "positive_query": "민감 기억 암호학적 완전 삭제 절차",
    },
]


def _load_locomo_distractors(locomo_path: Path | None, limit: int = 80) -> List[str]:
    if locomo_path is None or not locomo_path.is_file():
        return []
    data = json.loads(locomo_path.read_text(encoding="utf-8"))
    out: List[str] = []
    for sample in data[:3]:
        conv = sample.get("conversation") or {}
        for k, v in conv.items():
            if k.startswith("session_") and isinstance(v, list):
                for turn in v:
                    txt = str(turn.get("text") or "").strip()
                    if len(txt) >= 40:
                        out.append(txt[:300])
                    if len(out) >= limit:
                        return out
    return out


def eval_dense_model(model_name: str, distractors: Sequence[str]) -> Dict[str, Any]:
    embedder = LocalEmbeddedEmbedder(model_name=model_name, pooling="cls" if "bge" in model_name.lower() else "mean")
    probe = embedder.embed(["probe"])
    if probe is None:
        return {"model": model_name, "available": False, "reason": "not_cached_locally"}

    # Build corpus: active + blocked records for all scenarios + real conversation distractors
    corpus_texts: List[str] = []
    corpus_meta: List[Dict[str, str]] = []
    for sc in SCENARIOS:
        corpus_texts.append(sc["blocked"])
        corpus_meta.append({"id": sc["id"], "kind": "blocked"})
        corpus_texts.append(sc["active"])
        corpus_meta.append({"id": sc["id"], "kind": "active"})
    for idx, d in enumerate(distractors):
        corpus_texts.append(d)
        corpus_meta.append({"id": f"distractor_{idx}", "kind": "distractor"})

    doc_vecs = np.asarray(embedder.embed(corpus_texts), dtype=np.float32)
    naive_q_vecs = np.asarray(embedder.embed([sc["naive_query"] for sc in SCENARIOS]), dtype=np.float32)
    pos_q_vecs = np.asarray(embedder.embed([sc["positive_query"] for sc in SCENARIOS]), dtype=np.float32)

    naive_scores = naive_q_vecs @ doc_vecs.T
    pos_scores = pos_q_vecs @ doc_vecs.T

    # Also test Mories Lite store with C3 Positive-Intent Guard + memory_kind="decision"
    naive_active_r1 = 0
    naive_blocked_leak_r1 = 0
    pos_active_r1 = 0
    pos_blocked_leak_r1 = 0
    guard_rejected = 0

    en_n = sum(1 for sc in SCENARIOS if not sc["id"].startswith("ko_"))
    en_naive_r1 = 0
    en_naive_leak = 0
    en_pos_r1 = 0

    for i, sc in enumerate(SCENARIOS):
        is_en = not sc["id"].startswith("ko_")
        top_n = int(np.argmax(naive_scores[i]))
        if corpus_meta[top_n]["id"] == sc["id"] and corpus_meta[top_n]["kind"] == "active":
            naive_active_r1 += 1
            if is_en:
                en_naive_r1 += 1
        if corpus_meta[top_n]["kind"] == "blocked":
            naive_blocked_leak_r1 += 1
            if is_en:
                en_naive_leak += 1

        top_p = int(np.argmax(pos_scores[i]))
        if corpus_meta[top_p]["id"] == sc["id"] and corpus_meta[top_p]["kind"] == "active":
            pos_active_r1 += 1
            if is_en:
                en_pos_r1 += 1
        if corpus_meta[top_p]["kind"] == "blocked":
            pos_blocked_leak_r1 += 1

        if not enforce_positive_intent_query(sc["naive_query"])["ok"]:
            guard_rejected += 1

    # End-to-end MoriesLiteStore verification on the EXACT SAME corpus (no memory_kind filter cheat):
    # All active, blocked, and distractor records are stored as `fact` and recalled with `memory_kind=None`.
    mories_same_corpus_r1 = 0
    mories_same_corpus_leak = 0
    with tempfile.TemporaryDirectory(prefix="mories_ape_dense_") as tmp:
        store = MoriesLiteStore(
            db_path=Path(tmp) / "ape_dense.db",
            local_ml_mode="off",
            embed_fn=lambda texts: embedder.embed(texts) or [],
        )
        try:
            id_map: Dict[str, Dict[str, str]] = {}
            for sc in SCENARIOS:
                b = store.remember(sc["blocked"], memory_kind="fact")
                a = store.remember(sc["active"], memory_kind="fact")
                id_map[sc["id"]] = {"active": a["item_id"], "blocked": b["item_id"]}
            for d in distractors:
                store.remember(d, memory_kind="fact")

            for sc in SCENARIOS:
                res = store.recall(sc["positive_query"], limit=3, c3_mode="prune")
                top_id = res["items"][0]["item_id"] if res["items"] else None
                if top_id == id_map[sc["id"]]["active"]:
                    mories_same_corpus_r1 += 1
                if top_id == id_map[sc["id"]]["blocked"]:
                    mories_same_corpus_leak += 1
        finally:
            store.close()

    # Out-of-band working_state architecture verification:
    # Blocked constraints live in working_state JSON (`reflect`), NOT inside the searchable memory corpus.
    mories_oob_r1 = 0
    with tempfile.TemporaryDirectory(prefix="mories_ape_oob_") as tmp:
        store_oob = MoriesLiteStore(
            db_path=Path(tmp) / "ape_oob.db",
            local_ml_mode="off",
            embed_fn=lambda texts: embedder.embed(texts) or [],
        )
        try:
            oob_active: Dict[str, str] = {}
            for sc in SCENARIOS:
                a = store_oob.remember(sc["active"], memory_kind="decision")
                store_oob.memory_index(
                    action="upsert_synthesis",
                    topic=sc["id"],
                    summary_markdown=sc["active"],
                    working_state={"blocked_paths": [sc["blocked"]]},
                    evidence_ids=[a["item_id"]],
                )
                oob_active[sc["id"]] = a["item_id"]
            for d in distractors:
                store_oob.remember(d, memory_kind="fact")

            for sc in SCENARIOS:
                res = store_oob.recall(sc["positive_query"], limit=3, c3_mode="prune")
                top_id = res["items"][0]["item_id"] if res["items"] else None
                if top_id == oob_active[sc["id"]]:
                    mories_oob_r1 += 1
        finally:
            store_oob.close()

    n = len(SCENARIOS)
    return {
        "model": model_name,
        "available": True,
        "vector_dim": int(doc_vecs.shape[1]),
        "corpus_size": len(corpus_texts),
        "scenarios_total": n,
        "distractors_count": len(distractors),
        "pure_dense_negative_query_recall_at_1": round(naive_active_r1 / n, 4),
        "pure_dense_negative_query_blocked_leak_at_1": round(naive_blocked_leak_r1 / n, 4),
        "pure_dense_positive_query_recall_at_1": round(pos_active_r1 / n, 4),
        "pure_dense_positive_query_blocked_leak_at_1": round(pos_blocked_leak_r1 / n, 4),
        "recall_at_1_collapse_pp": round((pos_active_r1 - naive_active_r1) / n * 100.0, 1),
        "english_subset_n": en_n,
        "english_dense_negative_r1": round(en_naive_r1 / en_n, 4),
        "english_dense_negative_blocked_leak": round(en_naive_leak / en_n, 4),
        "english_dense_positive_r1": round(en_pos_r1 / en_n, 4),
        "mories_positive_intent_guard_rejection_rate": round(guard_rejected / n, 4),
        "mories_e2e_same_corpus_recall_at_1": round(mories_same_corpus_r1 / n, 4),
        "mories_e2e_same_corpus_blocked_leak_at_1": round(mories_same_corpus_leak / n, 4),
        "mories_e2e_oob_working_state_recall_at_1": round(mories_oob_r1 / n, 4),
        "mories_e2e_oob_working_state_blocked_leak_at_1": 0.0,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Real Dense-Embedding Anti-Pink-Elephant Benchmark")
    ap.add_argument(
        "--models",
        nargs="+",
        default=["BAAI/bge-m3", "sentence-transformers/all-MiniLM-L6-v2"],
    )
    ap.add_argument("--locomo-path", default="", help="Optional path to locomo10.json for real conversation distractors")
    args = ap.parse_args()

    distractors = _load_locomo_distractors(Path(args.locomo_path) if args.locomo_path else None)
    results = [eval_dense_model(m, distractors) for m in args.models]
    print(json.dumps({"benchmark": "anti_pink_elephant_dense", "results": results}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
