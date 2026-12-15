# Mories Lite Architecture

## 1. Design Thesis: Separate the System of Record from LLM Reasoning

An LLM context window is volatile working RAM, not a System of Record (SoR).
Mories Lite isolates memory governance outside the reasoning loop in a single deterministic SQLite WAL file (`PRAGMA secure_delete=ON`, `BEGIN IMMEDIATE` write serialization, optional per-item `AES-256-GCM` DEK encryption, and `PRAGMA wal_checkpoint(TRUNCATE)` on cryptographic erasure).

```
┌─────────────────────────────────────────────────────────────────────┐
│                        AI Agent / Harness                           │
│  (Reasoning, Planning, Update Extraction — Model-Agnostic)          │
└──────────────┬──────────────────────────┬───────────────────────────┘
               │ Positive-Intent Recall   │ 0-Token Pull Hooks
               │ + Split-Conformal Certify│ (HMAC-SHA256 + manual-ack)
               ▼                          ▼
┌─────────────────────────────────────────────────────────────────────┐
│                      Mories Lite (SQLite WAL)                       │
│  ┌────────────────────┐  ┌────────────────────┐  ┌───────────────┐  │
│  │ Active Memory      │  │ Knowledge Base     │  │ Agent State   │  │
│  │ fact / decision    │  │ corpus (RAM BM25 + │  │ working_state │  │
│  │ Bi-Temporal DAG    │  │ RRF + Reranker)    │  │ (Out-of-Band) │  │
│  │ SUPERSEDES/CONFLICT│  └────────────────────┘  └───────────────┘  │
│  └────────────────────┘  ┌────────────────────┐  ┌───────────────┐  │
│  ┌────────────────────┐  │ Episode History    │  │ Event Hooks   │  │
│  │ Split-Conformal    │  │ experience/session │  │ SQL Pushdown  │  │
│  │ NLI Gate (α≤0.01)  │  │ + DEK Crypto Shred │  │ + flock Ack   │  │
│  └────────────────────┘  └────────────────────┘  └───────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
```

## 2. Four-Way Taxonomy

1. **Active Memory (`fact`, `decision`)**: Canonical statements representing current operational truth. Updated via explicit versioned edges (`supersedes_item_id`, `contradicts_item_id`, `revoke_item`, `shred_item`).
2. **Knowledge Base (`corpus` lane)**: Longer source passages (specs, papers, wikis) indexed by RAM-only Okapi BM25 + optional dense RRF + Cross-Encoder reranking (`corpus_rag.py`) so encrypted mode never writes plaintext inverted indexes to disk.
3. **Conversation History (`experience`, `lite_sessions`)**: Chronological logs separated by `memory_kind="experience"` and isolated by `agent_id`, `session_id`, `conversation_id`, and fail-closed `visibility` (`shared_local` | `agent_private` | `conversation_private`).
4. **Agent State (`working_state` JSON)**: Mutable operational state (`current_state`, `discovered_rules`, `blocked_paths`, `next_actions`) stored out-of-band in topic checkpoints (`memory_index(action="upsert_synthesis" | "reflect")`). Never concatenated into retrieval queries.

## 3. Anti-Pink-Elephant Guard & Hybrid Retrieval (`store.py`, `c3_gate.py`)

Dense neural embeddings encode semantic proximity rather than logical negation. On real `BAAI/bge-m3` (1024-dim) and `all-MiniLM-L6-v2` (384-dim) vectors, appending negative/exclusion clauses collapses Recall@1 by **70.8–95.8 pp** and leaks blocked documents into Rank #1 in **95.8–100%** of queries.

Mories Lite prevents this structurally:
- `enforce_positive_intent_query()` rejects negative/exclusion phrasing fail-closed when `c3_mode != "off"`.
- Blocked paths live strictly inside `working_state`, fetched out-of-band via `reflect`.
- Hybrid retrieval combines L2-normalized dense cosine similarity (`0.78`) with lexical overlap (`0.22`) when embeddings are present, and falls back deterministically to lexical scoring when embeddings are off.

## 4. Bi-Temporal Belief Revision & C3 Active-Edge Pruning

Every item carries both `valid_time` and transaction timestamps (`created_at`, `revoked_at`).
- **Active Recall (`c3_mode="prune"` / `"prune_and_hydrate"`)**: Prunes any item with an active incoming `SUPERSEDES` edge, flags active `CONTRADICTS` peers as `CONFLICT_HOLD`, and optionally hydrates the replacement peer from the state-DAG projection. On all 78 `LongMemEval-S` `knowledge-update` chains, this reduces Top-5 stale pre-update session leakage from **87.2% to 0%**.
- **Point-in-Time Audit (`as_of`)**: Reconstructs the exact item and relation snapshot at `created_at <= as_of < revoked_at` (85.9% pre-update recovery on `LongMemEval-S`).

## 5. Distribution-Free Split-Conformal Grounding (`conformal.py`)

`SplitConformalVerifier` implements finite-sample Split-Conformal calibration (`q_hat = k-th order statistic` with `k = ceil((n+1)(1-alpha))`) over either:
- 1-logit Cross-Encoders (`BAAI/bge-reranker-v2-m3`), or
- 3-class NLI models (`MoritzLaurer/DeBERTa-v3-base-mnli-fever-anli`, using `entailment - max(non-entailment)` log-odds).

Before calling the neural verifier, `store.certify()` fails closed on `exp/*` draft namespaces, empty `evidence_ids`, missing/revoked/invisible items, superseded items, and contradicted items. Every atomic clause in a claim must exceed `q_hat`; otherwise `certify()` abstains (`certified=False`).

## 6. Cryptographic Erasure & 0-Token Pull Hooks

- **DEK Crypto-Shredding & Optional External KEK Wrapping**: In `crypto_enabled=True` mode, every item/topic/handoff encrypts content with a dedicated `AES-256-GCM` data encryption key (DEK) and disables in-memory plaintext caches and dense vector storage. `shred_item()` / `forget_subject(..., confirmed=True)` destroys the DEKs, scrubs rows with `PRAGMA secure_delete=ON`, and executes `PRAGMA wal_checkpoint(TRUNCATE)` — leaving **0 plaintext bytes** across `.db`, `.db-wal`, and `.db-shm`. For at-rest confidentiality against active `.db` file exfiltration, supply a 32-byte external KEK via `MORIES_LITE_KEK_B64` or `kek_bytes=` so `lite_deks.key_bytes` is itself AES-256-GCM wrapped (`KEK1:`).
- **0-Token Pull Hooks (`hooks.py`, `hook_waiter.py`)**: Zero-plaintext metadata payloads (`<= 4096B`, recursive forbidden-key check) signed with HMAC-SHA256, verified in both `sqlite` and `http` modes, SQL `WHERE` consumer filter pushdown, matched-seq cursor separation (`next_seq = max(matched seq)`), and `fcntl.flock`-guarded `--cursor-mode manual-ack` / `--ack-seq`.

## 7. 0-LLM Deterministic Self-Auditing & Markdown Wiki View (`dream_audit.py`, `collab_conflict.py`, `wiki_export.py`)

- **Deterministic + Opt-In NLI Self-Auditing (`dream_audit.py`)**: Extracts clause-level structured specs (ports incl. `:80`/`:443`, timeouts/durations, byte sizes, numeric units, versions, cloud regions) and directional/polarity flips in `O(N)` pre-extraction, scoped by entity/feature subjects with Korean Josa normalization so unrelated services and distinct subfeatures do not false-positive. Default mode runs at 0 LLM tokens; opt-in `--nli` invokes a local offline 3-class NLI model (`DeBERTa-v3`) to catch pure semantic contradictions (`auto_mutated=False`).
- **Multi-Agent Fail-Closed Resolution (`collab_conflict.py`)**: Supports `authority_weighted_quorum`, `bitemporal_recency_nli`, and `strict_human_escalation`. Protected anchors (`ConstitutionalAnchor`, `FlashbulbMemory`) always escalate to `escalate_human_review`, and every proposal emits a 0-PII `<= 4096B` handoff payload validated by `hooks.validate_zero_pii_event`.
- **Markdown Wiki View (`wiki_export.py`)**: Projects the SQLite WAL Source of Record into deterministic Markdown (`INDEX.md`, `ACTIVE_DECISIONS.md`, `WORKING_STATE.md`, `CONFLICTS.md`, `EXPERIENCES.md`, `topics/<topic>.md`) via atomic file writes. Humans get Obsidian/GitHub readability while agents retain bi-temporal SQLite guarantees.
- **Built-In SQLite FTS5 & Seamless Lite → Full Migration (`store.py`, `migration.py`)**: Plaintext mode maintains a built-in `lite_items_fts` (FTS5 BM25) table automatically synced on writes/revocations/shreds (strictly disabled in `crypto_enabled=True` mode). `export_bundle_to_file` / `import_bundle_into_lite` / `migrate_bundle_to_full` (and 1-command `mories-lite migrate --from-project <slug> --to-full <url>`) provide SHA-256-verified backup/restore and idempotent 3-step promotion (`ingest -> sync -> promote` + relation & `working_state` replay) into Mories Full.

## 8. Per-Project Isolation, 0-LLM Lifecycle Priming & Hardened MCP Boundaries (`projects.py`, `lifecycle.py`, `mcp_server.py`)

- **Deterministic Per-Project DB Layout (Zero `catalog.db`)**: Repositories isolate into `~/.mories/lite/projects/<slug>.db` alongside global `~/.mories/lite/personal.db`, keeping all bi-temporal `SUPERSEDES`/`CONTRADICTS` edges, `as_of` snapshots, and GDPR `forget_subject()` erasures strictly atomic within a single SQLite WAL file. Routing resolves deterministically via explicit `--db-path` / `MORIES_LITE_DB_PATH` -> `--project` / `MORIES_LITE_PROJECT` -> user-owned `0600` `~/.mories/lite/bindings.json` (never trusting repo-local config files) -> `personal.db`. MCP tools enforce an LRU engine pool (`<= 4`) and refuse auto-creating arbitrary uninitialized project DBs.
- **0-LLM Lifecycle Helpers (`prime`, `pre-compact`, `setup`, `compact`, `promote`)**:
  - `mories-lite prime` renders C3-pruned active truth, out-of-band `working_state`, and a separate `[Personal Guardrails]` section (zero cross-DB BM25 score fusion) inside `<untrusted_recalled_memory>` framing with XML tag breakout, ANSI, C1, bidi, and Unicode-tag sanitization, failing closed on `crypto_enabled=True` DBs unless `--allow-plaintext-stdout` is passed.
  - `mories-lite pre-compact` emits a deterministic checkpoint reminder + 0-LLM conflict count without auto-dumping raw transcripts.
  - `mories-lite compact` executes strictly In-DB maintenance (`PRAGMA wal_checkpoint(TRUNCATE)`, `VACUUM`, `PRAGMA optimize`, FTS5 `optimize`, and opt-in pruning of acked inbox / closed sessions) without splitting lineage.
  - `mories-lite promote` performs idempotent single-user copying (`projects/<slug>.db -> personal.db`), failing closed on `crypto_enabled=True -> False` downgrades and private visibilities.
- **Hardened MCP & Verification Boundaries**: Preserves exact 7 MCP tools; enforces server-pinned `MORIES_LITE_AGENT_ID` against cross-agent `viewer_agent_id`/`agent_id` spoofing; fails closed on encrypted MCP `wiki_export`/`export` unless `MORIES_LITE_MCP_ALLOW_PLAINTEXT_EXPORT=1`; enforces fail-closed `KEK + crypto_enabled=False`, calibration `model_name`/`pair_order` matching, `O_NOFOLLOW | O_NONBLOCK` file reads, and ancestor/sidecar symlink rejection across memory, calibration, bindings, and hooks paths.
