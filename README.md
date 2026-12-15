<div align="center">

# Mories Lite

**Self-Auditing, Verifiable Bi-Temporal Agent Memory System of Record**  
*SQLite WAL + FTS5 Under the Hood · Human-Readable Markdown Wiki View on Demand · Zero Docker*

[![PyPI](https://img.shields.io/pypi/v/mories-lite.svg)](https://pypi.org/project/mories-lite/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://github.com/JungKiBong/mories-lite/blob/main/LICENSE)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://github.com/JungKiBong/mories-lite/blob/main/pyproject.toml)
[![Zero Docker](https://img.shields.io/badge/Runtime-Zero_Docker_%C2%B7_Stdlib_Core-059669)](#30-second-quickstart)
[![Tests](https://img.shields.io/badge/Tests-33_Passed_%C2%B7_Pure_Stdlib-16a34a)](https://github.com/JungKiBong/mories-lite/blob/main/tests/test_oss_mories_lite.py)
[![MCP](https://img.shields.io/badge/MCP-7_Tools_Stdio-7c3aed)](#mcp--agent-skill-setup)

**[English](https://github.com/JungKiBong/mories-lite/blob/main/README.md)** · **[한국어 (Korean)](https://github.com/JungKiBong/mories-lite/blob/main/README_KO.md)** · **[Architecture](https://github.com/JungKiBong/mories-lite/blob/main/docs/ARCHITECTURE.md)** · **[Agent Skill](https://github.com/JungKiBong/mories-lite/blob/main/skills/mories-lite/SKILL.md)** · **[Technical Deep-Dive (KO)](https://github.com/JungKiBong/mories-lite/blob/main/docs/BLOG_DRAFT_KO.md)**

</div>

---

<p align="center">
  <img src="https://raw.githubusercontent.com/JungKiBong/mories-lite/main/assets/demo.gif" alt="Mories Lite Interactive Terminal Demo" width="960" />
</p>

## Why Mories Lite?

Existing agent memory libraries (Mem0, Zep/Graphiti, Letta, LLM-Wiki) popularized persistent retrieval, temporal graphs, and Markdown notes. In real long-horizon and enterprise deployments, **five production failure modes** still break agents silently:

| Production Failure Mode | Typical Append-Only RAG / Markdown Wiki | **Mories Lite (Apache-2.0)** |
|---|---|---|
| **1. Pink-Elephant Dense Collapse** | Appending `blocked_paths` / *"avoid port 8080"* into dense queries pulls blocked docs to Rank #1 (**`-70.8` to `-95.8 pp` Recall@1 drop**) | Out-of-band `working_state` JSON + Fail-Closed **Positive-Intent Query Guard** (**`100.0%` R@1 / `0.0%` leak** on `bge-m3`) |
| **2. Stale Pre-Update Leakage** | Append-only dense retrieval leaks superseded pre-update sessions in **`87.2%`** of `LongMemEval-S` Top-5 contexts | Bi-temporal `SUPERSEDES` + **C3 `prune_and_hydrate`** (**`89.7%`** latest-clean Top-5, **`0%`** stale leak, **`85.9%` `as_of`** rollback) |
| **3. Uncalibrated Hallucinated Claims** | Injects Top-K passages with no statistical FP bound (**`18.0%` FP** uncalibrated on LoCoMo-10) | Finite-sample **Split-Conformal NLI Gate (`certify`)** at `α=0.01` (**`0.5%` empirical FP**, **`97.7%` precision** with `DeBERTa-v3`) |
| **4. Silent Spec Drift & Multi-Agent Clobbering** | Conflicting specs pile up across agents; raw Markdown wikis drift with zero audit trail | **0-LLM Deterministic Self-Audit (`mories-lite audit`)** (`100%` precision, opt-in `--nli`) + Fail-Closed `collab_conflict` (`auto_mutated=False`) + **Markdown Wiki View** (`wiki-export`) |
| **5. Forensic Erasure & Polling Token Tax** | SQLite `DELETE` leaves plaintext remnants on disk; LLM cron polling burns idle tokens & loses events on crash | Per-item **AES-256-GCM DEK Crypto-Shredding** (**`0` raw disk bytes** + optional `MORIES_LITE_KEK_B64` KEK wrap) + **0-Token HMAC Pull Hooks** (**`1.0 ms`** SQL pushdown, `flock` `manual-ack`) |

---

## Real Empirical Benchmarks (Public Datasets + Real Neural Models)

<p align="center">
  <img src="https://raw.githubusercontent.com/JungKiBong/mories-lite/main/assets/benchmarks.png" alt="Mories Lite Real Empirical Benchmarks" width="960" />
</p>

All results below were measured directly on Apple Silicon (`mps`) using **real neural models** and **public benchmarks** (`LoCoMo-10` ACL 2024, `LongMemEval-S` ICLR 2025). Raw JSON artifacts are committed under [`benchmarks/results/`](https://github.com/JungKiBong/mories-lite/tree/main/benchmarks/results).

### 1. Real Dense Anti-Pink-Elephant Collapse ([`bench_anti_pink_elephant_dense.py`](https://github.com/JungKiBong/mories-lite/blob/main/benchmarks/bench_anti_pink_elephant_dense.py))
*24 EN+KO engineering constraint scenarios + 80 real LoCoMo-10 conversation distractors (`corpus_size = 128`).*

| Embedding Model | Dim | Pure Dense Negative-Clause R@1 (Leak) | Pure Dense Positive-Intent R@1 | Collapse | Mories Lite Same-128-Doc R@1 (Leak, No Filter) | Mories Lite Out-of-Band `working_state` R@1 (Leak) |
|---|---:|---:|---:|---:|---:|---:|
| **`BAAI/bge-m3`** | 1024 | 0.0% (**100.0%**) | 95.8% | **-95.8 pp** | **100.0%** (**0.0%**) | **100.0%** (**0.0%**) |
| **`all-MiniLM-L6-v2`** | 384 | 4.2% (**95.8%**) | 75.0% (EN 85.0%) | **-70.8 pp** | 75.0% (16.7%) | **95.8%** (**0.0%**) |

> **Scope & Honesty Note:** Measures the worst-case dense retrieval collapse when an agent serializes `blocked_paths` or negative clauses (*"avoid X"*) into dense queries. On the identical 128-doc corpus with **no `memory_kind` filter**, English-only `MiniLM` still leaks blocked items `16.7%` under positive queries — illustrating why keeping `blocked_paths` out-of-band in `working_state` (`0.0%` leak, `95.8%` R@1) works together with the Fail-Closed Positive-Intent Guard (`100%` negative-query rejection).

### 2. Split-Conformal NLI Grounding on Public LoCoMo-10 ([`bench_conformal_locomo.py`](https://github.com/JungKiBong/mories-lite/blob/main/benchmarks/bench_conformal_locomo.py))
*600 scored real LoCoMo-10 evidence–claim pairs drawn from an 800-pair pool (strict 50/50 split, zero leakage): `n_cal = 200` hard negatives (`200` calibration positives unused), `n_test = 200` grounded positives + `200` hard negatives from the same conversation.*

| Verifier Model | Setting | Threshold | Test Empirical FP | Grounded Recall | Precision | Abstention |
|---|---|---:|---:|---:|---:|---:|
| `BAAI/bge-reranker-v2-m3` | Uncalibrated (`score > 0`) | `0.0000` | 18.0% (36/200) | 65.0% | 78.3% | 58.5% |
| `BAAI/bge-reranker-v2-m3` | Split-Conformal (`α = 0.05`) | `3.7931` | 2.0% (4/200) | 24.0% | 92.3% | 87.0% |
| `BAAI/bge-reranker-v2-m3` | **Split-Conformal (`α = 0.01`)** | `5.0056` | **0.5% (1/200)** | 8.0% | 94.1% | 95.8% |
| `DeBERTa-v3-base-mnli-fever-anli` | Uncalibrated (`log-odds > 0`) | `0.0000` | 5.0% (10/200) | 48.0% | 90.6% | 73.5% |
| `DeBERTa-v3-base-mnli-fever-anli` | Split-Conformal (`α = 0.05`) | `-0.4084` | 5.5% (11/200) | 50.5% | 90.2% | 72.0% |
| `DeBERTa-v3-base-mnli-fever-anli` | **Split-Conformal (`α = 0.01`)** | `3.3555` | **0.5% (1/200)** | **21.0%** (**2.6×**) | **97.7%** | 89.3% |

### 3. Public LongMemEval-S `knowledge-update` Belief Revision ([`bench_longmemeval_updates.py`](https://github.com/JungKiBong/mories-lite/blob/main/benchmarks/bench_longmemeval_updates.py))
*All **78 `knowledge-update` questions** (**3,706 real conversation sessions**) from ICLR 2025 `LongMemEval-S`, encoded with `BAAI/bge-m3` (1024-dim).*

| Metric (n = 78 multi-session update chains) | Result |
|---|---:|
| Pure Dense `bge-m3` Recall@5 (any answer session / latest session) | 96.2% / 89.7% |
| Pure Dense `bge-m3` Recall@1 (**latest updated session**) | **55.1%** |
| **Append-Only Dense Top-5 Stale Pre-Update Session Leak Rate** | **87.2%** (68/78) |
| **Mories Lite C3 Pruned Latest-Clean Top-5 Rate** (`SUPERSEDES`, 0% stale leak) | **89.7%** (70/78) |
| **Mories Lite `as_of` Pre-Update Transaction-Time Recovery Rate** (Top-5) | **85.9%** (67/78) |

> **Scope & Honesty Note:** Pure dense scans all 3,706 sessions (`89.7%` latest Top-5, `87.2%` stale leak). The `MoriesLiteStore` C3 pass evaluates the Top-10 dense pool + gold update chain (`~10–12` sessions/question) using **Oracle gold `SUPERSEDES` edges**, preserving `89.7%` latest Top-5 while dropping stale leakage to `0%` (`as_of` evaluates transaction-time `created_at <= as_of` rollback). Automated LLM update extraction is intentionally decoupled from the SoR; for deterministic 0-LLM operational hygiene, use `mories-lite audit`.

### 4. Forensic Erasure, 0-Token Pull Hooks & Built-In FTS5 Scaling ([`bench_enterprise_reality.py`](https://github.com/JungKiBong/mories-lite/blob/main/benchmarks/bench_enterprise_reality.py))

| Check | Naive Baseline | **Mories Lite** |
|---|---|---|
| Raw disk plaintext canary remnants across `.db` / `-wal` / `-shm` | **1 remnant** in `naive_plain.db` | **`0` bytes** before & after `forget_subject(..., confirmed=True)` |
| 1,000-event ring: SQL pushdown behind 999 noise events | Full-page scan / drift | Hit in **`1.0 ms`**, idle watermark `0`, **`0` idle LLM tokens** |
| Crash before ack (`--cursor-mode manual-ack`) & SQLite tamper | Event loss / silent accept | At-least-once replay (`flock` `--ack-seq`) · Tamper rejected **Fail-Closed** |
| Built-in SQLite **FTS5** + **Bilingual BM25** recall (`v0.7.0`, EN/KO Josa, tech IDs, canonical `decision`/`fact` priority, 0-bit private-item isolation) | Raw `.md` BM25: `44.4%` R@1, `100%` stale leak | **`100%` R@1** (`9/9` @ 50 & 500 daily logs), **`0%` stale leak**, **`0.56 ms`** @ 5k items (`write_5k = 2.03s`) |

---

## New in `v0.9.0`: Shareable Knowledge Pack Standard (`mories-lite pack`) & Agent Auto-Install Skill

- **One-Command GitHub / HTTPS / Local Knowledge Packs (`mories-lite pack`)**: Standardizes portable knowledge packs (`mories.knowledge_pack.v1` `manifest.json` + clean `VACUUM`ed `pack.db` or SHA-256-sealed `pack.bundle.json` + `README.md` stub) so teams and researchers can publish memory packs on GitHub and any CLI-capable AI agent can safely verify and install them from a single URL:
  - `mories-lite pack create`: Exports **only** `active` + `shared_local` canonical knowledge (`decision`/`fact`/`synthesis`) into a brand-new `VACUUM`ed single-file SQLite DB (automatically excluding `personal.db`, private/revoked/freelist residue, `-wal`/`-shm` sidecars, and by default excluding `working_state` checkpoints and `experience` logs; encrypted stores fail closed unless `--allow-plaintext-export`). Supports opt-in handover & cherry-picking flags: `--include-experience`, `--include-working-states`, `--exclude-superseded`, `--exclude-external-packs`, `--doc-types`, `--include-tags`, and `--include-ids`.
  - **Read-Only Visual Pack & Vault Migration Composer in `mories-lite ui`**: Humans can visually check specific memories or filters, preview local Obsidian / LLM-Wiki / R&D folders client-side (`webkitdirectory`, zero bytes uploaded, auto-profile detection), and 1-click copy POSIX single-quoted CLI commands or Agent prompts for **Export (`pack create`)**, **Import (`pack verify` → `--dry-run` → `pack install`)**, and **0-LLM Vault Migration (`pipeline` / `import-graph`)** — all while keeping the dashboard strictly read-only (zero write endpoints, zero CSRF).
  - `mories-lite pack verify <github-url-or-path>` & `mories-lite pack install <github-url-or-path>`: Supports GitHub repo/tree/blob URLs, raw HTTPS `manifest.json`/`.bundle.json`, and SHA-256-pinned `.db` URLs with **HTTPS-only**, **pinned public-IP SSRF & DNS-rebinding defense**, **validated redirect cap**, **bounded streaming downloads**, **`manifest_sha256` + `artifact.sha256` + `size_bytes` enforcement**, **`--dry-run` preview**, `pack:<name>` provenance tagging, and post-install 0-LLM conflict audit.
  - `mories-lite pack list`: Lists installed external knowledge packs and per-pack document/item counts.
- **Upgraded [`skills/mories-lite/SKILL.md`](https://github.com/JungKiBong/mories-lite/blob/main/skills/mories-lite/SKILL.md)**: Equips coding agents (Claude Code, Codex, Cursor, Antigravity) with the complete `v0.9.0` discipline — GitHub pack verification/dry-run/install, `tag="pack:..."` / `doc_type` / `expand_hops` graph search, and mandatory `source_file:line_start-line_end` provenance citations.

## `v0.8.0`: Shareable `.db` Merging (`merge-db`) & Local Read-Only Web Dashboard (`ui`)

- **Safe `.db` & JSON Knowledge Pack Sharing (`merge-db`, `import --source-pack`)**: Merge a company or colleague's Mories Lite `.db` strictly read-only (`?mode=ro`, `PRAGMA query_only=ON`, `PRAGMA trusted_schema=OFF`, `shared_local`-only, encrypted source DBs fail closed) or import SHA-256-sealed JSON packs — preserving `SUPERSEDES`/`CONTRADICTS`/`RELATED_TO` edges, tagging every item with `source_pack` + `pack:<name>` + `imported_from_db_sha256`, namespacing imported `working_state` under `pack/<name>/...`, scrubbing sensitive attributes, and running a post-merge 0-LLM conflict audit against your local knowledge (`auto_mutated=False`).
- **Local Read-Only Memory Dashboard & Search UI (`mories-lite ui`)**: Pure-stdlib `127.0.0.1` loopback-only web UI (zero external CDNs, `GET`/`HEAD` read-only, DNS-rebinding `Host` guard, strict CSP, `textContent`-only DOM rendering, crypto DB fail-closed) showing project KPIs, `doc_type`/`memory_kind`/relation distributions, shared packs, 0-LLM conflicts, and live EN/KO BM25 search with `doc_type`/`tag`/`C3`/`expand_hops=1..2` graph expansion and full provenance cards.

## New in `v0.7.0`: General & R&D Knowledge Graph, Auto-Extraction & 0-LLM Migration

Mories Lite `v0.7.0` works out of the box as both an **AI agent memory SoR** and a **general-purpose / R&D Markdown & plain-text knowledge base** (papers, patents, specs, engineering reports, meeting logs, Obsidian vaults, `CLAUDE.md`) — with **zero LLMs and zero mandatory third-party dependencies**:

- **Default Bilingual Okapi BM25 + Canonical Ranking**: Replaces flat overlap with viewer-scoped Okapi BM25 (EN/alphanumeric tech IDs like `ISO-26262`/`v2.84`, Korean/CJK 2-grams + Josa particle stripping, State-vs-Episode canonical priority so canonical decisions/specs outrank hundreds of newer daily logs, and 0-bit private-item isolation on `shared_local`-only FTS5).
- **Zero-Frontmatter Auto-Extraction (`--profile rd|obsidian|llm-wiki|claude-md`)**: Deterministically extracts `doc_type` (`paper`/`patent`/`report`/`decision`/`knowledge`/`history`/`log`), inline `#tags`, `Key: Value` & Markdown 2-col properties, **multi-column tables** (`metadata.tables`), **LaTeX equations** (`$$...$$`, `\begin{equation}`, inline math → `metadata.formulas`), **physical measurements with units** (`8.4 mS/cm`, `520°C`, `215 mAh/g` → `metadata.measurements`), **figure/chart references** (`![Fig. 3](...)` → `metadata.figures`), **DOI / arXiv / patent / standard IDs**, and **exact `source_file`, `line_start`–`line_end`, `page` provenance** — with **block-safe chunking** that never splits tables or LaTeX blocks across chunk boundaries.
- **`RELATED_TO` Knowledge Graph + `expand_hops=1..2` Recall**: Automatically links `[[WikiLink]]`, intra-vault Markdown links `[ref](../papers/foo.md)`, shared identifiers, and shared rare tags into `RELATED_TO` edges (strictly isolated from `SUPERSEDES`/`CONTRADICTS` C3 pruning), and returns connected neighbors in `related_items` alongside `doc_type`/`tag` filters.
- **0-LLM Migration Pipeline & Offline Graph Interop**: One-command idempotent `import-wiki` / `import-graph` / `export-graph` / `pipeline` supporting Obsidian, LLM-Wiki, `CLAUDE.md` (auto-routing negative constraints to `working_state.blocked_paths`), Neo4j APOC JSONL, Cypher (`.cypher`), GraphML (DTD/XXE-hardened), and JSON-LD — with zero runtime Neo4j drivers.

---

## 30-Second Quickstart

### Installation

```bash
# Core (Zero Docker, Zero mandatory third-party deps — pure Python 3.10+ stdlib)
pip install mories-lite

# Optional extras:
pip install "mories-lite[mcp]"       # 7-tool stdio FastMCP server
pip install "mories-lite[crypto]"    # AES-256-GCM DEK crypto-shredding + external KEK wrapping
pip install "mories-lite[local-ml]"  # Local offline bge-m3 + DeBERTa-v3 / bge-reranker-v2-m3
pip install "mories-lite[dev]"       # Pytest test suite

# Zero-install MCP server via uvx:
uvx --from "mories-lite[mcp]" mories-lite serve
```

### Python SDK (10 Lines)

```python
from mories_lite import MoriesLiteStore, audit_store_conflicts, export_markdown_wiki

store = MoriesLiteStore("~/.mories/lite/mories_lite.db", local_ml_mode="off")

v1 = store.remember("Billing gateway listens on port 8080", memory_kind="decision", valid_time="2026-01-01T00:00:00Z")
v2 = store.remember("Billing gateway enforces TLS 1.3 on port 9443", memory_kind="decision",
                    valid_time="2026-03-01T00:00:00Z", supersedes_item_id=v1["item_id"])

# Bi-temporal C3 recall prunes v1 and hydrates v2 (0% stale leak)
res = store.recall("Billing gateway port", c3_mode="prune_and_hydrate")

# 0-LLM deterministic self-audit + Obsidian/GitHub Markdown Wiki View
audit = audit_store_conflicts(store, auto_link_contradicts=True)
export_markdown_wiki(store, "./memory-wiki", include_superseded=True)
store.close()
```

### CLI Workflows

```bash
# 1) Initialize per-project isolated DB & bind workspace (zero catalog.db)
mories-lite project init my-app --bind-cwd
mories-lite projects

# 2) Automatic 0-LLM Turn-0 Priming & PreCompact Hooks (Claude Code / Cursor / Codex)
mories-lite setup claude-code --project my-app
mories-lite prime --project my-app            # Untrusted-framed SessionStart context (<50ms, 0 LLM tokens)
mories-lite pre-compact --project my-app      # Checkpoint reminder + 0-LLM conflict alert

# 3) Audit, Markdown Wiki View, Promote & In-DB Compact
mories-lite audit --project my-app --auto-link
mories-lite audit --project my-app --nli      # Opt-in offline DeBERTa-v3 semantic conflict check
mories-lite wiki-export --project my-app --out ./memory-wiki --include-superseded
mories-lite promote <item_id> --from-project my-app   # Idempotent local copy -> personal.db
mories-lite compact --project my-app --prune-acked-inbox --prune-closed-sessions

# 4) 0-LLM Migration Pipeline, Shareable Knowledge Packs (`v0.9.0`) & Local Web Dashboard
mories-lite import-wiki --dir ./my-obsidian-wiki --project my-app --dry-run
mories-lite pipeline --from-wiki ./my-rd-docs --profile rd --project my-rd --wiki-out ./clean-wiki --graph-out ./rd_graph.cypher
mories-lite import-wiki --dir ./CLAUDE.md --profile claude-md --project my-app
mories-lite import-graph --in ./neo4j_apoc.jsonl --project my-app
mories-lite export-graph --project my-app --format cypher --out ./mories_graph.cypher
mories-lite pack create --out ./dist/company-rd-pack --name company-rd --project my-rd --title "Company R&D Pack"
mories-lite pack verify https://github.com/your-org/company-rd-pack
mories-lite pack install https://github.com/your-org/company-rd-pack --project my-rd --dry-run
mories-lite pack install https://github.com/your-org/company-rd-pack --project my-rd
mories-lite pack list --project my-rd
mories-lite merge-db --from ./company_rd.db --project my-rd --source-pack company-rd --dry-run
mories-lite ui --project my-rd --port 18480 --open

# 5) 0-Token Pull Hooks CLI (separate mories_event_hooks.sqlite3 bus)
mories-lite hook register --name team-bus --event-types agent_handoff
mories-lite hook list

# 6) 1-Command Split-Conformal Calibration & Direct Project -> Mories Full Upgrade
mories-lite calibrate --negatives ./domain_negatives.jsonl \
  --out ~/.mories/lite/calibration.json \
  --model MoritzLaurer/DeBERTa-v3-base-mnli-fever-anli
mories-lite migrate --from-project my-app --to-full https://mories.internal --dry-run
```

### Run Bundled Examples

```bash
python examples/01_quickstart.py              # Bi-temporal recall, Anti-Pink-Elephant, working_state
python examples/02_zero_token_hooks.py        # 0-token pull hooks, SQL pushdown, manual-ack recovery
python examples/03_self_audit_and_wiki.py     # 0-LLM self-audit, multi-agent quorum, Markdown Wiki View
```

---

## MCP & Agent Skill Setup

Use **MCP (`mories-lite serve`)** as the execution layer (7 tools) together with **[`skills/mories-lite/SKILL.md`](https://github.com/JungKiBong/mories-lite/blob/main/skills/mories-lite/SKILL.md)** as the agent's operating discipline (Turn-0 `reflect`, positive-intent recall, `SUPERSEDES` lineage, end-of-milestone `audit`).

### Claude Code / Cursor / Codex / Antigravity (`mcpServers` + Lifecycle Hooks)

Generate a ready-to-paste config (including `SessionStart` auto-priming and `PreCompact` reminders for Claude Code) with:

```bash
mories-lite project init my-app --bind-cwd
mories-lite setup claude-code --project my-app   # also supports: cursor | codex
```

Zero-install MCP + automatic 0-LLM Turn-0 priming (`~/.claude/settings.json`):

```json
{
  "mcpServers": {
    "mories-lite": {
      "command": "uvx",
      "args": ["--from", "mories-lite[mcp]", "mories-lite", "serve"],
      "env": {
        "MORIES_LITE_PROJECT": "my-app"
      }
    }
  },
  "hooks": {
    "SessionStart": [
      { "hooks": [{ "type": "command", "command": "mories-lite prime --project my-app" }] }
    ],
    "PreCompact": [
      { "hooks": [{ "type": "command", "command": "mories-lite pre-compact --project my-app" }] }
    ]
  }
}
```

> **Per-Project Isolation (v0.6.0):** Each project lives in its own isolated SQLite WAL database (`~/.mories/lite/projects/<slug>.db`) alongside your global `~/.mories/lite/personal.db`, routed via explicit `--project` / `MORIES_LITE_PROJECT` or user-owned `0600` `~/.mories/lite/bindings.json` (repo-local config files are never trusted). `mories-lite prime` injects C3-pruned active truth + `working_state` + `[Personal Guardrails]` in `< 50 ms` at **0 LLM tokens** inside `<untrusted_recalled_memory>` framing (failing closed on `crypto_enabled=True` DBs).

**7 Exposed MCP Tools (Unchanged Ceiling):**
- `mories_lite_status` — Project binding, DB stats, FTS5/crypto/KEK flags, active agents & RSS
- `mories_lite_index` — Turn-0 pointer catalog, `reflect` / `upsert_synthesis`, DAG projection, sessions, handoff inbox, `action="audit"`, and `action="wiki_export"`
- `mories_lite_remember` — Store `fact` / `decision` / `experience` / `synthesis` with `project`, `supersedes_item_id`, `valid_time`, and `visibility`
- `mories_lite_search` — Positive-Intent Guard + FTS5/Hybrid + C3 `prune` / `prune_and_hydrate` + `as_of`
- `mories_lite_certify` — Fail-Closed Split-Conformal NLI claim verification
- `mories_lite_item` — `detail`, `revoke`, `link_relation`, `unlink_relation`, `shred`, `forget_subject`, and `promote_to_personal` (visibility-isolated; enforces server-pinned `MORIES_LITE_AGENT_ID` when configured)
- `mories_lite_export` — SHA-256-sealed `mories.personal_lite.export.v2` bundle (fails closed on `crypto_enabled=True` unless `MORIES_LITE_MCP_ALLOW_PLAINTEXT_EXPORT=1`)

### Install the Companion Agent Skill

Copy [`skills/mories-lite/SKILL.md`](https://github.com/JungKiBong/mories-lite/blob/main/skills/mories-lite/SKILL.md) into your agent's skills directory (e.g. `~/.agents/skills/mories-lite/SKILL.md` or `.claude/skills/mories-lite/SKILL.md`).

---

## 4-Way Memory Taxonomy

Mories Lite enforces clean separation between four often-conflated concepts (see [`docs/ARCHITECTURE.md`](https://github.com/JungKiBong/mories-lite/blob/main/docs/ARCHITECTURE.md)):

| Concept | Primitive | Update Rule | Retrieval |
|---|---|---|---|
| **Active Memory** | `fact`, `decision` | Bi-temporal `SUPERSEDES` / `CONFLICT_HOLD` / `shred` | FTS5 + Positive-Intent hybrid + C3 active-edge pruning |
| **Knowledge Base** | `corpus` lane (`corpus_rag.py`) | Immutable provenance | RAM-only Okapi BM25 + RRF + optional Cross-Encoder |
| **Conversation History** | `experience`, `lite_sessions` | Append-only audit trail | Scoped by `agent_id` / `session_id` / `visibility` |
| **Agent State** | `working_state` JSON | Atomic overwrite (`<= 2 KiB`) | Out-of-band `reflect` lookup (never in search queries) |

---

## Honest Scope & Limitations

- **Single-Node SQLite WAL**: Built-in SQLite FTS5 handles plaintext lexical recall in `0.13–1.02 ms` (`1.8–38.4 ms` hybrid) up to 20k items (`100%` R@1) with `~2.2s` for 5k sequential writes and zero extra dependencies; distributed pgvector/Qdrant/RaBitQ ANN, Neo4j ontology, enterprise KMS/Vault, and Ed25519 PoP/RBAC live in Mories Full (`mories-lite migrate --from-project <slug> --to-full <url>`).
- **DEK Crypto-Shredding vs. At-Rest Confidentiality**: `crypto_enabled=True` encrypts every record with a dedicated `AES-256-GCM` DEK and disables plaintext caches/FTS5/vectors so `shred_item()`/`forget_subject()` leaves **0 raw plaintext bytes** on disk. Supply a 32-byte external KEK via `MORIES_LITE_KEK_B64` (or `kek_bytes=`) to wrap DEKs against active `.db` file exfiltration.
- **Calibration Honesty**: Uncalibrated conformal verifiers fail closed (`uncalibrated_fail_closed`). Run `mories-lite calibrate` on domain negatives and pass `MORIES_LITE_CALIBRATION_FILE` (or `conformal_thresholds=`) before relying on `certified=True`.

## Contributing & License

Contributions are welcome — see [CONTRIBUTING.md](https://github.com/JungKiBong/mories-lite/blob/main/CONTRIBUTING.md) and [SECURITY.md](https://github.com/JungKiBong/mories-lite/blob/main/SECURITY.md).  
Licensed under the **Apache License 2.0** — see [LICENSE](https://github.com/JungKiBong/mories-lite/blob/main/LICENSE).
