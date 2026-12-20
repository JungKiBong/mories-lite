<div align="center">

# Mories Lite

**Local-first memory ledger for AI agents — zero Docker, zero stale recall, zero LLM tax.**  
*SQLite WAL + FTS5 Under the Hood · Non-Destructive Obsidian / LLM-Wiki Sync · 1-Command GitHub Knowledge Packs*

[![PyPI](https://img.shields.io/pypi/v/mories-lite.svg)](https://pypi.org/project/mories-lite/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://github.com/JungKiBong/mories-lite/blob/main/LICENSE)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://github.com/JungKiBong/mories-lite/blob/main/pyproject.toml)
[![Zero Docker](https://img.shields.io/badge/Core-Zero_Docker_%C2%B7_Pure_Stdlib-059669)](#30-second-quickstart)
[![MCP](https://img.shields.io/badge/MCP-7_Tools_Stdio-7c3aed)](#mcp--agent-skill-setup)

**[English](https://github.com/JungKiBong/mories-lite/blob/main/README.md)** · **[한국어 (Korean)](https://github.com/JungKiBong/mories-lite/blob/main/README_KO.md)** · **[User Guide (EN)](https://github.com/JungKiBong/mories-lite/blob/main/docs/USER_GUIDE.md)** · **[사용 가이드 (KR)](https://github.com/JungKiBong/mories-lite/blob/main/docs/USER_GUIDE_KO.md)** · **[Changelog](https://github.com/JungKiBong/mories-lite/blob/main/CHANGELOG.md)** · **[Architecture](https://github.com/JungKiBong/mories-lite/blob/main/docs/ARCHITECTURE.md)** · **[Agent Skill](https://github.com/JungKiBong/mories-lite/blob/main/skills/mories-lite/SKILL.md)**

</div>

---

<p align="center">
  <img src="https://raw.githubusercontent.com/JungKiBong/mories-lite/main/assets/demo.gif" alt="Mories Lite Terminal Demo" width="920" />
</p>

## 30-Second Quickstart

Core memory, bilingual EN/KO BM25, bi-temporal belief revision, 0-LLM self-audit, Knowledge Packs, 0-token pull hooks, and the local read-only Web UI run on **pure Python 3.10+ stdlib (`dependencies = []`, Zero Docker)**.

```bash
# 1) Install core (or add [mcp] for Claude Code / Cursor / Codex)
pip install "mories-lite[mcp]"

# 2) Initialize an isolated per-project SQLite WAL database & bind workspace
mories-lite project init my-app --bind-cwd
mories-lite setup claude-code --project my-app     # also supports: cursor | codex | hermes

# 3) Inspect memories, search, or compose shareable Knowledge Packs locally (read-only)
mories-lite ui --project my-app --open
```

<details>
<summary>Optional extras &amp; zero-install <code>uvx</code> MCP command</summary>

```bash
pip install mories-lite              # Pure Python 3.10+ stdlib core (zero third-party deps)
pip install "mories-lite[mcp]"       # 7-tool stdio FastMCP server
pip install "mories-lite[crypto]"    # AES-256-GCM DEK crypto-shredding + MLPK1 encrypted Knowledge Packs
pip install "mories-lite[local-ml]"  # Optional offline bge-m3 + DeBERTa-v3 / bge-reranker-v2-m3
pip install "mories-lite[dev]"       # Pytest suite

# Zero-install stdio MCP server:
uvx --from "mories-lite[mcp]" mories-lite serve
```
</details>

---

## 3 Workflows in 1 Minute

### 1. Long-Horizon AI Coding Agents (Claude Code / Cursor / Codex / Hermes Agent)
```bash
mories-lite project init my-app --bind-cwd
mories-lite setup claude-code --project my-app     # SessionStart prime + PostToolUse track-event + PreCompact
mories-lite prime --project my-app                 # <50ms Turn-0 context + <untrusted_session_activity> (0 LLM tokens)
mories-lite audit --project my-app                 # 0-LLM structured spec conflict audit (ports, timeouts, versions, polarity)

# Offload bulky test/build logs into disposable 0600 TTL sidecar (90%+ context savings, zero SoR pollution, zero RCE)
pytest -vv 2>&1 | mories-lite capture --project my-app --intent "FAILED AssertionError"
# Re-query any chunk via existing 7-tool MCP: mories_lite_search(query="gateway_timeout", capture_id="cap_...", fuzzy=True)
```

### 2. Obsidian / LLM-Wiki & Markdown R&D Notes — *Markdown for Humans, SQLite for Agents*
Keep your Obsidian vault or Markdown notes untouched. Mories Lite indexes them non-destructively at **0 LLM cost**, tracks `SUPERSEDES`/`RELATED_TO` graphs with exact `source_file:line_start-line_end` provenance, and exports clean Markdown back whenever you want:

```text
Your Obsidian / LLM-Wiki (.md / .txt)
  ──[0-LLM pipeline (non-destructive)]──▶ Mories Lite (SQLite WAL: C3 Truth · Audit · MCP · Local UI)
  ──[wiki-export / pack create]─────────▶ Clean Obsidian Wiki View & SHA-256 GitHub Knowledge Packs
```

```bash
# One-off non-destructive migration
mories-lite pipeline --from-wiki='./my-obsidian-vault' --profile='obsidian' --project='my-app' --dry-run

# Or register multiple local, GitHub, and S3/MinIO/R2 wikis for 0-LLM incremental auto-sync (`SUPERSEDES` on edit, `revoke` on delete)
mories-lite source add my-vault  ~/Obsidian/Vault --profile obsidian --project my-app
mories-lite source add team-wiki github://your-org/llm-wiki@main/docs --profile llm-wiki --project team-kb --token-file ~/.mories/lite/keys/gh.token
mories-lite source add rd-bucket s3://rd-wiki/papers --endpoint https://minio.corp.internal:9000 --allow-private-endpoint --profile rd --project my-rd --creds-file ~/.mories/lite/keys/s3.creds
mories-lite sync --all && mories-lite watch start --interval 30
```
*(Note: `importers` parses `.md` and `.txt` files — for PDF/DOCX papers or patents, convert to Markdown first with tools like `markitdown`. See the full [User Guide (EN)](https://github.com/JungKiBong/mories-lite/blob/main/docs/USER_GUIDE.md) / [사용 가이드 (KR)](https://github.com/JungKiBong/mories-lite/blob/main/docs/USER_GUIDE_KO.md) for walkthroughs.)*

### 3. Shareable & Encrypted Knowledge Packs via GitHub (`mories-lite pack`)
Publish canonical `shared_local` team knowledge (`working_state`, `experience` logs, private items, and secrets are **excluded by default**) with optional `--read-only` protection and `MLPK1` AES-256-GCM transit encryption:

```bash
# Author: build clean VACUUMed pack.db + SHA-256 manifest.json + README.md (optional --read-only / --encrypt)
mories-lite pack keygen --out ../company-rd.key
mories-lite pack create --project='my-rd' --name='company-rd' --out='./company-rd-pack' --read-only --encrypt --key-file='../company-rd.key'

# Consumer / Agent: curated DB gate + pinned public-IP SSRF guard + SHA-256 verify + auto-isolated read-only install
mories-lite pack verify 'https://github.com/your-org/company-rd-pack'
mories-lite pack install 'https://github.com/your-org/company-rd-pack' --key-file='../company-rd.key' --dry-run
mories-lite pack install 'https://github.com/your-org/company-rd-pack' --key-file='../company-rd.key'
```

---

## Personal Use vs Building a Service (Lite vs Full)

Mories Lite fits **two distinct modes** well — and has an explicit boundary where **Mories Full** is required:

1. **Personal / Solo-Developer Use (Default)**:
   - Bind one SQLite DB per project (`mories-lite project init my-app --bind-cwd`), attach Claude Code / Cursor / Codex via MCP, and optionally sync Obsidian / GitHub / S3 wikis (`mories-lite watch start`).
2. **Read-Mostly Multi-Agent / Web Service with Mories Lite (Domain-Sharded Packs)**:
   - For Q&A portals, policy assistants, or internal helpdesks where **hundreds of users ask questions concurrently** while **policy updates happen periodically (minutes/hours/days)**, split knowledge into **separate `read_only` domain DBs** (`hr-policy`, `security-policy`, `approval-flow`), replicate those `.db` packs to local SSDs on each app server, and route each agent/role only to the DBs it is allowed to read.
   - Because reads do not contend on SQLite's single writer lock, horizontal scaling across multi-worker servers is straightforward, and each domain updates independently via `mories-lite pack install <url> --upgrade` (with automatic `SUPERSEDES` lineage + rollback backups).
   - **Runnable Sample Service + 3 Real Sample Knowledge Packs** are included in [`examples/domain_service/`](https://github.com/JungKiBong/mories-lite/tree/main/examples/domain_service):
     ```bash
     # Try the domain-sharded router + role isolation + SUPERSEDES pruning immediately (zero extra deps)
     python examples/domain_service/server.py --demo

     # Start the local HTTP service on http://127.0.0.1:8088
     python examples/domain_service/server.py

     # Or verify & install a bundled sample Knowledge Pack directly from GitHub
     mories-lite pack verify 'https://github.com/JungKiBong/mories-lite/tree/main/examples/domain_service/packs/hr-policy'
     ```
3. **When You Need Mories Full (Large-Scale Enterprise Boundary)**:
   - **High-concurrency shared writes** (many users/agents mutating the same shared memory DB simultaneously → requires PostgreSQL MVCC instead of SQLite single-writer locks).
   - **Document/row-level multi-tenant RBAC & enterprise governance** (per-user/department ACLs inside one shared DB, centralized KMS/Vault key management, centralized audit logs).
   - **Cross-domain multi-hop graph & global conflict audits** (3+ hop Neo4j graph traversal and cross-domain consistency checks across all domains at once).
   - **100k–10M+ items with fast semantic ANN** (`pgvector` quantized ANN + cross-encoder reranking; Lite is tuned for `~20k–50k` items per domain DB).
   - Ready to graduate? Run `mories-lite migrate --from-project <slug> --to-full <url> --dry-run` (see [User Guide §11](https://github.com/JungKiBong/mories-lite/blob/main/docs/USER_GUIDE.md#11-personal-use-vs-building-a-multi-agent-service-with-mories-lite-and-when-you-need-mories-full)).

| Dimension | **Mories Lite (Personal)** | **Mories Lite (Domain-Sharded Service)** | **Mories Full (Enterprise)** |
|---|---|---|---|
| **Best For** | 1 developer + local coding agents + Obsidian/wiki | Read-mostly Q&A / policy / helpdesk portal | High-concurrency shared writes & multi-tenant orgs |
| **Concurrency** | Local single-user WAL | High read QPS via local-SSD pack replicas across servers | High concurrent reads **and** writes (PostgreSQL MVCC) |
| **Access Control** | Local file `0600` + `[RO]` pack lock | **DB-level** isolation (router maps roles → allowed domain DBs) | **Row / tenant / attribute RBAC** + centralized audit/KMS |
| **Scale & Graph** | `<= ~20k–50k` items · 1–2 hop SQLite | `<= ~20k–50k` items **per domain DB** · per-DB 1–2 hop | `100k–10M+` items (`pgvector` ANN) · cross-domain Neo4j multi-hop |

> **Coexisting With Mories Full (Both Installed?)**: There is zero name/file collision (`mories_lite_*` vs `mories_*`), but loading both in one session without routing rules can confuse agents. Prefer enabling **one server per workspace**; when running both together, apply **Local-First vs Full-First**: **Personal notes, Obsidian wikis, local Knowledge Packs, encrypted email vaults, and `capture_id` log captures → Mories Lite (`mories_lite_*`)**; **Shared/team/project durable memories → Mories Full (`mories_*`, set `MORIES_MCP_PROFILE=core`)**. Run `mories-lite doctor` to check dual registrations.

---

## How Mories Lite Compares

| Capability | Naive Vector RAG | Mem0 / Zep (Graphiti) | Raw Obsidian / LLM-Wiki | Context Compressors (`context-mode`) | **Mories Lite (Apache-2.0)** |
|---|---|---|---|---|---|
| **Runtime & Infra** | Vector DB + API | Docker / Cloud / Graph DB | Local `.md` files | Node/Sandbox plugin | **Zero Docker · Single SQLite WAL (`dependencies = []`)** |
| **Outdated Spec Handling** | Append-only (stale leak) | LLM-driven extraction | Manual / LLM rewrite | None (session-only) | **Bi-temporal `SUPERSEDES` (16-hop) + C3** (`0%` stale leak) |
| **Maintenance LLM Cost** | Medium–High | High (LLM on write) | High (LLM wiki upkeep) | Low | **0-LLM** ingest, multi-wiki sync, spec audit & Turn-0 prime |
| **Bulky Log Offloading** | No | No | No | Yes (via RCE sandbox + `PreToolUse deny`) | **Yes (`mories-lite capture`, Zero RCE, `0600` TTL sidecar, 90%+ savings)** |
| **Obsidian / Markdown Interop** | No | No | Native editor | No | **Non-destructive Local/GitHub/S3 sync + `wiki-export` + line provenance** |
| **Negative-Clause Safety** | Breaks (`-70~95 pp` R@1) | Unprotected dense query | Lexical only | N/A | **Out-of-band `working_state` + Positive-Intent Guard** |
| **Local Security & Firewall** | Plaintext remnants | Soft / logical delete | File delete | Local session DB | **Cloud-LLM MCP Firewall + AES-256-GCM DEK (`0` bytes) + 0-LLM Mail Vault** |
| **Team Knowledge Sharing** | Manual | Cloud / tenant only | Whole vault copy | None | **1-command SHA-256 / `read_only` / `MLPK1` encrypted Knowledge Packs (`pack`)** |

### Why Mories Lite? (5 Concrete Differentiators)
1. **Zero Docker, Zero Third-Party Core Dependencies (`dependencies = []`)**: Runs anywhere Python 3.10+ runs — laptops, CI runners, and air-gapped enterprise networks.
2. **0-LLM Bi-Temporal System of Record**: Automatically prunes superseded specs (`SUPERSEDES` up to 16 hops), supports `as_of` point-in-time audits, and runs deterministic conflict detection with **0 LLM tokens**.
3. **Shareable, Read-Only & Encrypted Knowledge Packs (`mories-lite pack`)**: Export team/domain knowledge with automatic private/secret exclusion, SHA-256 verification, `[RO]` locks, `MLPK1` AEAD encryption, and in-place `--upgrade` with automatic rollback backups.
4. **Local-First Privacy & Cloud-LLM Firewall**: Isolate private/email vaults (`MORIES_LITE_ALLOWED_PROJECTS`, `MORIES_LITE_MCP_DISABLE_EXPORT`), shred sensitive items cryptographically (`0` disk bytes), and ingest corporate/personal email via 0-temp-file `stdin` pipes.
5. **RCE-Free Context Savings Inside 7 Fixed MCP Tools**: Offload multi-MB test/build logs via `mories-lite capture` (with pre-write secret redaction and lossless `capture_id` re-query) and track metadata-only `PostToolUse` activity without opening a remote-code-execution sandbox.

---

## Core Capabilities

1. **Bi-Temporal Belief Revision & Bilingual BM25 (`store.py`, `c3_gate.py`)**
   - Explicit `SUPERSEDES` / `CONTRADICTS` lineage, `c3_mode="prune_and_hydrate"` (transitive multi-hop tip hydration, `0%` stale leak when linked), and `as_of` transaction-time rollback.
   - Out-of-band `working_state` JSON (`<= 2 KiB`) keeps `blocked_paths` and mutable checklists out of search queries; default bilingual EN/KO BM25 handles Korean Josa particles, technical IDs (`ISO-26262`, `v2.84`), and canonical `decision`/`fact` priority over daily `experience` logs.
2. **0-LLM Multi-Wiki Auto-Sync, Auto-Extraction & Read-Only Local UI (`sources.py`, `sync.py`, `importers.py`, `web_ui.py`)**
   - Deterministically extracts `doc_type`, `#tags`, key-value attributes, multi-column Markdown tables, LaTeX equations, physical units, figure refs, DOI/arXiv/patent IDs, and `source_file:line_start-line_end` provenance from `.md`/`.txt` with block-safe chunking and `RELATED_TO` 1–2 hop graph recall (`expand_hops`).
   - Register multiple **Local, GitHub (`github://`), and S3/MinIO/R2/NCP (`s3://`, pure-stdlib SigV4)** wikis for 0-LLM incremental sync (`mories-lite source add` / `sync` / `watch start` / `prime --sync`): edits auto-link `SUPERSEDES` (safe under `git revert`), renames preserve lineage, deletions revoke only on complete listings, and idle watcher polls execute **0 DB/WAL writes**.
   - `mories-lite ui` (`ui start|status|stop` or `serve --with-ui`) runs a **strictly read-only** (`GET`/`HEAD` only, `405` on writes, loopback-only, zero external CDNs, strict CSP) local dashboard with an interactive SVG Knowledge Graph, DB original-content viewer (`/item/<id>`, `/source`, serverless `mories-lite show`), KO/EN i18n, Light/Dark theme, **Synced Wiki Sources** status, and 4 visual command builders (**Export Pack**, **Import Pack**, **Migrate Docs / Vault**, **Sync Multi-Wiki**).
3. **Portable Encrypted Knowledge Packs, Read-Only Guardrail & Online DB Switching (`pack.py`, `pack_crypto.py`, `mcp_server.py`)**
   - Safe-by-default `pack create` exports only `active` + `shared_local` canonical knowledge (excluding private items, `working_state`, `experience`, `subject_id`, and secrets), with optional `--read-only` engine guardrail (auto-installs as isolated `projects/<slug>.db` with `[RO]` badge and `project lock|unlock`) and opt-in `MLPK1` `AES-256-GCM` transit encryption (`--encrypt`, `raw256` keyfile or bounded `scrypt` passphrase; requires `[crypto]`).
   - `pack verify`/`install` enforces a curated Knowledge DB gate (`pack_kind='knowledge_pack'`), HTTPS/TLS `>= 1.2`, pinned public-IP SSRF/DNS-rebinding defense, bounded streaming, single-fd local copy, and post-install 0-LLM conflict audit. Agents can discover and switch active memory DBs live via `mories_lite_index(action="list_projects" | "switch_project")` within the fixed 7-tool MCP surface. Includes offline Neo4j APOC JSONL / Cypher / GraphML / JSON-LD interop.
4. **Fail-Closed Local Security, Crypto-Shredding & 0-Token Pull Hooks (`hooks.py`, `hook_waiter.py`, `conformal.py`)**
   - Optional per-item AES-256-GCM DEK crypto-shredding (`forget_subject(..., confirmed=True)` leaves `0` raw disk bytes, optional external `MORIES_LITE_KEK_B64`), HMAC-SHA256 verified 0-token Pull hooks (`flock` + `manual-ack`), and optional Split-Conformal NLI claim certification (`[local-ml]`).

---

## Real Empirical Benchmarks

<p align="center">
  <img src="https://raw.githubusercontent.com/JungKiBong/mories-lite/main/assets/benchmarks.png" alt="Mories Lite Real Empirical Benchmarks" width="920" />
</p>

| Benchmark (Public Datasets + Real Models) | Baseline | **Mories Lite** | Honest Scope Note |
|---|---|---|---|
| **Anti-Pink-Elephant Dense Collapse** (`BAAI/bge-m3`, 128 docs) | `0.0%` R@1 (`100%` leak) | **`100.0%` R@1 (`0.0%` leak)** | Out-of-band `working_state` + Positive-Intent Guard |
| **LongMemEval-S `knowledge-update`** (`n=78`, `bge-m3`) | `87.2%` Top-5 stale leak | **`89.7%` clean Top-5 (`0%` leak) · `85.9%` `as_of`** | Evaluated with **explicit/Oracle `SUPERSEDES` edges** |
| **LoCoMo-10 Split-Conformal NLI** (`DeBERTa-v3`, `α=0.01`) | `5.0%`–`18.0%` uncalibrated FP | **`0.5%` empirical FP (`97.7%` precision)** | Requires optional `[local-ml]` + calibration (**`89.3%` abstention / `21.0%` recall**) |
| **Bilingual BM25 + Canonical Priority** (50–500 daily logs) | Raw `.md` BM25: `44.4%` R@1, `100%` stale | **`100%` R@1 (`9/9`), `0%` stale, `0.56 ms` @ 5k** | Default pure-stdlib install (zero neural deps) |
| **Forensic Erasure & 0-Token Hooks** (1,000-event ring) | Plaintext remnant in `.db` | **`0` disk bytes · `1.0 ms` hit · `0` idle LLM tokens** | AES-256-GCM DEK (`[crypto]`) + SQLite WAL pushdown |

<details>
<summary>Full benchmark tables &amp; methodology (<code>benchmarks/results/</code>)</summary>

All results were measured on Apple Silicon (`mps`) using public datasets (`LoCoMo-10` ACL 2024, `LongMemEval-S` ICLR 2025). Raw JSON artifacts live under [`benchmarks/results/`](https://github.com/JungKiBong/mories-lite/tree/main/benchmarks/results).

1. **Anti-Pink-Elephant Dense (`bench_anti_pink_elephant_dense.py`, 24 EN+KO scenarios + 80 LoCoMo-10 distractors)**:
   - `BAAI/bge-m3`: Negative-clause dense R@1 `0.0%` (`100.0%` leak) vs Mories Lite `working_state` `100.0%` R@1 (`0.0%` leak).
   - `all-MiniLM-L6-v2`: Negative-clause dense R@1 `4.2%` (`95.8%` leak) vs Mories Lite `working_state` `95.8%` R@1 (`0.0%` leak).
2. **Split-Conformal NLI on LoCoMo-10 (`bench_conformal_locomo.py`, `n_cal=200` negatives, `n_test=200+200`)**:
   - `BAAI/bge-reranker-v2-m3`: uncalibrated `18.0%` FP → `α=0.01` `0.5%` FP (`94.1%` precision, `8.0%` recall, `95.8%` abstention).
   - `DeBERTa-v3-base-mnli-fever-anli`: uncalibrated `5.0%` FP → `α=0.01` `0.5%` FP (`97.7%` precision, `21.0%` recall, `89.3%` abstention).
3. **LongMemEval-S `knowledge-update` (`bench_longmemeval_updates.py`, 78 update chains / 3,706 sessions)**:
   - Pure dense `bge-m3`: `89.7%` latest Top-5 with `87.2%` stale pre-update leakage.
   - Mories Lite C3 `prune_and_hydrate` (Oracle `SUPERSEDES` edges): `89.7%` clean latest Top-5 (`0%` stale leak), `85.9%` `as_of` rollback.
4. **Enterprise Reality (`bench_enterprise_reality.py`)**:
   - Forensic erasure: `0` plaintext canary bytes across `.db`/`-wal`/`-shm` vs `1` remnant in naive SQLite `DELETE`.
   - 0-token pull hooks: `1.0 ms` SQL pushdown behind 999 noise events, `0` idle LLM tokens, Fail-Closed tamper detection.
</details>

---

## MCP, Agent Skill & 10-Line Python SDK

### Claude Code / Cursor / Codex / Hermes Agent Setup (`7` Fixed MCP Tools)
```json
{
  "mcpServers": {
    "mories-lite": {
      "command": "uvx",
      "args": ["--from", "mories-lite[mcp]", "mories-lite", "serve"],
      "env": { "MORIES_LITE_PROJECT": "my-app" }
    }
  },
  "hooks": {
    "SessionStart": [{ "hooks": [{ "type": "command", "command": "mories-lite prime --project my-app" }] }],
    "PostToolUse": [{ "hooks": [{ "type": "command", "command": "mories-lite track-event --project my-app" }] }],
    "PreCompact": [{ "hooks": [{ "type": "command", "command": "mories-lite pre-compact --project my-app" }] }]
  }
}
```
Copy [`skills/mories-lite/SKILL.md`](https://github.com/JungKiBong/mories-lite/blob/main/skills/mories-lite/SKILL.md) into `~/.claude/skills/mories-lite/SKILL.md` (or `~/.agents/skills/mories-lite/SKILL.md`).

<details>
<summary><strong>Hermes Agent Setup (Zero-Docker / Zero-Qdrant Memory Backend)</strong></summary>

Run `mories-lite setup hermes --project my-app`, merge the YAML block into `~/.hermes/config.yaml`, and copy `SKILL.md` into `~/.hermes/skills/mories-lite/SKILL.md`:
```yaml
mcp_servers:
  mories-lite:
    command: "uvx"
    args: ["--from", "mories-lite[mcp]", "mories-lite", "serve"]
    env:
      MORIES_LITE_PROJECT: "my-app"
```
Works identically across **Hermes Agent**, **Claude Code**, **Cursor**, and **Codex** without Docker, Qdrant, Redis, or coupling to Hermes internal `state.db` schemas.
</details>

- **7 MCP Tools**: `mories_lite_status`, `mories_lite_index`, `mories_lite_remember`, `mories_lite_search`, `mories_lite_certify`, `mories_lite_item`, `mories_lite_export`.
- **3-Layer Agent Memory Architecture (4-Way Taxonomy)**:
  1. **Active Workspace**: Out-of-band `working_state` (`<= 2 KiB`) + `<50ms` `SessionStart` `prime` + `<untrusted_session_activity>` (repeated-failure highlighting).
  2. **Session & Ephemeral Logs**: `experience` / `lite_sessions` + disposable `0600` `capture` sidecar + 3-line anti-mistake `pre-compact` checkpoint.
  3. **Long-Term Truth & KB**: Bi-temporal `fact`/`decision` (`SUPERSEDES` 16-hop) + `corpus` KB + 0-LLM conflict & rule-bloat/stale hygiene audit (`mories-lite audit`).

### Python SDK (10 Lines)
```python
from mories_lite import MoriesLiteStore, audit_store_conflicts, export_markdown_wiki

store = MoriesLiteStore("~/.mories/lite/mories_lite.db", local_ml_mode="off")
v1 = store.remember("Billing gateway listens on port 8080", memory_kind="decision", valid_time="2026-01-01T00:00:00Z")
v2 = store.remember("Billing gateway enforces TLS 1.3 on port 9443", memory_kind="decision",
                    valid_time="2026-03-01T00:00:00Z", supersedes_item_id=v1["item_id"])

res = store.recall("Billing gateway port", c3_mode="prune_and_hydrate")  # prunes v1, hydrates v2
audit = audit_store_conflicts(store, auto_link_contradicts=True)
export_markdown_wiki(store, "./memory-wiki", include_superseded=True)
store.close()
```

<details>
<summary>Full CLI Cheat Sheet (Projects, Hooks, Graph Interop, Calibration, Migration)</summary>

```bash
# Projects, DB viewer & lifecycle
mories-lite project init my-app --bind-cwd
mories-lite setup hermes --project my-app            # also: claude-code | cursor | codex
mories-lite projects
mories-lite project lock team-rd                     # lock/unlock local project DB (personal cannot be locked)
mories-lite show <item_id> --project my-app          # serverless DB original-content viewer (--source path.md)
mories-lite ui start --project my-app --open         # zombie-free managed UI (ui status | ui stop | serve --with-ui)
mories-lite prime --project my-app
mories-lite pre-compact --project my-app
mories-lite promote <item_id> --from-project my-app
mories-lite compact --project my-app --prune-acked-inbox --prune-closed-sessions --purge-ephemeral

# Ephemeral output offloading, CLI search & passive activity hook (Zero RCE, 0600 TTL sidecar)
pytest -vv 2>&1 | mories-lite capture --project my-app --intent "FAILED AssertionError" --title "pytest-run"
mories-lite search "gateway_timeout" --project my-app --capture-id cap_...
mories-lite search "validate token signature" --project my-app --lane auto [--fuzzy]

# Knowledge Packs (read-only / MLPK1 AEAD encryption) & direct .db merge
mories-lite pack keygen --out ../team-rd.key
mories-lite pack create --project my-rd --name team-rd --out ./team-rd-pack [--read-only] [--encrypt --key-file ../team-rd.key]
mories-lite pack verify 'https://github.com/org/team-rd-pack'
mories-lite pack install 'https://github.com/org/team-rd-pack' [--as-project team-rd] [--upgrade] [--key-file ../team-rd.key] --dry-run
mories-lite pack list --project my-rd
mories-lite pack history --project team-rd            # revision history + automatic rollback backups
mories-lite merge-db --from ./colleague.db --project my-rd --source-pack colleague --dry-run

# Multi-Wiki Auto-Sync (Local · GitHub · S3/MinIO/R2) & Continuous Watcher
mories-lite source add my-vault ~/Obsidian/Vault --profile obsidian --project my-app
mories-lite source add team-gh github://org/llm-wiki@main/docs --profile llm-wiki --project team-kb --token-file ~/.mories/lite/keys/gh.token
mories-lite source add rd-s3 s3://rd-bucket/wiki --endpoint https://minio.corp.internal:9000 --allow-private-endpoint --creds-file ~/.mories/lite/keys/s3.creds
mories-lite source list
mories-lite sync --all [--dry-run] [--audit]
mories-lite watch start --interval 30                # watch status | watch stop (zero-write idle polls)
mories-lite prime --project my-app --sync            # zero-daemon on-demand sync at SessionStart

# Vault / Graph migration & audit
mories-lite pipeline --from-wiki ./vault --profile obsidian --project my-app --wiki-out ./clean-wiki --graph-out ./graph.cypher
mories-lite import-wiki --dir ./CLAUDE.md --profile claude-md --project my-app
mories-lite import-graph --in ./neo4j_apoc.jsonl --project my-app
mories-lite export-graph --project my-app --format cypher --out ./graph.cypher
mories-lite audit --project my-app --auto-link [--nli]

# 0-token pull hooks, Conformal calibration & Mories Full upgrade
mories-lite hook register --name team-bus --event-types agent_handoff
mories-lite calibrate --negatives ./domain_negatives.jsonl --out ~/.mories/lite/calibration.json
mories-lite migrate --from-project my-app --to-full https://mories.internal --dry-run

# Privacy-first 0-LLM email vault (`kek-init` + zero-temp-file JSONL stdin pipe + `mail-digest`)
mories-lite kek-init --out ~/.mories_keys/corp-mail.kek
mories-lite --crypto --kek-file ~/.mories_keys/corp-mail.kek --require-kek project init my-corp-mail
python examples/mail_adapter/corp_mail_adapter_template.py --demo | \
  mories-lite --kek-file ~/.mories_keys/corp-mail.kek --require-kek \
  mail-ingest --project my-corp-mail --from-jsonl - --me me@corp.internal --internal-domain corp.internal
mories-lite --kek-file ~/.mories_keys/corp-mail.kek --require-kek mail-digest --project my-corp-mail --allow-plaintext-stdout
# Cloud-LLM MCP firewall: MORIES_LITE_ALLOWED_PROJECTS="work-code,company-hr" MORIES_LITE_MCP_DISABLE_EXPORT="1"
```
</details>

---

## Explicit Non-Goals (Honest Scope Boundaries)

Mories Lite is intentionally **boring, deterministic, and local-first**:
- **Not an LLM Auto-Extractor or Reasoning Engine**: Mories Lite does not call LLM APIs on write. Your coding agent already has an LLM; Mories Lite acts as the deterministic System of Record (returning 0-LLM `possible_supersedes_candidates` hints so the agent links updates explicitly).
- **Not a PDF / Office Binary Parser**: `importers.py` handles `.md` and `.txt` only (512 KiB/file cap) to keep `dependencies = []` and avoid binary parser CVEs. Convert PDFs/DOCX with `markitdown` or `docling` before ingesting.
- **Not an Obsidian Editor Replacement**: `mories-lite ui` is intentionally **read-only** (`GET`/`HEAD` only, zero write endpoints) to keep browser attack surface at zero. Edit notes in Obsidian and use Mories Lite as the agent-facing memory ledger.
- **Not a Remote Code Execution Sandbox**: Unlike context-compression plugins that expose arbitrary script execution tools or block native tools via `PreToolUse deny`, Mories Lite strictly avoids RCE tools and offloads bulky logs passively via `| mories-lite capture` into an isolated `0600` TTL sidecar.
- **Not a Multi-Node Distributed Server**: SQLite WAL is single-host local storage (`<= ~20k–50k` items). For multi-tenant RBAC, PostgreSQL+pgvector ANN, or enterprise KMS/Vault, upgrade via `mories-lite migrate --from-project <slug> --to-full <url>`.
- **Default Install vs Optional ML**: Plain `pip install mories-lite` runs pure-stdlib BM25 + FTS5 (`local_ml_mode="off"`). Dense `bge-m3` embeddings and Split-Conformal NLI `certify()` require `[local-ml]` plus domain calibration (and enforce strict abstention at `α=0.01`).

---

## License

Apache License 2.0 — see [`LICENSE`](https://github.com/JungKiBong/mories-lite/blob/main/LICENSE).
