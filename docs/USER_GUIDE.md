# Mories Lite Complete User Guide (English)

> **Audience**: AI coding agent users (Claude Code, Codex, Cursor), Obsidian / LLM-Wiki second-brain operators, and R&D / engineering knowledge maintainers  
> **Version**: `v0.9.9` · **License**: Apache-2.0 · **Philosophy**: Zero Docker · Pure Python 3.10+ Stdlib (`dependencies = []`) · 0-LLM Maintenance · Local-First System of Record

**[한국어 가이드 (Korean)](USER_GUIDE_KO.md)** · **[README (EN)](../README.md)** · **[Architecture](ARCHITECTURE.md)** · **[Agent Skill](../skills/mories-lite/SKILL.md)**

---

## Table of Contents
1. [Installation & 30-Second Setup](#1-installation--30-second-setup)
2. [Storing, Recalling & Auditing Agent Memory](#2-storing-recalling--auditing-agent-memory)
3. [Session Continuity, Branching & Multi-Agent Handoffs](#3-session-continuity-branching--multi-agent-handoffs)
4. [Storing Documents & R&D Knowledge + DB Original Viewer](#4-storing-documents--rd-knowledge--db-original-viewer)
5. [Per-Project Memory Isolation & Ownership Controls](#5-per-project-memory-isolation--ownership-controls)
6. [Non-Destructive Obsidian / LLM-Wiki Migration](#6-non-destructive-obsidian--llm-wiki-migration)
7. [Multi-Wiki Auto-Sync (Local · GitHub · S3/MinIO/R2) & Continuous Watcher](#7-multi-wiki-auto-sync-local--github--s3minior2--continuous-watcher)
8. [Online Memory DB Switching, Maintenance & Mories Full Upgrade](#8-online-memory-db-switching-maintenance--mories-full-upgrade)
9. [Sharing Knowledge Packs (Export, Read-Only & MLPK1 Encryption)](#9-sharing-knowledge-packs-export-read-only--mlpk1-encryption)
10. [Local Read-Only Web UI Dashboard Guide](#10-local-read-only-web-ui-dashboard-guide)
11. [Personal Use vs Building a Multi-Agent Service with Mories Lite (and When You Need Mories Full)](#11-personal-use-vs-building-a-multi-agent-service-with-mories-lite-and-when-you-need-mories-full)
12. [Privacy-First 0-LLM Email Graph Vault & Cloud-LLM Firewall](#12-privacy-first-0-llm-email-graph-vault--cloud-llm-firewall)

---

## 1. Installation & 30-Second Setup

### 1.1 Installation Profiles
Mories Lite's core engine (SQLite WAL, bilingual EN/KO BM25, bi-temporal `SUPERSEDES`, 0-LLM self-audit, wiki migration, multi-wiki incremental sync, and local Web UI) runs on **pure Python 3.10+ stdlib (`dependencies = []`)**.

```bash
# 1) Pure stdlib core (CLI · Web UI · Multi-Wiki Sync · Knowledge Packs)
pip install mories-lite

# 2) Recommended for AI coding agents (adds 7-tool stdio FastMCP server)
pip install "mories-lite[mcp]"

# 3) Add encryption (AES-256-GCM crypto-shredding + encrypted Knowledge Packs --encrypt)
pip install "mories-lite[mcp,crypto]"

# 4) Optional offline local ML (bge-m3 dense recall + Split-Conformal NLI certification)
pip install "mories-lite[local-ml]"
```

Verify your environment at any time:
```bash
mories-lite doctor
```

### 1.2 Connecting Claude Code / Cursor / Codex (`setup` + `SKILL.md`)
`mories-lite setup` prints copy-pasteable configuration snippets without ever overwriting your user config files.

```bash
# Create an isolated project SQLite DB and bind the current workspace directory
mories-lite project init my-app --bind-cwd

# Print MCP + SessionStart/PreCompact hook config
mories-lite setup claude-code --project my-app   # also supports: cursor | codex
```

Copy the bundled Agent Skill so your agent follows `SUPERSEDES`, `working_state`, and provenance citation rules automatically:
```bash
mkdir -p ~/.claude/skills/mories-lite
cp skills/mories-lite/SKILL.md ~/.claude/skills/mories-lite/SKILL.md
# (For Codex / generic agents: ~/.agents/skills/mories-lite/SKILL.md)
```

---

## 2. Storing, Recalling & Auditing Agent Memory

### 2.1 The 4-Way Memory Taxonomy
Mories Lite keeps distinct memory roles separated instead of dumping everything into one vector bucket:

| Type | Purpose | Example |
|---|---|---|
| **`decision` / `fact`** | Current active truth, specs, and rules (canonical priority) | `"Billing gateway enforces TLS 1.3 on port 9443"` |
| **`corpus` lane** | Document chunks from wikis, papers, patents, and manuals | Indexed Obsidian / LLM-Wiki markdown sections |
| **`experience`** | Chronological work logs & debugging history | `"2026-12-15 Root-caused timeout to Redis pool limit"` |
| **`working_state`** | **Out-of-band** agent scratchpad JSON (`<= 2 KiB`) | `current_state`, `blocked_paths`, `next_actions` |

> **Why keep `working_state` out-of-band? (Anti-Pink-Elephant)**  
> Putting negative constraints like `"exclude port 8080"` into a dense search query causes standard RAG to rank the forbidden `8080` document #1. Mories Lite keeps `blocked_paths` outside search space in `working_state` and enforces a Positive-Intent Guard.

### 2.2 Updating Specs Without Stale Leakage (`SUPERSEDES` & `as_of`)
Linking updates via `supersedes_item_id` prunes outdated versions cleanly on current queries (`0%` stale leakage) while keeping exact point-in-time history queryable via `as_of`.

```python
from mories_lite import MoriesLiteStore

store = MoriesLiteStore("~/.mories/lite/projects/my-app.db", local_ml_mode="off")
v1 = store.remember(
    "API gateway listens on port 8080.",
    memory_kind="decision",
    valid_time="2026-01-01T00:00:00Z",
)
v2 = store.remember(
    "API gateway switched to TLS 1.3 on port 9443.",
    memory_kind="decision",
    valid_time="2026-03-01T00:00:00Z",
    supersedes_item_id=v1["item_id"],
)

# Current recall: v1 is pruned, v2 is returned
now = store.recall("API gateway port", c3_mode="prune_and_hydrate")

# Historical rollback: reconstructs v1 as of Feb 2026
past = store.recall("API gateway port", as_of="2026-02-01T00:00:00Z")
store.close()
```

- **Zero-LLM Lineage Hints**: `mories_lite_remember` returns `possible_supersedes_candidates` whenever a similar active record already exists, helping the agent link `SUPERSEDES` explicitly.
- **0-LLM Conflict Audit**: Deterministically detects port, timeout, version, and polarity conflicts at zero LLM cost:
  ```bash
  mories-lite audit --project my-app
  mories-lite audit --project my-app --auto-link   # records CONTRADICTS edges
  ```

---

## 3. Session Continuity, Branching & Multi-Agent Handoffs

### 3.1 Picking Up Across Sessions & Branches (`prime` & `pre-compact`)
1. **Session Start (`SessionStart` hook)**: `mories-lite prime --project my-app` injects active `working_state` checkpoints and canonical decisions in `<50ms` (0 LLM tokens), safely wrapped in `<untrusted_recalled_memory>`.
2. **Before Context Compaction (`PreCompact` hook)**: `mories-lite pre-compact --project my-app` emits a deterministic checkpoint reminder and conflict count before context truncation.
3. **Branching & Resuming Across Chats**: If you detour mid-session to fix an urgent bug and later open a fresh chat, the agent restores topic-scoped `working_state` (`mories_lite_index(action="reflect", topic="auth-migration")`) and `lite_sessions` records so separate chats behave like one continuous workspace. Deleting a chat session never deletes canonical `fact`/`decision` records stored in SQLite.

### 3.2 Multi-Agent Handoffs & 0-Token Pull Hooks
Coordinate multiple local agents without burning LLM tokens on polling loops:
```bash
mories-lite hook register --name qa-bus --event-types agent_handoff
mories-lite hook emit --from-agent coder --to-agent verifier --topic "v0.9.6-review" --item-ids "ml_abc123"
# Blocks at 0 idle LLM tokens with HMAC-SHA256 tamper verification:
mories-lite hook wait --hook-id <hook_id> --to-agent verifier --cursor-file ./qa.cursor
```

---

## 4. Storing Documents & R&D Knowledge + DB Original Viewer

### 4.1 Zero-Frontmatter Document & R&D Extraction
Ingesting `.md` or `.txt` notes (papers, patents, lab reports, ADRs) deterministically extracts:
- `doc_type` (`paper`, `patent`, `report`, `decision`, `knowledge`, `history`, `log`)
- `#tags`, key-value attributes, intact multi-column Markdown tables, LaTeX formulas (`$$...$$`), numeric measurements + units (`9.1 mS/cm`, `3.85 V`), figure captions/paths, and DOI / arXiv / patent IDs
- Exact line provenance: `source_file:line_start-line_end` (and optional `<!-- page: N -->` markers)

> *Note*: To keep `dependencies = []` and avoid binary parser CVEs, Mories Lite ingests `.md` and `.txt` directly. Convert PDF/DOCX/PPTX/XLSX files to Markdown first with `markitdown` or `docling`.

### 4.2 Serverless DB Original-Content Viewer (`mories-lite show`)
Even if the original local Markdown file is moved or deleted, you can inspect the exact text stored inside SQLite or reassemble the full document immediately:

```bash
# 1) Read stored record + graph links in terminal (no server required)
mories-lite show <item_id> --project my-rd --text

# 2) Reassemble every chunk belonging to the same source_file in document order
mories-lite show <item_id> --project my-rd --full-source --text

# 3) Export standalone zero-JS offline HTML (0600) and open in browser
mories-lite show <item_id> --project my-rd --full-source --open-html
```

---

## 5. Per-Project Memory Isolation & Ownership Controls

Mories Lite separates global personal knowledge (`personal.db`) from per-project SQLite WAL databases (`projects/<slug>.db`) so workstreams never pollute each other.

```text
~/.mories/lite/
├── personal.db              # Personal preferences & reusable cross-project truths
├── bindings.json            # Directory <-> project auto-binding (0600)
├── sources.json             # Multi-wiki auto-sync registry (0600, zero secrets)
└── projects/
    ├── my-app.db            # Isolated DB for my-app
    ├── rd-battery.db        # Isolated DB for battery R&D
    └── team-handbook.db     # Shared read-only Knowledge Pack DB [RO]
```

### Key Project Commands
```bash
# Create an isolated project DB and bind the current directory
mories-lite project init rd-battery --bind-cwd

# Bind or unbind any directory
mories-lite project bind rd-battery --dir ~/work/battery-repo
mories-lite project unbind --dir ~/work/battery-repo

# List all local databases with item counts and [RO] lock status
mories-lite projects

# Promote one reusable decision from a project DB into personal.db
mories-lite promote <item_id> --from-project rd-battery

# Local owner read-only lock / unlock ('personal' cannot be locked)
mories-lite project lock team-handbook
mories-lite project unlock team-handbook
```

---

## 6. Non-Destructive Obsidian / LLM-Wiki Migration

Keep your Obsidian vault or LLM-Wiki untouched (**0 bytes modified** in your folder). Mories Lite indexes it at **0 LLM cost**, tracks `SUPERSEDES` / `RELATED_TO` graphs, and exports clean Markdown back whenever needed.

```bash
# 1) Preview scanned files, dedup skips, and resolvable supersedes edges
mories-lite pipeline --from-wiki='./my-obsidian-vault' --profile='obsidian' --project='my-app' --dry-run

# 2) Run live 0-LLM ingestion + RELATED_TO graph linking + conflict audit
mories-lite pipeline --from-wiki='./my-obsidian-vault' --profile='obsidian' --project='my-app'

# 3) Ingest R&D notes (.md/.txt) and export clean Wiki View + Neo4j Cypher
mories-lite pipeline --from-wiki='./rd-notes' --profile='rd' --project='rd-battery' \
  --wiki-out='./clean-wiki' --graph-out='./knowledge_graph.cypher'
```

### Supported Profiles (`--profile`)
- `obsidian`: Obsidian vaults (`[[WikiLink]]`, YAML frontmatter, `#tags`)
- `llm-wiki`: Structured LLM-Wiki folders (`index.md`, 3-tier resolution for free-text `supersedes:`)
- `rd`: Research papers, patents, reports, and general `.md`/`.txt` (tables, LaTeX, units, DOI/patents, figures)
- `claude-md`: Parses `CLAUDE.md` / `AGENTS.md` rules and extracts `blocked_paths` into `working_state`

### Cross-Root Dedup & Offline Graph Interop
- `--dedup-mode content` (default): Re-importing the same file from a different root path (`/vault` vs `/vault/sub`) deduplicates cleanly by content SHA-256.
- **Export SQLite back to Markdown Wiki**: `mories-lite wiki-export --project my-app --out ./memory-wiki --include-superseded`
- **Offline Neo4j / GraphML / JSON-LD**: `mories-lite import-graph --in ./neo4j_apoc.jsonl --project my-app` / `mories-lite export-graph --project my-app --format cypher --out ./graph.cypher`

---

## 7. Multi-Wiki Auto-Sync (Local · GitHub · S3/MinIO/R2) & Continuous Watcher

Starting in `v0.9.6`, you can register multiple local vaults, GitHub repositories (public or private), and S3-compatible object storage buckets (AWS S3, MinIO, Cloudflare R2, NCP, GCS S3-Interop) in one registry and keep them incrementally synced at **0 LLM cost**.

### 7.1 How Incremental Sync Preserves Bi-Temporal Truth
- **New `.md` file** → `remember` with scoped provenance `<source_id>/<rel_path>` (multiple wikis can share one DB without `README.md` collisions).
- **Modified `.md` file** → Unchanged chunks stay untouched (`0` writes); changed chunks are inserted and linked via strictly linear `O(N)` `SUPERSEDES` edges (`git revert` stays acyclic via monotonic `file_rev` while preserving `as_of` time travel).
- **Renamed file (`a.md → b.md`)** → Exact-hash 1:1 same-source rename detection links `SUPERSEDES` without silent data loss.
- **Deleted file** → Revoked cleanly **only when the listing is complete (`is_complete=True`)**; truncated remote listings never trigger mass false revocations.

### 7.2 Registering Sources (`source add`)

#### (1) Local Obsidian / LLM-Wiki Folder
```bash
mories-lite source add my-vault ~/Obsidian/SecondBrain --profile obsidian --project personal-notes --interval 60
```

#### (2) GitHub Repository (`github://owner/repo[@branch][/subpath]`)
- **Public repos** require no token.
- **Private repos** require only a **Read-Only Fine-grained PAT (`Contents: Read-only`)** referenced via `--auth-env` or a `chmod 600` `--token-file` (never stored in `sources.json` or SQLite).
```bash
mkdir -p ~/.mories/lite/keys && chmod 700 ~/.mories/lite/keys
printf '%s\n' '<YOUR_READONLY_GITHUB_PAT>' > ~/.mories/lite/keys/corp_gh.token
chmod 600 ~/.mories/lite/keys/corp_gh.token

# Sync only docs/wiki inside a monorepo (HTTP 304 Not Modified costs 0 GitHub rate limit!)
mories-lite source add corp-wiki github://my-org/llm-wiki@main/docs/wiki \
  --profile llm-wiki --project corp-kb --interval 300 \
  --token-file ~/.mories/lite/keys/corp_gh.token
```

#### (3) Object Storage (`s3://bucket[/prefix]` — AWS S3 · MinIO · Cloudflare R2 · NCP · GCS)
- Uses pure-stdlib AWS Signature Version 4 (`boto3` not required).
- Always use a **Read-Only IAM key (`s3:ListBucket` + `s3:GetObject` only)**.
```bash
cat <<'EOF' > ~/.mories/lite/keys/minio.creds
[default]
aws_access_key_id = YOUR_READONLY_KEY
aws_secret_access_key = YOUR_READONLY_SECRET
EOF
chmod 600 ~/.mories/lite/keys/minio.creds

mories-lite source add rd-s3 s3://rd-bucket/llm-wiki \
  --endpoint https://minio.corp.internal:9000 \
  --region us-east-1 \
  --allow-private-endpoint \
  --ca-bundle ~/certs/corp-ca.pem \
  --profile rd --project rd-battery --interval 300 \
  --creds-file ~/.mories/lite/keys/minio.creds
```
*(Security note: even with `--allow-private-endpoint`, cloud IMDS IPs `169.254.169.254` / `fd00:ec2::254` / `100.100.100.200` and link-local ranges remain permanently blocked, and redirects are disabled on authenticated GitHub/S3 requests so credentials never leak cross-host.)*

### 7.3 Running Incremental Sync & Continuous Watcher (`sync` / `watch` / `prime --sync`)
```bash
# Inspect registered sources & last sync telemetry
mories-lite source list
mories-lite source show corp-wiki

# Dry-run preview & live incremental sync
mories-lite sync corp-wiki --dry-run
mories-lite sync --all

# Managed zero-zombie background watcher
# - Zero-Write Idle Poll Invariant: 0 DB/WAL/state writes when nothing changed
# - 2-phase 5-second local debounce prevents partial reads mid-editor-save
mories-lite watch start --interval 30
mories-lite watch status
mories-lite watch stop

# Zero-daemon alternative: sync on SessionStart within a strict 5-second budget
mories-lite prime --project corp-kb --sync --sync-timeout 5.0

# Unregister source (non-destructive by default; add --revoke-items to revoke synced DB chunks)
mories-lite source remove corp-wiki
```

---

## 8. Online Memory DB Switching, Maintenance & Mories Full Upgrade

### 8.1 Switching the Active Memory DB Mid-Conversation (Fixed 7-Tool MCP)
Without restarting MCP, your agent can discover every local database and switch live:
- **Inspect all DBs**: `mories_lite_index(action="list_projects")` returns item counts, `[RO]` status, topics, installed packs, and top tags.
- **Switch active main DB**: Ask your agent `"Switch to the rd-battery memory DB"` → calls `mories_lite_index(action="switch_project", project="rd-battery")`.

### 8.2 Maintenance, Direct Merge & Upgrading to Mories Full
```bash
# WAL truncate, VACUUM, and FTS5 optimization (preserves all lineage)
mories-lite compact --project my-app --prune-acked-inbox --prune-closed-sessions

# Merge a colleague's local .db file read-only with provenance tagging
mories-lite merge-db --from ./colleague.db --project rd-battery --source-pack colleague --dry-run

# Upgrade to Mories Full (PostgreSQL+pgvector, multi-tenant RBAC, KMS) when team scale demands it
mories-lite migrate --from-project rd-battery --to-full https://mories.internal --dry-run
```

---

## 9. Sharing Knowledge Packs (Export, Read-Only & MLPK1 Encryption)

Export only canonical `active` + `shared_local` team knowledge into a verifiable package for GitHub or internal hosting.
- **Excluded by default**: `personal.db`, private items, `working_state`, `experience` logs, `subject_id`, secret patterns, and internal `lite_sync_files` metadata.

### 9.1 Publishing a Read-Only & Encrypted Pack
```bash
# Optional: generate a 256-bit keyfile (0600, ALWAYS store outside --out!)
mories-lite pack keygen --out ../team-rd.key

# Build VACUUMed pack.db (or pack.db.enc) + SHA-256 manifest.json + README.md
# --read-only: auto-installs as an isolated read-only project DB on receiver side
# --encrypt: MLPK1 AES-256-GCM transit encryption (requires mories-lite[crypto])
mories-lite pack create \
  --project rd-battery \
  --name team-battery-rd \
  --out ./team-battery-rd-pack \
  --read-only \
  --encrypt \
  --key-file ../team-rd.key
```
*(Optional scope flags: `--include-experience`, `--include-working-states`, `--exclude-superseded`, `--include-tags`, `--doc-types`, `--include-ids`. Re-exporting from a `read_only` DB is blocked by default unless `--force` is passed.)*

### 9.2 Verifying & Installing a Pack
```bash
# 1) Curated Knowledge DB gate + pinned public-IP SSRF guard + SHA-256 verify
mories-lite pack verify 'https://github.com/your-org/team-battery-rd-pack'

# 2) Dry-run & install (read_only packs auto-isolate into projects/<pack-name>.db [RO])
mories-lite pack install 'https://github.com/your-org/team-battery-rd-pack' --key-file ../team-rd.key --dry-run
mories-lite pack install 'https://github.com/your-org/team-battery-rd-pack' --key-file ../team-rd.key

# 3) Isolate any read_write pack into its own project DB
mories-lite pack install 'https://github.com/your-org/public-pack' --as-project ext-public

# 4) Bi-temporal in-place upgrade when a pack releases a new version (v1 -> v2)
#    - Unchanged clauses kept, edited clauses auto-linked via SUPERSEDES, abolished clauses revoked (preserving `as_of`)
#    - Automatically creates a single-file SQLite rollback backup under ~/.mories/lite/backups/<slug>/ (last 5 kept)
mories-lite pack install 'https://github.com/your-org/team-battery-rd-pack' --key-file ../team-rd.key --upgrade --dry-run
mories-lite pack install 'https://github.com/your-org/team-battery-rd-pack' --key-file ../team-rd.key --upgrade

# Inspect installed packs, revision history & available rollback backups
mories-lite pack list --project team-battery-rd
mories-lite pack history --project team-battery-rd
```
> **Security Rule**: Never paste encryption keyfiles or passphrases into an agent chat. Run encrypted `pack install` directly in your local terminal via `--key-file` or `MORIES_LITE_PACK_KEY`.

---

## 10. Local Read-Only Web UI Dashboard Guide

The local Web UI is **strictly read-only** (`GET`/`HEAD` only, `405` on any write verb, loopback `127.0.0.1` only, zero external CDNs, strict CSP).

### 10.1 Starting & Stopping the UI (Zero Zombies)
```bash
# Foreground + open browser
mories-lite ui --project my-app --open

# Managed background lifecycle (0600 ui.state.json + authenticated /api/health)
mories-lite ui start --project my-app --open
mories-lite ui status
mories-lite ui stop

# Embedded daemon-thread UI tied to MCP server lifecycle
mories-lite serve --project my-app --with-ui
```

### 10.2 Dashboard Features Walkthrough
1. **Top Bar**: Project DB switcher (with `[RO]` lock badges), 1-click **Copy Switch-DB Prompt**, **EN / 한국어** language toggle, and **Light / Dark** theme toggle.
2. **KPIs, Distribution & Synced Wiki Sources**: Displays active truth count, superseded history, graph edges, installed packs, 0-LLM conflicts, and the **Synced Wiki Sources** status card (`local`/`github`/`s3` file counts, last sync status, and watcher `RUNNING`/`STOPPED` indicator — with all secrets and host absolute paths stripped).
3. **Search & Interactive SVG Knowledge Graph**: Bilingual search with `#tag` / pack filtering and 1–2 hop expansion. Click any node in the pure-SVG graph to jump straight to its DB original record (`/item/<id>`).
4. **DB Original-Content Viewer (`/item/<id>` & `/source`)**: Renders stored Markdown, structured provenance metadata (tables, formulas, measurements, `source:<id>`, `source_uri`, pack badge), graph relations, and the full reassembled document.
5. **4 Read-Only Visual Command Builders (Human Selects → Agent/Terminal Executes)**:
   - **Export Pack (`pack create`)**: Cherry-pick items, `doc_type`, `--read-only`, and `--encrypt` options.
   - **Import Pack (`pack verify / install`)**: Paste a GitHub or local pack URL and optional `--as-project` slug.
   - **Migrate Docs / Vault**: Client-side folder picker (`webkitdirectory`, **0 bytes uploaded**) to preview Obsidian/LLM-Wiki/R&D folders and generate safe CLI commands.
   - **Sync Multi-Wiki (Local · GitHub · S3)**: Compose safe `source add`, `sync`, and `watch start` commands using env var names or `0600` credential paths (warns immediately if a raw token is pasted).

---

## 11. Personal Use vs Building a Multi-Agent Service with Mories Lite (and When You Need Mories Full)

### 11.1 Personal / Solo-Developer Setup (Default)
For individual developers, researchers, and second-brain operators, run Mories Lite directly on your workstation with one isolated SQLite DB per project:

```bash
mories-lite project init my-app --bind-cwd
mories-lite setup claude-code --project my-app
mories-lite source add my-vault ~/Obsidian/Vault --profile obsidian --project my-app
mories-lite watch start --interval 30
```

Every session stays local (`0` external cloud DBs), and you can still consume shared team knowledge by installing read-only Knowledge Packs (`mories-lite pack install <url>`).

### 11.2 Building a Read-Mostly Multi-Agent / Web Service with Mories Lite
When your service is **read-mostly** (many concurrent end users querying policies, product manuals, SOPs, or technical KBs while maintainers publish revisions periodically), you can serve high read traffic with **Mories Lite** without standing up PostgreSQL or a vector cluster by following the **Domain-Sharded Read-Only Pack** pattern:

```text
                    +-------------------------------------------+
                    |      Web / Chat Gateway (Auth & Role)     |
                    +---------------------+---------------------+
                                          |
                                          v
                    +-------------------------------------------+
                    |    DomainAgentRouter (Role -> DB ACL)     |
                    +------+--------------+--------------+------+
                           |              |              |
         [employee, mgr]   v              v [mgr, sec]   v [employee, mgr]
                +----------------+ +-----------------+ +------------------+
                | hr-policy.db   | | security-pol.db | | approval-flow.db |
                |   [read_only]  | |   [read_only]   | |   [read_only]    |
                +----------------+ +-----------------+ +------------------+
                 Local NVMe/SSD replica per app server (zero network DB hop)
                 Updated per domain via: mories-lite pack install <url> --upgrade
```

**Why this scales cleanly on Mories Lite:**
1. **Zero writer-lock contention on the hot path**: All domain DBs are opened `read_only=True` during serving, so SQLite WAL supports parallel reads across workers/processes at sub-millisecond BM25 latency (`~0.5–3 ms` per domain).
2. **Horizontal read scaling**: Replicate the immutable `pack.db` files to each application container/host's local SSD (or bake them into deployment artifacts / pull via `pack install --upgrade`). Never share a live writable SQLite file over NFS/EFS.
3. **DB-level role isolation**: Because HR, Security, and Approval rules live in physically separate `.db` files, your gateway enforces coarse-grained access control simply by restricting which domain stores a given role can query (`employee` never touches `security-policy.db`).
4. **Independent zero-downtime domain updates**: When HR updates a lodging cap from `150,000 KRW` to `200,000 KRW`, publish a new `hr-policy` pack and run `pack install --upgrade` (or atomically swap the staged replica). Unchanged clauses stay intact, changed clauses auto-link `SUPERSEDES` (pruning the stale `150,000 KRW` clause), and an automatic SQLite rollback backup is saved under `~/.mories/lite/backups/`.
5. **Keep per-user chat logs out of the read-only packs**: Store user chat sessions or feedback in your app's own session store (or a separate append-only log DB) so policy packs remain clean and deterministic.

### 11.3 Runnable Sample Service & 3 Sample Knowledge Packs (`examples/domain_service/`)
The repository includes a complete, zero-dependency sample implementation and 3 SHA-256-sealed read-only domain packs (`hr-policy`, `security-policy`, `approval-flow`) under [`examples/domain_service/`](../examples/domain_service/):

```bash
# 1) Run the offline CLI walkthrough (routing, SUPERSEDES pruning, cross-domain fan-out, role 403)
python examples/domain_service/server.py --demo

# 2) Start the local HTTP server (http://127.0.0.1:8088)
python examples/domain_service/server.py --port 8088

# 3) Query as an employee (allowed: hr-policy, approval-flow)
curl -sG 'http://127.0.0.1:8088/api/ask' \
  --data-urlencode 'role=employee' \
  --data-urlencode 'q=출장 숙박비 한도'

# 4) Employee requesting security-policy -> HTTP 403 (DB-level isolation)
curl -iG 'http://127.0.0.1:8088/api/ask' \
  --data-urlencode 'role=employee' \
  --data-urlencode 'domain=security-policy' \
  --data-urlencode 'q=API key rotation'

# 5) Or verify & install a sample pack straight from GitHub into your local Mories Lite
mories-lite pack verify 'https://github.com/JungKiBong/mories-lite/tree/main/examples/domain_service/packs/hr-policy'
mories-lite pack install 'https://github.com/JungKiBong/mories-lite/tree/main/examples/domain_service/packs/hr-policy'
```

> **Production Note**: `examples/domain_service/server.py` uses Python's stdlib `ThreadingHTTPServer` so it runs with zero dependencies. For production web traffic, wrap the same `DomainAgentRouter` behind FastAPI/Uvicorn (`uvicorn app:app --workers 4`) or Gunicorn with real JWT/OIDC authentication (never trust a client-supplied `role` field in production) and set `local_ml_mode="off"` for predictable sub-millisecond latency (or share a single inference service if dense embeddings are needed).

### 11.4 When You Need Mories Full (Enterprise Scale Boundary)
Mories Lite is **not** meant to replace an enterprise database cluster. Upgrade to **Mories Full** when any of the following requirements apply:

| Requirement | Mories Lite (Domain-Sharded) | **Mories Full (Enterprise)** |
|---|---|---|
| **Shared Multi-User Live Writes** | Single writer per SQLite DB (not suited for heavy concurrent mutations on one DB) | **PostgreSQL MVCC** concurrent multi-user writes + transactional UPSERT |
| **Fine-Grained Multi-Tenant RBAC** | Coarse **DB-file level** isolation by domain | **Document / row / tenant / attribute RBAC** + centralized enterprise audit logs |
| **Knowledge Scale & Dense ANN** | Tuned for `<= ~20k–50k` items **per domain DB** (in-memory numpy/BM25) | **`100k–10M+` items** with `pgvector` quantized ANN + cross-encoder reranking |
| **Cross-Domain Multi-Hop Graph** | 1–2 hop `RELATED_TO` / `SUPERSEDES` inside each SQLite DB | **Cross-domain 3+ hop Neo4j graph** + org-wide consistency & conflict audits |
| **Key Management & Compliance** | Local `0600` keyfile or env var (`MORIES_LITE_KEK_B64`) | Centralized **KMS / Vault**, SLA monitoring, HA failover |

To migrate any Mories Lite project DB into Mories Full with zero data loss:
```bash
mories-lite migrate --from-project hr-policy --to-full https://mories.corp.internal --dry-run
mories-lite migrate --from-project hr-policy --to-full https://mories.corp.internal
```

### 11.5 Coexisting With Mories Full (Local-First Personal vs Full-First Shared/Project)
Mories Lite (`mories_lite_*`, 7 tools) and Mories Full (`mories_*`) never collide on tool names, ports, or database files — **however**, attaching both MCP servers to the same agent session without a routing rule can cause the LLM to split writes across both stores.

- **Recommended default**: Enable **either** Mories Lite (solo/local repos) **or** Mories Full (shared enterprise projects) per workspace.
- **Hybrid coexistence rule** (when running both in one client):
  - **Local-First (`mories_lite_*`)**: Personal/private notes, local Obsidian/Markdown wikis, local read-only Knowledge Packs, encrypted local email vaults, and ephemeral CLI log captures (`capture_id`).
  - **Full-First (`mories_*`)**: Shared team/organization knowledge, multi-agent/multi-user project memories, and durable enterprise System-of-Record decisions (set `MORIES_MCP_PROFILE=core` to reduce Full from 31 to 11 tools).
  - **No Split-Brain**: Never split writes for the same topic across both servers; when ambiguous, confirm with the user first.
- Run `mories-lite doctor` to check whether any local client (`claude-code`, `cursor`, `codex`, `hermes`) has both servers registered simultaneously.

---

## 12. Privacy-First 0-LLM Email Graph Vault & Cloud-LLM Firewall

To organize personal or corporate emails (including proprietary encrypted corporate formats) without sending raw emails to cloud LLMs or leaking plaintext files on disk:

1. **Create an External `0600` KEK & Encrypted Vault**:
   ```bash
   mories-lite kek-init --out ~/.mories_keys/corp-mail.kek
   mories-lite --crypto --kek-file ~/.mories_keys/corp-mail.kek --require-kek project init my-corp-mail
   ```
2. **Pipe Decrypted Emails Over RAM `stdin` (Zero Temp Files on Disk)**:
   - Supports `mories.mail_message.v1` JSONL streams (`--from-jsonl -`, see [`examples/mail_adapter/corp_mail_adapter_template.py`](../examples/mail_adapter/corp_mail_adapter_template.py)) as well as `--from-eml`, `--from-mbox`, and `--from-maildir`.
   - Performs 0-LLM JWZ threading, Korean/English quoted-chain decomposition (delta-only storage), inverted-index 5-gram shingle matching for headerless forwards, `Scope x Intent` classification, fail-closed `trust_tier` Anti-IPI/Anti-Spoofing `SUPERSEDES` gating, `Bcc` isolation (`bcc_local_only`), and PII/secret redaction.
   ```bash
   python examples/mail_adapter/corp_mail_adapter_template.py --demo | \
     mories-lite --kek-file ~/.mories_keys/corp-mail.kek --require-kek \
     mail-ingest --project my-corp-mail --from-jsonl - \
     --me me@corp.internal --internal-domain corp.internal

   # Local 0-LLM digest (prunes superseded notices, surfaces active requests & deadlines)
   mories-lite --kek-file ~/.mories_keys/corp-mail.kek --require-kek \
     mail-digest --project my-corp-mail --allow-plaintext-stdout
   ```
3. **Firewall Cloud LLMs (`MORIES_LITE_ALLOWED_PROJECTS`)**:
   - In your cloud-LLM MCP config (Claude Code / OpenCode / Codex), set `MORIES_LITE_ALLOWED_PROJECTS="work-code,company-hr"` and `MORIES_LITE_MCP_DISABLE_EXPORT="1"` (and never pass `MORIES_LITE_KEK_FILE`). Private/email vaults are completely hidden from `list_projects`, `switch_project`, and embedded Web UI.

---

## 13. Context-Window Savings: Ephemeral Capture, Passive Activity Hooks & Fuzzy Search (`v0.10.0+`)

Long coding sessions often blow up LLM context windows with 50–200 KB test logs, stack traces, or build dumps. Mories Lite `v0.10.0` offloads bulky transient outputs into a **disposable TTL sidecar** (`~/.mories/lite/ephemeral/<project>.db`, `0600`) without adding any remote-code-execution sandbox tool, without touching your main System-of-Record DB (works even on `read_only=1` Knowledge Packs), and while keeping the fixed **7-tool MCP** surface:

1. **Pipe Bulky Command Output Through `mories-lite capture`**:
   ```bash
   pytest -vv 2>&1 | mories-lite capture --project my-app --intent "FAILED AssertionError" --title "pytest-billing"
   ```
   - Automatically scrubs API keys, JWTs, DB/HTTPS URL credentials, JSON/CLI secret assignments, RRNs, credit cards, and `Bcc:` headers **before** writing to the sidecar.
   - Returns only a compact `<untrusted_recalled_memory>` snippet summary (`<= 4 KB` default) plus a `capture_id` (`cap_...`), saving 90%+ of raw output tokens.
   - Re-query any other part of the captured log directly from your agent using `mories_lite_search(query="gateway_timeout", capture_id="cap_...")`.
2. **Metadata-Only `PostToolUse` Session Activity (`mories-lite track-event`)**:
   - `mories-lite setup claude-code --project my-app` now registers a non-blocking `PostToolUse` hook (`mories-lite track-event`) that records only relative file paths, exit codes, git subcommands, test runner names, and memory-write tool names (**never raw command arguments or stderr text**).
   - `mories-lite prime` and `mories-lite pre-compact` surface recent edits, failed runners, and live `capture_id`s inside a separate `<untrusted_session_activity>` block scoped by `MORIES_LITE_AGENT_ID`.
   - Inspect live savings telemetry via `mories-lite status` / `mories_lite_status` / Web UI, and purge early anytime with `mories-lite compact --project my-app --purge-ephemeral`.
3. **Code-Aware Identifier Splitting & Opt-In 3-Gram Fuzzy Search**:
   - `camelCase`, `PascalCase`, and `snake_case` identifiers (e.g., `getUserById`, `gateway_timeout`) are automatically sub-tokenized for exact partial matches while preserving pure hex hashes.
   - Typo-tolerant 3-gram substring fallback is always active on `ephemeral` captures and **opt-in** on main `memory`/`corpus` recall via `fuzzy=True`.
4. **Encrypted Vaults Fail Closed**:
   - Projects with `crypto_enabled=True` (or `MORIES_LITE_CRYPTO=1`) refuse plaintext ephemeral capture/event persistence by default unless `--allow-plaintext-ephemeral` is explicitly passed.
