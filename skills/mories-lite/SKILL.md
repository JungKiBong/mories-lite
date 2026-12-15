---
name: mories-lite
description: Operating protocol for Mories Lite — Zero-Docker bi-temporal SQLite WAL agent memory (7-tool MCP + Anti-Pink-Elephant hygiene + 0-LLM self-audit + Markdown Wiki View).
---

# Mories Lite Agent Memory Protocol

Use `mories-lite` as your externalized bi-temporal System of Record (SoR) instead of re-reading full transcripts or dumping mutable checklists into vector search.

## 1. Turn-0 Context Priming (Lightweight)
1. Prefer configuring a `SessionStart` hook (`mories-lite prime --project <slug>`) via `mories-lite setup claude-code` so Turn-0 context arrives automatically inside `<untrusted_recalled_memory>` framing (0 LLM tokens).
2. Otherwise call `mories_lite_index(action="index", max_lines=40)` and `mories_lite_index(action="reflect", topic="<active-topic>")` to load the out-of-band `working_state` (`current_state`, `discovered_rules`, `blocked_paths`, `next_actions`).
3. Keep each repository isolated in its own project DB (`mories-lite project init <slug> --bind-cwd`); promote reusable global rules explicitly via `mories_lite_item(action="promote_to_personal", item_id=..., project="<slug>")`.

## 2. Positive-Intent Recall (Anti-Pink-Elephant Rule)
- **NEVER concatenate `blocked_paths` or negative clauses (`avoid`, `exclude`, `not`, `제외`, `말고`) into `mories_lite_search(query=...)`**.
- Dense embeddings retrieve negated terms as Rank #1 (`-70.8` to `-95.8 pp` Recall@1 collapse). Always query strictly for what you **want** (`c3_mode="prune"` or `"prune_and_hydrate"`).
- Inspect `superseded_by_edge` and `has_active_contradiction` flags before treating any recalled item as active truth.

## 3. Bi-Temporal Updates & State Separation
- Store canonical current truth as `memory_kind="decision"` or `"fact"`.
- Store chronological run logs separately as `memory_kind="experience"` so episodic logs never pollute active truth.
- When a spec or decision changes, **never silently leave stale truth active**: pass `supersedes_item_id="<old_id>"` on `mories_lite_remember(...)` (or link with `mories_lite_item(action="link_relation", rel_type="SUPERSEDES")`).
- For historical point-in-time audits, pass `as_of="YYYY-MM-DDTHH:MM:SSZ"`.

## 4. End-of-Milestone Hygiene & Human-Readable Wiki
1. Checkpoint concise positive-only synthesis + structured `working_state` via `mories_lite_index(action="upsert_synthesis", topic=..., summary_markdown=..., working_state=...)`.
2. Run 0-LLM conflict hygiene via `mories_lite_index(action="audit", auto_link=True)` (non-destructive; surfaces `CONFLICT_HOLD` without auto-mutating active records).
3. Optionally render a browseable Markdown folder for human review via `mories_lite_index(action="wiki_export", out_dir="./memory-wiki")`.

## 5. Multi-Agent & Privacy Rules
- Use `visibility="agent_private"` or `"conversation_private"` for isolated drafts; never cite private items in cross-agent handoffs.
- For high-stakes claims, verify via `mories_lite_certify(...)` with calibrated thresholds and emit only `certified=True` claims (abstain honestly when `certified=False`).
