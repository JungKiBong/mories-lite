<div align="center">

# Mories Lite

**자가감사·검증 가능한 양시간(Bi-Temporal) AI 에이전트 메모리 원장 (System of Record)**  
*내부는 SQLite WAL + FTS5 · 사람이 열어볼 땐 Markdown Wiki View · Zero Docker*

[![PyPI](https://img.shields.io/pypi/v/mories-lite.svg)](https://pypi.org/project/mories-lite/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Zero Docker](https://img.shields.io/badge/Runtime-Zero_Docker_%C2%B7_Stdlib_Core-059669)](#30초-빠른-시작)
[![Tests](https://img.shields.io/badge/Tests-33_Passed_%C2%B7_Pure_Stdlib-16a34a)](tests/test_oss_mories_lite.py)
[![MCP](https://img.shields.io/badge/MCP-7_Tools_Stdio-7c3aed)](#mcp-및-에이전트-스킬-연동)

**[English](README.md)** · **[한국어 (Korean)](README_KO.md)** · **[아키텍처 문서](docs/ARCHITECTURE.md)** · **[에이전트 스킬](skills/mories-lite/SKILL.md)** · **[기술 블로그 상세편](docs/BLOG_DRAFT_KO.md)**

</div>

---

<p align="center">
  <img src="assets/demo.gif" alt="Mories Lite 실행 데모" width="960" />
</p>

## 왜 Mories Lite인가?

Mem0, Zep/Graphiti, Letta, LLM-Wiki 같은 기존 에이전트 메모리 도구는 영구 저장·검색·시간 그래프·Markdown 정리를 대중화했습니다. 하지만 실제 장기 업무와 엔터프라이즈 환경에서는 여전히 **5가지 프로덕션 장애**가 조용히 터집니다.

| 실전 장애 유형 | 일반 Append-Only RAG / 순수 Markdown Wiki | **Mories Lite (Apache-2.0)** |
|---|---|---|
| **1. 부정어 검색 붕괴 (Anti-Pink-Elephant)** | `blocked_paths`·*"8080 포트 제외"*를 Dense 쿼리에 넣으면 금지 문서가 1등으로 올라옴 (**Recall@1 `-70.8 ~ -95.8 pp` 붕괴**) | `working_state` 아웃오브밴드 분리 + Fail-Closed **Positive-Intent Guard** (`bge-m3` **`100.0%` R@1 / 유출 `0.0%`**) |
| **2. 업데이트 체인 구버전 유출** | `LongMemEval-S` `knowledge-update` Top-5의 **`87.2%`**에서 폐기된 구버전 세션이 섞여 나옴 | 양시간 `SUPERSEDES` + **C3 `prune_and_hydrate`** (**`89.7%`** 최신 Top-5, 구버전 유출 **`0%`**, `as_of` 복원 **`85.9%`**) |
| **3. 미보정 환각 단언** | 검색 Top-K를 통계적 오탐 상한 없이 주입 (`LoCoMo-10` 미보정 **FP `18.0%`**) | 유한 표본 **Split-Conformal NLI 게이트 (`certify`)** (`α=0.01` 실측 **FP `0.5%`**, `DeBERTa-v3` **Precision `97.7%`**) |
| **4. 스펙 드리프트 & 멀티에이전트 덮어쓰기** | 에이전트 간 상충 스펙이 방치되고, Markdown 위키가 감사 없이 노후화됨 | **0-LLM 결정론적 자가감사(`mories-lite audit`)** (`100%` Precision, 옵션 `--nli`) + `collab_conflict`(`auto_mutated=False`) + **Markdown Wiki View** |
| **5. 삭제 잔존 & 폴링 토큰 낭비** | SQLite `DELETE` 후에도 `.db` 원시 바이트에 평문 잔존; 크론 폴링은 대기 LLM 토큰 낭비·크래시 시 유실 | 항목별 **AES-256-GCM DEK Crypto-Shredding** (**디스크 평문 `0 bytes`** + 외부 KEK `MORIES_LITE_KEK_B64`) + **0-토큰 HMAC Pull 훅** (**`1.0 ms`**, `manual-ack`) |

---

## 실제 공개 벤치마크 실측 결과 (공개 데이터셋 + 실제 신경망 모델)

<p align="center">
  <img src="assets/benchmarks.png" alt="Mories Lite 공개 벤치마크 요약" width="960" />
</p>

모든 수치는 Apple Silicon(`mps`) 로컬 환경에서 **실제 신경망 모델**과 **공개 벤치마크(`LoCoMo-10` ACL 2024, `LongMemEval-S` ICLR 2025)**로 직접 측정했으며, 원본 JSON은 [`benchmarks/results/`](benchmarks/results/)에 그대로 공개되어 있습니다.

### 1. 실제 Dense 임베딩 Anti-Pink-Elephant 붕괴 ([`bench_anti_pink_elephant_dense.py`](benchmarks/bench_anti_pink_elephant_dense.py))
*영/한 운영 제약 시나리오 24건 + 실제 LoCoMo-10 대화 방해문서 80건 (`corpus_size = 128`).*

| 임베딩 모델 | 차원 | 부정어 쿼리 R@1 (유출률) | 정방향 쿼리 R@1 | 붕괴 폭 | Mories Lite 동일 128문서 R@1 (필터 없음) | Mories Lite `working_state` 분리 R@1 (유출률) |
|---|---:|---:|---:|---:|---:|---:|
| **`BAAI/bge-m3`** | 1024 | 0.0% (**100.0%**) | 95.8% | **-95.8 pp** | **100.0%** (**0.0%**) | **100.0%** (**0.0%**) |
| **`all-MiniLM-L6-v2`** | 384 | 4.2% (**95.8%**) | 75.0% (EN 85.0%) | **-70.8 pp** | 75.0% (16.7%) | **95.8%** (**0.0%**) |

> **정직한 측정 범위 주석:** 에이전트가 `blocked_paths`/부정 절을 Dense 쿼리에 결합했을 때의 최악 붕괴 케이스를 실측합니다. `memory_kind` 필터 없는 동일 128문서에서도 소형 영문 모델 `MiniLM`은 정방향 쿼리 시 `16.7%` 유출이 남으며, `blocked_paths`를 `working_state`로 분리하면 유출 `0.0%` · R@1 `95.8%`로 해소됩니다.

### 2. 공개 `LoCoMo-10` Split-Conformal NLI 인증 ([`bench_conformal_locomo.py`](benchmarks/bench_conformal_locomo.py))
*800쌍 풀 중 **실제 600쌍 채점** (교정 음성 200쌍 + 홀드아웃 테스트 양성 200쌍·하드 네거티브 200쌍, 제로 리키지).*

| 검증 모델 | 설정 | 임계값 | 테스트 Empirical FP | Grounded Recall | Precision | 기권율 |
|---|---|---:|---:|---:|---:|---:|
| `BAAI/bge-reranker-v2-m3` | 미보정 (`score > 0`) | `0.0000` | 18.0% (36/200) | 65.0% | 78.3% | 58.5% |
| `BAAI/bge-reranker-v2-m3` | **Split-Conformal (`α = 0.01`)** | `5.0056` | **0.5% (1/200)** | 8.0% | 94.1% | 95.8% |
| `DeBERTa-v3-base-mnli-fever-anli` | 미보정 (`log-odds > 0`) | `0.0000` | 5.0% (10/200) | 48.0% | 90.6% | 73.5% |
| `DeBERTa-v3-base-mnli-fever-anli` | **Split-Conformal (`α = 0.01`)** | `3.3555` | **0.5% (1/200)** | **21.0%** (**2.6×**) | **97.7%** | 89.3% |

### 3. 공개 `LongMemEval-S` `knowledge-update` Belief Revision ([`bench_longmemeval_updates.py`](benchmarks/bench_longmemeval_updates.py))
*ICLR 2025 `LongMemEval-S` 전체 **78문항 (3,706개 실제 대화 세션)**, `BAAI/bge-m3` (1024d).*

| 지표 (n = 78 멀티세션 업데이트 체인) | 결과 |
|---|---:|
| 순수 Dense `bge-m3` Recall@5 (전체 정답 / 최신 세션) | 96.2% / 89.7% |
| 순수 Dense `bge-m3` Recall@1 (**최신 업데이트 세션**) | **55.1%** |
| **Append-Only Dense Top-5 구버전 세션 유출률** | **87.2%** (68/78) |
| **Mories Lite C3 프루닝 최신 Clean Top-5** (`SUPERSEDES`, 유출 `0%`) | **89.7%** (70/78) |
| **Mories Lite `as_of` 업데이트 이전 트랜잭션 시점 복원 (Top-5)** | **85.9%** (67/78) |

> **정직한 측정 범위 주석:** 순수 Dense는 전체 3,706세션을 대상으로 측정했고, `MoriesLiteStore` C3 프루닝은 문항당 Top-10 Dense 풀 + 정답 체인(`~10~12`세션)에 **Oracle `SUPERSEDES` 계보**를 적용한 저장소·프루닝 게이트 상한 검증입니다(`as_of`는 트랜잭션 시각 `created_at <= as_of` 기준). LLM 기반 업데이트 추출은 SoR과 분리해 두었으며, 운영 스펙 모순은 `mories-lite audit`으로 0-LLM 탐지합니다.

### 4. 포렌식 삭제 · 0-토큰 Pull 훅 · SQLite 내장 FTS5 확장성

| 항목 | 일반 베이스라인 | **Mories Lite** |
|---|---|---|
| 삭제 후 `.db` / `-wal` / `-shm` 원시 디스크 평문 잔존 | `naive_plain.db`에 **1건 잔존** | `forget_subject(..., confirmed=True)` 전후 **`0 bytes`** |
| 1,000건 링: 노이즈 999건 뒤 타깃 1건 SQL pushdown | 전수 페이지 스캔 / 워터마크 유실 | **`1.0 ms`** 단일 조회 · 대기 LLM 토큰 **`0`** · 변조 Fail-Closed |
| SQLite 내장 **FTS5** + **한·영 BM25** 검색 (`v0.7.0`, 한국어 조사/복합어/기술 ID, 정본 우선순위, 0-bit private 격리) | 일반 `.md` BM25: `44.4%` R@1, 구버전 `100%` 누출 | **`100%` R@1** (일지 50·500건 혼재), 구버전 누출 **`0%`**, 5k 기준 **`0.56 ms`** (`5k 쓰기 2.03s`) |

---

## `v0.9.0` 신규 기능: 공유 지식팩 표준 (`mories-lite pack`) & 에이전트 자동 설치 스킬

- **원커맨드 GitHub / HTTPS / 로컬 지식팩 표준 (`mories-lite pack`)**: 팀·연구자가 GitHub에 `manifest.json` + `pack.db`(또는 `pack.bundle.json`) + `README.md` 형태로 지식팩을 올려두면, 로컬 AI 에이전트가 주소 하나로 안전하게 검증·설치할 수 있는 표준 포맷(`mories.knowledge_pack.v1`)을 제공합니다.
  - `mories-lite pack create`: `active` + `shared_local` 정본 지식(`decision`/`fact`/`synthesis`)만 선별해 새 `VACUUM` 단일 파일 `pack.db`(개인 DB·private·삭제 잔여 데이터·WAL 사이드카 0바이트, **기본값에서 `working_state` 작업기억과 `experience` 일지 자동 제외**, 암호화 DB 기본 차단)와 SHA-256 봉인 `manifest.json`·`README.md`를 생성합니다. 프로젝트 이력/인수인계나 선택 공유 시 `--include-experience`, `--include-working-states`, `--exclude-superseded`, `--exclude-external-packs`, `--doc-types`, `--include-tags`, `--include-ids`로 정밀 선택할 수 있습니다.
  - **로컬 대시보드(`mories-lite ui`) 지식팩 내보내기·불러오기·볼트 마이그레이션 빌더**: 대시보드의 완전 읽기 전용 보안(쓰기 API 0개·CSRF 0%)을 유지한 채, 사람이 화면에서 기억을 체크박스·필터로 선택하거나 로컬 Obsidian/LLM-Wiki/R&D 폴더를 브라우저에서 미리보기(`webkitdirectory`, 업로드 0바이트·프로파일 자동 감지)하면 단일 따옴표 이스케이프 CLI 명령과 **에이전트 지시 프롬프트**를 1클릭 복사해 에이전트가 **내보내기(`pack create`) · 불러오기(`pack verify/install`) · 0-LLM 볼트 마이그레이션(`pipeline`/`import-graph`)**을 자동 수행하게 할 수 있습니다.
  - `mories-lite pack verify <github-url-or-path>` & `mories-lite pack install <github-url-or-path>`: GitHub 저장소/트리/파일 URL과 HTTPS `manifest.json`/`.bundle.json`, SHA-256 고정 `.db` URL을 지원하며 **HTTPS 전용**, **공인 IP 고정 SSRF·DNS 리바인딩 차단**, **리다이렉트 검증**, **스트리밍 용량 제한**, **`manifest_sha256` + `artifact.sha256` + `size_bytes` 무결성 검증**, **`--dry-run` 미리보기**, `pack:<이름>` 출처 태깅 및 설치 후 0-LLM 모순 감사를 자동 수행합니다.
  - `mories-lite pack list`: 현재 DB에 설치된 외부 지식팩 목록과 항목·문서 유형 통계를 조회합니다.
- **번들 [`skills/mories-lite/SKILL.md`](skills/mories-lite/SKILL.md) `v0.9.0` 업그레이드**: Claude Code·Codex·Cursor·Antigravity가 GitHub 지식팩 주소를 받았을 때의 표준 절차(`pack verify` → `--dry-run` → `pack install` → 모순 보고), `tag="pack:..."`/`doc_type`/`expand_hops` 그래프 검색, `source_file:line_start-line_end` 출처 필수 인용 규칙을 내장했습니다.

## `v0.8.0`: 공유 `.db` 병합 (`merge-db`) & 로컬 읽기 전용 대시보드 (`ui`)

- **안전한 `.db` · JSON 지식팩 공유/병합 (`merge-db`, `import --source-pack`)**: 회사·동료의 Mories Lite `.db` 파일을 **완전 읽기 전용**(`?mode=ro`, `PRAGMA query_only=ON`, `PRAGMA trusted_schema=OFF`, `shared_local` 전용, 암호화 소스 DB 차단)으로 열어 `SUPERSEDES`/`CONTRADICTS`/`RELATED_TO` 관계와 함께 멱등 병합합니다. 모든 항목에 `source_pack`·`pack:<이름>` 태그·원본 DB SHA-256 출처를 자동 부착하고 `working_state`는 `pack/<이름>/...`로 격리하며, 병합 직후 내 기존 결정문과의 모순 여부를 0-LLM `audit`으로 자동 점검합니다.
- **로컬 메모리 현황 대시보드 & 실시간 검색 UI (`mories-lite ui`)**: 외부 CDN·의존성 0개의 순수 stdlib 로컬 웹 화면(`127.0.0.1` 루프백 전용, `GET`/`HEAD` 읽기 전용, DNS 리바인딩 `Host` 차단, 엄격한 CSP, `textContent` DOM 렌더링, 암호화 DB 기본 차단)으로 프로젝트별 KPI·문서 유형·공유 팩·0-LLM 모순 현황과 한·영 BM25 검색(`doc_type`/`tag`/`C3`/`expand_hops=1..2` 연관 그래프 및 출처 카드)을 한눈에 조회할 수 있습니다.

## `v0.7.0` 신규 기능: 범용·R&D 문서 자동 추출, 관계 그래프 & 0-LLM 마이그레이션

`Mories Lite v0.7.0`은 AI 에이전트 메모리 원장뿐 아니라 **일반 문서·옵시디언·R&D(논문·특허·보고서·지식·이력·일지) 지식베이스**로도 외부 의존성과 LLM 호출 없이 바로 동작합니다.

- **한·영 Okapi BM25 + 정본 우선 랭킹**: 기본 `recall()`에서 한국어 조사(`게이트웨이는`/`API는`)·복합어·기술 ID(`ISO-26262`, `v2.84`)를 지원하고, 수백 건의 최신 일일 로그(`experience`)가 쌓여도 핵심 `decision`/`fact`가 1순위를 유지합니다 (`shared_local` 전용 FTS5로 타 에이전트 private 항목 0-bit 오라클 차단).
- **프론트매터 없는 일반 `.md`/`.txt` 자동 추출 (`--profile rd|obsidian|llm-wiki|claude-md`)**: 문서 유형(`paper`/`patent`/`report`/`decision`/`knowledge`/`history`/`log`), 인라인 `#태그`, `Key: Value`/2열 속성표, **다열 실험표**(`metadata.tables`), **LaTeX 수식**(`$$...$$`, `\begin{equation}`, 인라인 수식 → `metadata.formulas`), **물리 수치·단위**(`8.4 mS/cm`, `520°C`, `215 mAh/g` → `metadata.measurements`), **그래프/그림 참조**(`![Fig. 3](...)` → `metadata.figures`), DOI/arXiv/특허·규격 ID, 정확한 **`source_file`, `line_start`~`line_end`, `page` 출처 좌표**를 자동 추출합니다. 8,000자 분할 시 표와 수식 블록 중간이 잘리지 않도록 **블록 보호 청킹**을 적용하며, MCP 지침에 출처 필수 인용 규칙(`PROVENANCE RULE`)을 내장했습니다.
- **`RELATED_TO` 관계 그래프 & `expand_hops=1..2` 동시 검색**: `[[WikiLink]]`, 볼트 내부 상대 링크(`[참고](../papers/foo.md)`), 공유 식별자/희귀 태그를 `RELATED_TO` 엣지로 자동 연결하고(`SUPERSEDES`/`CONTRADICTS` C3 프루닝과 완전 분리), `doc_type`/`tag` 필터 및 `related_items` 1~2홉 연관 검색을 지원합니다.
- **0-LLM 마이그레이션 파이프라인 & 오프라인 그래프 연동**: `import-wiki` / `import-graph` / `export-graph` / `pipeline`으로 Obsidian, LLM-Wiki, `CLAUDE.md`(부정 제약 → `working_state.blocked_paths` 자동 분리), Neo4j APOC JSONL, Cypher, GraphML(XXE 차단), JSON-LD를 런타임 드라이버 없이 오프라인으로 입출력합니다.

---

## 30초 빠른 시작

### 설치

```bash
# 코어 설치 (Zero Docker, 외부 필수 의존성 0개 — 순수 Python 3.10+ 표준 라이브러리)
pip install mories-lite

# 선택 기능별 설치:
pip install "mories-lite[mcp]"       # 7-툴 stdio FastMCP 서버
pip install "mories-lite[crypto]"    # AES-256-GCM DEK Crypto-Shredding + 외부 KEK 래핑
pip install "mories-lite[local-ml]"  # 로컬 오프라인 bge-m3 + DeBERTa-v3 / bge-reranker
pip install "mories-lite[dev]"       # Pytest 테스트 스위트

# uvx 무설치 MCP 즉시 실행:
uvx --from "mories-lite[mcp]" mories-lite serve
```

### CLI 한눈에 보기

```bash
# 1) 프로젝트별 격리 DB 생성 & 워크스페이스 바인딩 (catalog.db 없음)
mories-lite project init my-app --bind-cwd
mories-lite projects

# 2) 0-LLM 라이프사이클 훅 (Claude Code / Cursor / Codex)
mories-lite setup claude-code --project my-app
mories-lite prime --project my-app            # SessionStart 자동 주입 (<50ms, 0 LLM 토큰)
mories-lite pre-compact --project my-app      # 압축 직전 체크포인트 리마인드 + 0-LLM 모순 경고

# 3) 자가감사 · Obsidian Markdown Wiki · 개인 교훈 승격 · In-DB 컴팩트
mories-lite audit --project my-app --auto-link
mories-lite audit --project my-app --nli      # 오프라인 로컬 DeBERTa-v3 의미 모순 감사
mories-lite wiki-export --project my-app --out ./memory-wiki --include-superseded
mories-lite promote <item_id> --from-project my-app
mories-lite compact --project my-app --prune-acked-inbox --prune-closed-sessions

# 4) 0-LLM 마이그레이션 · 공유 지식팩 표준 (`v0.9.0`) · 로컬 대시보드 UI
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

# 5) 0-토큰 Pull 훅 CLI (별도 mories_event_hooks.sqlite3 버스) & 1-커맨드 Full 승급
mories-lite hook register --name team-bus --event-types agent_handoff
mories-lite migrate --from-project my-app --to-full https://mories.internal --dry-run
```

---

## MCP 및 에이전트 스킬 연동

**MCP (`mories-lite serve`, 7개 툴)**로 실행 계층을 연결하고, **[`skills/mories-lite/SKILL.md`](skills/mories-lite/SKILL.md)**로 에이전트 운영 규칙(Turn-0 `reflect`, 정방향 검색, `SUPERSEDES` 계보, 종료 시 `audit`·`wiki_export`)을 함께 적용하는 것을 권장합니다.

`mories-lite setup claude-code --project my-app`으로 `mcpServers` + `SessionStart`(`prime`) / `PreCompact`(`pre-compact`) 설정을 바로 생성할 수 있습니다:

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

- **프로젝트별 격리 (`v0.6.0`)**: `~/.mories/lite/projects/<slug>.db`와 전역 `~/.mories/lite/personal.db`를 분리 유지하며, 사용자 소유 `0600` `bindings.json`만 신뢰합니다 *(레포 내 설정 파일 미신뢰)*. `mories-lite prime`은 0-LLM·`<50 ms`로 C3 최신 결정 + `working_state` + `[Personal Guardrails]`를 `<untrusted_recalled_memory>` 래핑으로 안전하게 주입합니다.
- **제공 7-툴 (상한 불변)**: `mories_lite_status`, `mories_lite_index` (`index`/`reflect`/`upsert_synthesis`/`audit`/`wiki_export`/세션/핸드오프), `mories_lite_remember`, `mories_lite_search`, `mories_lite_certify`, `mories_lite_item` (`detail`/`revoke`/`link_relation`/`unlink_relation`/`shred`/`forget_subject`/`promote_to_personal`), `mories_lite_export`.
- **스킬 적용**: [`skills/mories-lite/SKILL.md`](skills/mories-lite/SKILL.md)를 사용 중인 에이전트 스킬 폴더(예: `~/.agents/skills/mories-lite/SKILL.md` 또는 `.claude/skills/mories-lite/SKILL.md`)에 복사하세요.

---

## 정직한 범위 및 라이선스

- **단일 노드 SQLite WAL**: 내장 FTS5로 평문 2만 건까지 밀리초대(`0.13~1.02 ms`, 하이브리드 `38.4 ms`, 5k 연속 쓰기 `~2.2s`, R@1 `100%`)를 지원합니다. 수십만 건 분산 ANN(pgvector/Qdrant/RaBitQ), Neo4j 온톨로지, 외부 Vault KMS, Ed25519 PoP/RBAC 멀티테넌시가 필요해지면 `mories-lite migrate --from-project <slug> --to-full <url>`로 무손실 승급할 수 있습니다.
- **암호화 모델**: `crypto_enabled=True`는 삭제 후 복구 차단(DEK Crypto-Shredding, `0 bytes`)을 보장하며, 활성 `.db` 파일 탈취까지 방어하려면 32바이트 외부 KEK(`MORIES_LITE_KEK_B64` / `kek_bytes=`)를 전달해 DEK를 AES-256-GCM 래핑하세요.
- **라이선스**: **Apache License 2.0** — [LICENSE](LICENSE) 참조.
