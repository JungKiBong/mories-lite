<div align="center">

# Mories Lite

**구버전을 잊고 진실만 남기는 로컬 AI 메모리 — Zero Docker, Zero LLM Tax.**  
*SQLite WAL + FTS5 엔진 · 비파괴 Obsidian / LLM-Wiki 연동 · GitHub URL 1줄 지식팩 공유*

[![PyPI](https://img.shields.io/pypi/v/mories-lite.svg)](https://pypi.org/project/mories-lite/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Zero Docker](https://img.shields.io/badge/Core-Zero_Docker_%C2%B7_Pure_Stdlib-059669)](#30초-빠른-시작)
[![MCP](https://img.shields.io/badge/MCP-7_Tools_Stdio-7c3aed)](#mcp-에이전트-스킬-및-10줄-python-sdk)

**[English](README.md)** · **[한국어 (Korean)](README_KO.md)** · **[사용 가이드 (KR)](docs/USER_GUIDE_KO.md)** · **[User Guide (EN)](docs/USER_GUIDE.md)** · **[Changelog](CHANGELOG.md)** · **[아키텍처](docs/ARCHITECTURE.md)** · **[에이전트 스킬](skills/mories-lite/SKILL.md)** · **[기술 해설](docs/BLOG_DRAFT_KO.md)**

</div>

---

<p align="center">
  <img src="assets/demo.gif" alt="Mories Lite 터미널 데모" width="920" />
</p>

## 30초 빠른 시작

핵심 메모리 원장, 한·영 조사 BM25, 양시간 계보(`SUPERSEDES`), 0-LLM 자가감사, 공유 지식팩(`pack`), 0-토큰 Pull 훅, 로컬 읽기 전용 대시보드(`ui`)가 **순수 Python 3.10+ 표준 라이브러리(`dependencies = []`, Zero Docker)**만으로 즉시 동작합니다.

```bash
# 1) 설치 (Claude Code / Cursor / Codex 연동 시 [mcp] 포함)
pip install "mories-lite[mcp]"

# 2) 프로젝트별 격리 SQLite WAL DB 생성 & 워크스페이스 바인딩
mories-lite project init my-app --bind-cwd
mories-lite setup claude-code --project my-app     # cursor | codex | hermes 지원

# 3) 로컬 읽기 전용 대시보드 열기 (기억 검색 · 지식팩 내보내기/불러오기 · 볼트 마이그레이션 빌더)
mories-lite ui --project my-app --open
```

<details>
<summary>선택 기능별 설치 및 <code>uvx</code> 무설치 MCP 실행</summary>

```bash
pip install mories-lite              # 순수 Python 3.10+ 표준 라이브러리 코어 (외부 의존성 0개)
pip install "mories-lite[mcp]"       # 7-툴 stdio FastMCP 서버
pip install "mories-lite[crypto]"    # AES-256-GCM DEK 포렌식 소각 + MLPK1 지식팩 전송 암호화
pip install "mories-lite[local-ml]"  # 선택적 로컬 오프라인 bge-m3 + DeBERTa-v3 / bge-reranker
pip install "mories-lite[dev]"       # Pytest 테스트 스위트

# uvx 무설치 MCP 즉시 실행:
uvx --from "mories-lite[mcp]" mories-lite serve
```
</details>

---

## 1분 만에 보는 3대 핵심 워크플로우

### 1. 장기 코딩 에이전트 (Claude Code / Cursor / Codex / Hermes Agent)
```bash
mories-lite project init my-app --bind-cwd
mories-lite setup claude-code --project my-app     # SessionStart prime + PostToolUse track-event + PreCompact 훅
mories-lite prime --project my-app                 # <50ms 0-LLM Turn-0 컨텍스트 + 최근 작업 활동(<untrusted_session_activity>)
mories-lite audit --project my-app                 # 포트·타임아웃·버전·극성 모순 0-LLM 결정론 감사

# 대용량 테스트/빌드 로그를 0600 일회용 TTL 사이드카로 오프로드 (90%+ 컨텍스트 절감 · 본 DB 오염 0 · RCE 0)
pytest -vv 2>&1 | mories-lite capture --project my-app --intent "FAILED AssertionError"
# 기존 7-툴 MCP로 즉시 재검색: mories_lite_search(query="gateway_timeout", capture_id="cap_...", fuzzy=True)
```

### 2. Obsidian / LLM-Wiki · R&D 마크다운 노트 — *사람은 Markdown, 에이전트는 SQLite*
기존 옵시디언 볼트나 마크다운 폴더는 한 글자도 건드리지 않습니다. Mories Lite가 **LLM 토큰 0**으로 구조화·인덱싱·모순 감사를 맡고, 필요할 때 언제든 `[[WikiLink]]`가 살아있는 깨끗한 Markdown 위키(`wiki-export`)로 돌려줍니다.

```text
Your Obsidian / LLM-Wiki (.md / .txt)
  ──[0-LLM pipeline (비파괴 수집)]─────▶ Mories Lite (SQLite WAL: C3 진실원장 · 감사 · MCP · 로컬 UI)
  ──[wiki-export / pack create]────────▶ 깔끔한 Obsidian 위키 뷰 & GitHub 1줄 지식팩 공유
```

```bash
# 1회 비파괴 마이그레이션
mories-lite pipeline --from-wiki='./my-obsidian-vault' --profile='obsidian' --project='my-app' --dry-run

# 또는 로컬·GitHub·S3/MinIO/R2 다중 LLM-Wiki를 등록해 0-LLM 자동 증분 동기화 (수정=SUPERSEDES, 삭제=revoke)
mories-lite source add my-vault  ~/Obsidian/Vault --profile obsidian --project my-app
mories-lite source add team-wiki github://your-org/llm-wiki@main/docs --profile llm-wiki --project team-kb --token-file ~/.mories/lite/keys/gh.token
mories-lite source add rd-bucket s3://rd-wiki/papers --endpoint https://minio.corp.internal:9000 --allow-private-endpoint --profile rd --project my-rd --creds-file ~/.mories/lite/keys/s3.creds
mories-lite sync --all && mories-lite watch start --interval 30
```
*(안내: `importers`는 `.md`/`.txt` 전용입니다. PDF/DOCX 논문·특허는 `markitdown` 등으로 Markdown 변환 후 수집하세요. 자세한 단계별 안내는 [종합 사용 가이드 (KR)](docs/USER_GUIDE_KO.md) / [User Guide (EN)](docs/USER_GUIDE.md)를 참고하세요.)*

### 3. GitHub 기반 공유 · 암호화 지식팩 (`mories-lite pack`)
팀·연구실의 `shared_local` 정본 지식만 깨끗하게 추출해(`personal.db`, 비공개 항목, `working_state`, `experience` 일지, `subject_id`, 시크릿은 **기본 자동 제외**) `--read-only` 가드레일과 `MLPK1` AES-256-GCM 전송 암호화까지 1줄로 배포·설치할 수 있습니다.

```bash
# 배포자: VACUUM 단일 pack.db + SHA-256 manifest.json + README.md 생성 (선택적 --read-only / --encrypt)
mories-lite pack keygen --out ../company-rd.key
mories-lite pack create --project='my-rd' --name='company-rd' --out='./company-rd-pack' --read-only --encrypt --key-file='../company-rd.key'

# 수신자 / 에이전트: 지식 DB 게이트 · 공인 IP SSRF 차단 · SHA-256 검증 · 읽기전용 자동 격리 설치
mories-lite pack verify 'https://github.com/your-org/company-rd-pack'
mories-lite pack install 'https://github.com/your-org/company-rd-pack' --key-file='../company-rd.key' --dry-run
mories-lite pack install 'https://github.com/your-org/company-rd-pack' --key-file='../company-rd.key'
```

---

## 개인 사용 vs 멀티 에이전트 서비스 구축 (Lite vs Full 경계)

Mories Lite는 **두 가지 활용 방식**에 매우 강하며, 반대로 **Mories Full이 반드시 필요한 엔터프라이즈 경계**도 명확히 구분합니다:

1. **개인 / 1인 개발자 사용 (기본 모드)**:
   - 프로젝트별 SQLite DB를 하나씩 두고(`mories-lite project init my-app --bind-cwd`), Claude Code · Cursor · Codex에 MCP로 연결한 뒤 필요 시 Obsidian · GitHub · S3 위키를 자동 동기화(`mories-lite watch start`)합니다.
2. **읽기 중심 멀티 에이전트 / 웹 서비스 구축 (도메인 샤딩 + 읽기전용 팩 패턴)**:
   - 사내 규정 Q&A, 고객 안내, 헬프데스크처럼 **다수의 사용자가 동시에 조회**하고 **정책·문서 갱신은 주기적(분/시간/일 단위)**으로 일어나는 서비스라면, 지식을 **도메인별 `read_only` 지식팩 DB**(`hr-policy`, `security-policy`, `approval-flow`)로 나누어 각 앱 서버 로컬 SSD에 복제하고, 역할(Role)별로 허용된 도메인 DB에만 에이전트가 접속하도록 라우팅할 수 있습니다.
   - 읽기 트래픽은 SQLite 단일 쓰기 락 경합이 없으므로 앱 서버 수평 확장만으로 높은 동시 조회를 처리할 수 있으며, 도메인별 정책 개정은 `mories-lite pack install <url> --upgrade` 한 줄로 무중단 반영(`SUPERSEDES` 자동 연결 + 롤백 백업)됩니다.
   - **바로 실행 가능한 샘플 서비스 코드 + 실제 샘플 DB 3종**이 [`examples/domain_service/`](examples/domain_service/)에 포함되어 있습니다:
     ```bash
     # 도메인 라우팅 · 역할별 DB 격리 · 구버전 SUPERSEDES 자동 프루닝 즉시 데모 (외부 패키지 0개)
     python examples/domain_service/server.py --demo

     # 로컬 HTTP 샘플 서비스 기동 (http://127.0.0.1:8088)
     python examples/domain_service/server.py

     # GitHub에 올라간 샘플 지식팩을 CLI로 바로 검증·설치해 보기
     mories-lite pack verify 'https://github.com/JungKiBong/mories-lite/tree/main/examples/domain_service/packs/hr-policy'
     ```
3. **대규모 엔터프라이즈 환경에서는 Mories Full이 필요합니다**:
   - **동시 다중 쓰기(High-Concurrency Shared Writes)**: 수십~수천 명의 사용자·에이전트가 같은 공유 메모리에 실시간으로 계속 기록·수정해야 하는 환경 → SQLite 단일 쓰기 락 대신 PostgreSQL MVCC 기반 **Mories Full** 필요.
   - **문서·행(Row) 단위 멀티테넌트 RBAC & 보안 거버넌스**: 단일 공유 DB 안에서 사용자/부서/등급별 세밀한 접근 통제, 중앙 KMS/Vault 키 관리, 통합 감사 로그가 필요한 경우.
   - **도메인 횡단 다중 홉 그래프 & 전사 모순 감사**: 여러 도메인을 넘나드는 3홉 이상 Neo4j 그래프 탐색 및 전사 정책 간 일괄 모순 검증이 필요한 경우.
   - **10만~1,000만 건 이상 초대규모 + 고속 시맨틱 ANN**: Lite는 도메인 DB당 `~2만~5만` 건 규모에 최적화되어 있으며, 그 이상은 `pgvector` 양자화 ANN + Cross-Encoder 재정렬을 지원하는 **Mories Full** 영역입니다.
   - 필요해지면 `mories-lite migrate --from-project <slug> --to-full <url> --dry-run`으로 승급할 수 있습니다([종합 사용 가이드 §11](docs/USER_GUIDE_KO.md#11-개인-사용-vs-멀티-에이전트-서비스-구축-그리고-mories-full이-필요한-경계) 참조).

| 구분 | **Mories Lite (개인 사용)** | **Mories Lite (도메인 샤딩 서비스)** | **Mories Full (엔터프라이즈)** |
|---|---|---|---|
| **적합한 워크로드** | 1인 개발자 · 로컬 코딩 에이전트 · 세컨드 브레인 | 사내 규정·매뉴얼 Q&A 등 **읽기 중심** 멀티 에이전트 서비스 | 다중 사용자 **동시 쓰기** · 전사 멀티테넌트 운영 |
| **동시성 & 확장** | 로컬 단일 사용자 SQLite WAL | 도메인별 `read_only` 팩을 앱 서버 로컬 SSD에 수평 복제 | PostgreSQL MVCC 기반 고동시 읽기 **및 쓰기** |
| **권한 격리** | 로컬 파일 `0600` + `[RO]` 팩 잠금 | **DB 파일 단위** 격리 (라우터가 역할별 허용 DB만 매핑) | **행(Row)·테넌트·속성 단위 RBAC** + 중앙 감사/KMS |
| **규모 & 그래프** | DB당 `~2만~5만` 건 · 1~2홉 | **도메인 DB당** `~2만~5만` 건 · DB 내 1~2홉 | `10만~1,000만+` 건 (`pgvector` ANN) · Neo4j 전사 다중 홉 |

> **Mories Lite와 Full을 함께 설치한 경우 (역할 분리 원칙)**: 도구 이름(`mories_lite_*` vs `mories_*`)과 저장소는 완전히 분리돼 기술 충돌은 없지만, 한 세션에 둘 다 켜 두면 에이전트가 어느 쪽에 저장·검색할지 헷갈릴 수 있습니다. 기본은 **워크스페이스당 하나만 활성화**하는 것을 권장하며, 하이브리드로 함께 쓸 때는 **개인 메모리 = Local-First (`mories_lite_*`: 개인 노트 · Obsidian 위키 · 로컬 지식팩 · 암호화 메일 · `capture_id` 로그)**, **공유·프로젝트·영구 팀 기억 = Full-First (`mories_*`, `MORIES_MCP_PROFILE=core` 권장)**로 역할을 분리하세요. `mories-lite doctor`로 동시 등록 여부를 바로 점검할 수 있습니다.

---

## 경쟁 도구 대비 한눈에 보기

| 항목 | 일반 Vector RAG | Mem0 / Zep (Graphiti) | Raw Obsidian / LLM-Wiki | 컨텍스트 압축 전용 (`context-mode`) | **Mories Lite (Apache-2.0)** |
|---|---|---|---|---|---|
| **인프라 · 설치** | Vector DB + API | Docker / Cloud / Graph DB | 로컬 `.md` 파일 | Node/샌드박스 플러그인 | **Zero Docker · 단일 SQLite WAL (`dependencies = []`)** |
| **구버전 스펙 처리** | 누적 저장 (구버전 누출) | 쓰기마다 LLM 추출/병합 | 수동 / LLM 재작성 | 없음 (세션 한정) | **양시간 `SUPERSEDES` (16홉) + C3** (구버전 `0%`) |
| **유지보수 LLM 비용** | 중~높음 | 높음 (쓰기마다 LLM 호출) | 높음 (위키 정리마다 호출) | 낮음 | **0-LLM** 수집·멀티위키 동기화·모순 감사·Turn-0 주입 |
| **대용량 로그 오프로드** | 미지원 | 미지원 | 미지원 | 지원 (RCE 샌드박스 + `PreToolUse deny`) | **지원 (`capture`, RCE 0, `0600` TTL 사이드카, 90%+ 절감)** |
| **Obsidian / Markdown 연동** | 미지원 | 미지원 | 네이티브 에디터 | 미지원 | **비파괴 로컬/GitHub/S3 자동 동기화 + `wiki-export` + 라인 출처** |
| **부정 제약 검색 안전성** | 붕괴 (`-70~95 pp` R@1) | 밀집 검색 무방비 | 키워드 검색만 | 해당 없음 | **`working_state` 분리 + Positive-Intent Guard** |
| **로컬 보안 · 클라우드 방화벽** | 디스크 평문 잔존 | 논리 삭제 | 파일 삭제 | 로컬 세션 DB | **클라우드 LLM 방화벽 + AES-256-GCM DEK (`0 bytes`) + 0-LLM 메일 볼트** |
| **팀 · GitHub 지식 공유** | 어려움 | 클라우드/테넌트 종속 | 폴더 통째 복사 | 없음 | **GitHub 1줄 SHA-256 · `read_only` · `MLPK1` 암호화 지식팩 (`pack`)** |

### 경쟁 제품 대비 5대 실질 차별점
1. **Zero Docker · 외부 의존성 0개 (`dependencies = []`)**: Python 3.10+만 있으면 개인 PC·CI·사내 폐쇄망 어디서나 DB 서버 없이 바로 실행됩니다.
2. **0-LLM 양시간 진실 원장**: 구버전 정책을 최대 16홉 `SUPERSEDES` 체인으로 자동 프루닝하고 `as_of` 과거 시점 감사와 구조적 모순 탐지를 **LLM 토큰 0**으로 수행합니다.
3. **공유 가능한 읽기전용 · 암호화 지식팩 (`mories-lite pack`)**: 비공개·시크릿을 자동 차단한 정본 지식을 SHA-256 검증·`[RO]` 잠금·`MLPK1` AEAD 암호화 팩으로 배포하고, `--upgrade` 1줄로 무중단 갱신(자동 롤백 백업)합니다.
4. **로컬 보안 & 클라우드 LLM 방화벽**: `MORIES_LITE_ALLOWED_PROJECTS` / `MORIES_LITE_MCP_DISABLE_EXPORT`로 개인·메일 볼트를 외부 클라우드 LLM으로부터 완전히 숨기고, `AES-256-GCM` DEK 포렌식 소각(디스크 평문 잔존 0)과 임시파일 0B `stdin` 사내 메일 파이프라인을 제공합니다.
5. **RCE 없는 안전한 컨텍스트 절감 & 7-툴 MCP 단순성**: 임의 코드 실행 샌드박스를 열지 않고 `mories-lite capture`(사전 시크릿 마스킹 + 원문 무손실 재검색)와 메타데이터 전용 `PostToolUse` 훅(`track-event`)으로 대용량 로그만 90%+ 절감합니다.

---

## 핵심 기능 4대 축

1. **양시간 진실 원장 & 한·영 BM25 (`store.py`, `c3_gate.py`)**
   - `SUPERSEDES`/`CONTRADICTS` 계보, 다중 홉 `c3_mode="prune_and_hydrate"` 최신 본 복원, `as_of` 과거 시점 조회 지원.
   - `working_state` JSON(`<= 2 KiB`)을 검색 공간과 물리 분리해 Pink-Elephant 검색 붕괴를 방지하며, 기본 내장 한·영 BM25가 한국어 조사·기술 ID(`ISO-26262`, `v2.84`)·정본(`decision`/`fact`) 우선순위를 처리합니다.
2. **0-LLM 멀티 위키 자동 동기화 · 자동 구조화 & 읽기 전용 로컬 UI (`sources.py`, `sync.py`, `importers.py`, `web_ui.py`)**
   - 프론트매터 없는 `.md`/`.txt`에서도 `doc_type`, `#태그`, 속성, 다열 표, LaTeX 수식, 물리 수치/단위, 그림 경로, DOI/arXiv/특허 ID, `source_file:line_start-line_end` 출처를 결정론적으로 추출(표·수식 블록 보호 청킹 + `RELATED_TO` 1~2홉 그래프 검색).
   - **로컬 폴더 · GitHub (`github://`) · S3/MinIO/R2/NCP (`s3://`, 순수 stdlib SigV4)** 다중 위키를 한 번에 등록해 0-LLM 증분 자동 동기화(`source add` / `sync` / `watch start` / `prime --sync`): 수정 시 자동 `SUPERSEDES`(`git revert` 안전), 리네임 계보 유지, 완전 목록 시에만 삭제 `revoke`, 유휴 워처 틱 **DB/WAL 쓰기 0회**.
   - `mories-lite ui` (`ui start|status|stop`, `serve --with-ui`)는 쓰기 API 0개(`GET`/`HEAD` 전용 · `POST` `405` · 루프백 전용 · 외부 CDN 0개 · 엄격 CSP)의 **완전 읽기 전용** 대시보드로, 인터랙티브 SVG 지식 그래프, DB 원본 뷰어(`/item/<id>`, `/source`, 서버리스 `mories-lite show`), 한·영 전환, 라이트/다크 테마, **동기화 위키 현황**, 그리고 4대 빌더(**Export Pack · Import Pack · Migrate Docs/Vault · Sync Multi-Wiki**)를 제공합니다.
3. **암호화·읽기전용 지식팩, 온라인 DB 전환 & 오프라인 그래프 (`pack.py`, `pack_crypto.py`, `mcp_server.py`)**
   - `pack create`는 기본값에서 비공개·작업기억·일지·`subject_id`·시크릿을 자동 제외하며, `--read-only` 엔진 가드레일(수신 시 `projects/<slug>.db` 자동 격리 설치 + `[RO]` 배지 + `project lock|unlock`)과 선택형 `MLPK1` `AES-256-GCM` 전송 암호화(`--encrypt`, `raw256` 키파일 또는 `scrypt` 패스프레이즈, `[crypto]` 필요)를 지원합니다.
   - `pack verify`/`install`은 큐레이션 지식 DB 게이트(`pack_kind='knowledge_pack'`), HTTPS/TLS `>= 1.2`, 공인 IP SSRF/DNS 리바인딩 방어, 단일 fd 복사, 설치 후 0-LLM 모순 감사를 강제합니다. 에이전트는 고정 7-도구 MCP 안에서 `mories_lite_index(action="list_projects" | "switch_project")`로 활성 기억 DB를 실시간 전환할 수 있으며, Neo4j APOC JSONL · Cypher · GraphML · JSON-LD 오프라인 입출력을 지원합니다.
4. **Fail-Closed 로컬 보안 · 포렌식 소각 & 0-토큰 Pull 훅 (`hooks.py`, `hook_waiter.py`, `conformal.py`)**
   - 선택적 항목별 AES-256-GCM DEK Crypto-Shredding(`forget_subject(..., confirmed=True)` 후 원시 디스크 `0 bytes`, 외부 `MORIES_LITE_KEK_B64` 지원), HMAC-SHA256 검증 0-토큰 Pull 훅(`flock` + `manual-ack`), 선택적 Split-Conformal NLI 검증(`certify`, `[local-ml]`).

---

## 실측 벤치마크 요약

<p align="center">
  <img src="assets/benchmarks.png" alt="Mories Lite 실측 벤치마크" width="920" />
</p>

| 벤치마크 (공개 데이터셋 + 실제 신경망 모델) | 베이스라인 | **Mories Lite** | 정직한 측정 범위 주석 |
|---|---|---|---|
| **Anti-Pink-Elephant 붕괴** (`BAAI/bge-m3`, 128건) | `0.0%` R@1 (`100%` 누출) | **`100.0%` R@1 (`0.0%` 누출)** | `working_state` 분리 + Positive-Intent Guard |
| **LongMemEval-S `knowledge-update`** (`n=78`, `bge-m3`) | Top-5 구버전 `87.2%` 누출 | **`89.7%` 최신 Clean (`0%` 누출) · `85.9%` `as_of`** | **명시적/Oracle `SUPERSEDES` 엣지** 전제 평가 |
| **LoCoMo-10 Split-Conformal NLI** (`DeBERTa-v3`, `α=0.01`) | 미보정 `5.0%`~`18.0%` FP | **`0.5%` Empirical FP (`97.7%` 정밀도)** | 선택적 `[local-ml]` + 보정 필요 (**기권율 `89.3%` / Recall `21.0%`**) |
| **한·영 BM25 + 정본 우선순위** (일지 50~500건 혼재) | 일반 `.md` BM25: `44.4%` R@1, 구버전 `100%` | **`100%` R@1 (`9/9`), 구버전 `0%`, `0.56 ms` @ 5k** | 기본 순수 stdlib 설치(신경망 의존성 0) |
| **포렌식 소각 & 0-토큰 Pull 훅** (1,000건 링) | `DELETE` 후 디스크 평문 잔존 | **`0 bytes` · `1.0 ms` 적중 · 대기 LLM 토큰 `0`** | AES-256-GCM DEK (`[crypto]`) + SQLite WAL pushdown |

<details>
<summary>세부 벤치마크 표 및 재현 스크립트 (<code>benchmarks/results/</code>)</summary>

모든 수치는 Apple Silicon(`mps`)에서 공개 데이터셋(`LoCoMo-10` ACL 2024, `LongMemEval-S` ICLR 2025)으로 직접 측정했으며 원시 JSON 결과는 [`benchmarks/results/`](benchmarks/results/)에 커밋되어 있습니다.

1. **Anti-Pink-Elephant (`bench_anti_pink_elephant_dense.py`, 한·영 24시나리오 + LoCoMo-10 80건)**:
   - `BAAI/bge-m3`: 부정절 R@1 `0.0%` (`100%` 누출) → Mories Lite `working_state` `100.0%` R@1 (`0.0%` 누출).
   - `all-MiniLM-L6-v2`: 부정절 R@1 `4.2%` (`95.8%` 누출) → Mories Lite `working_state` `95.8%` R@1 (`0.0%` 누출).
2. **Split-Conformal NLI (`bench_conformal_locomo.py`, `n_cal=200` 음성, `n_test=200+200`)**:
   - `BAAI/bge-reranker-v2-m3`: 미보정 `18.0%` FP → `α=0.01` `0.5%` FP (`94.1%` 정밀도, `8.0%` 재현율, `95.8%` 기권).
   - `DeBERTa-v3-base-mnli-fever-anli`: 미보정 `5.0%` FP → `α=0.01` `0.5%` FP (`97.7%` 정밀도, `21.0%` 재현율, `89.3%` 기권).
3. **LongMemEval-S `knowledge-update` (`bench_longmemeval_updates.py`, 78체인 / 3,706세션)**:
   - 순수 Dense `bge-m3`: 최신 Top-5 `89.7%`이나 구버전 세션 `87.2%` 유출.
   - Mories Lite C3 (Oracle `SUPERSEDES`): 최신 Clean Top-5 `89.7%` (유출 `0%`), `as_of` 복원 `85.9%`.
</details>

---

## MCP, 에이전트 스킬 및 10줄 Python SDK

### Claude Code / Cursor / Codex / Hermes Agent 연동 (`7`개 고정 MCP 도구)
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
[`skills/mories-lite/SKILL.md`](skills/mories-lite/SKILL.md)를 `~/.claude/skills/mories-lite/SKILL.md` (또는 `~/.agents/skills/mories-lite/SKILL.md`)에 복사해 함께 사용하세요.

<details>
<summary><strong>Hermes Agent 연동 (Docker · Qdrant · Redis 없는 초경량 메모리 백엔드)</strong></summary>

`mories-lite setup hermes --project my-app`을 실행해 출력된 YAML을 `~/.hermes/config.yaml`에 합치고 `SKILL.md`를 `~/.hermes/skills/mories-lite/SKILL.md`로 복사하세요:
```yaml
mcp_servers:
  mories-lite:
    command: "uvx"
    args: ["--from", "mories-lite[mcp]", "mories-lite", "serve"]
    env:
      MORIES_LITE_PROJECT: "my-app"
```
Docker·Qdrant·Redis나 Hermes 내부 `state.db` 스키마 종속 없이 **Hermes Agent · Claude Code · Cursor · Codex**에서 동일한 SQLite 기억 원장을 공유할 수 있습니다.
</details>

- **7개 MCP 도구**: `mories_lite_status`, `mories_lite_index`, `mories_lite_remember`, `mories_lite_search`, `mories_lite_certify`, `mories_lite_item`, `mories_lite_export`.
- **기억 3층 설계 (4-Way Memory Taxonomy)**:
  1. **1층. 작업 컨텍스트**: 아웃오브밴드 `working_state` (`<= 2 KiB`) + `<50ms` `SessionStart` `prime` + `<untrusted_session_activity>` (반복 실패 강조).
  2. **2층. 세션 · 일화 로그**: `experience` / `lite_sessions` + 일회용 `0600` `capture` 사이드카 + 컴팩션 전 **실수 교정 3줄 체크포인트(`pre-compact`)**.
  3. **3층. 장기 진실 · 규칙**: 양시간 `fact`/`decision` (`SUPERSEDES` 16홉) + `corpus` 문서 지식 + 0-LLM 모순·규칙 과밀/노후 위생 감사(`mories-lite audit`).

### Python SDK (10줄)
```python
from mories_lite import MoriesLiteStore, audit_store_conflicts, export_markdown_wiki

store = MoriesLiteStore("~/.mories/lite/mories_lite.db", local_ml_mode="off")
v1 = store.remember("결제 게이트웨이 포트 8080 사용", memory_kind="decision", valid_time="2026-01-01T00:00:00Z")
v2 = store.remember("결제 게이트웨이 TLS 1.3 포트 9443 변경", memory_kind="decision",
                    valid_time="2026-03-01T00:00:00Z", supersedes_item_id=v1["item_id"])

res = store.recall("결제 게이트웨이는 몇 번 포트인가요?", c3_mode="prune_and_hydrate")
audit = audit_store_conflicts(store, auto_link_contradicts=True)
export_markdown_wiki(store, "./memory-wiki", include_superseded=True)
store.close()
```

<details>
<summary>전체 CLI 치트시트 (프로젝트 · 지식팩 · 볼트/그래프 · 훅 · 보정 · Full 승급)</summary>

```bash
# 프로젝트, DB 원본 뷰어 & 라이프사이클
mories-lite project init my-app --bind-cwd
mories-lite setup hermes --project my-app            # claude-code | cursor | codex 지원
mories-lite projects
mories-lite project lock team-rd                     # 로컬 프로젝트 DB 읽기전용 잠금/해제 (personal 잠금 금지)
mories-lite show <item_id> --project my-app          # 서버리스 DB 원본 출처 뷰어 (--source path.md)
mories-lite ui start --project my-app --open         # 좀비 방지 관리형 웹 UI (ui status | ui stop | serve --with-ui)
mories-lite prime --project my-app
mories-lite pre-compact --project my-app
mories-lite promote <item_id> --from-project my-app
mories-lite compact --project my-app --prune-acked-inbox --prune-closed-sessions --purge-ephemeral

# 대용량 출력 오프로드, CLI 검색 & 메타데이터 전용 활동 훅 (RCE 0, 0600 TTL 사이드카)
pytest -vv 2>&1 | mories-lite capture --project my-app --intent "FAILED AssertionError" --title "pytest-run"
mories-lite search "gateway_timeout" --project my-app --capture-id cap_...
mories-lite search "validate token signature" --project my-app --lane auto [--fuzzy]

# 공유 지식팩 (읽기전용 / MLPK1 암호화) & 직접 .db 병합
mories-lite pack keygen --out ../team-rd.key
mories-lite pack create --project my-rd --name team-rd --out ./team-rd-pack [--read-only] [--encrypt --key-file ../team-rd.key]
mories-lite pack verify 'https://github.com/org/team-rd-pack'
mories-lite pack install 'https://github.com/org/team-rd-pack' [--as-project team-rd] [--upgrade] [--key-file ../team-rd.key] --dry-run
mories-lite pack list --project my-rd
mories-lite pack history --project team-rd            # 팩 버전 리비전 이력 및 롤백 백업 조회
mories-lite merge-db --from ./colleague.db --project my-rd --source-pack colleague --dry-run

# 멀티 위키 자동 동기화 (로컬 · GitHub · S3/MinIO/R2) & 백그라운드 워처
mories-lite source add my-vault ~/Obsidian/Vault --profile obsidian --project my-app
mories-lite source add team-gh github://org/llm-wiki@main/docs --profile llm-wiki --project team-kb --token-file ~/.mories/lite/keys/gh.token
mories-lite source add rd-s3 s3://rd-bucket/wiki --endpoint https://minio.corp.internal:9000 --allow-private-endpoint --creds-file ~/.mories/lite/keys/s3.creds
mories-lite source list
mories-lite sync --all [--dry-run] [--audit]
mories-lite watch start --interval 30                # watch status | watch stop (유휴 틱 쓰기 0회)
mories-lite prime --project my-app --sync            # 데몬 없이 SessionStart 온디맨드 동기화

# 볼트/그래프 마이그레이션 & 자가감사
mories-lite pipeline --from-wiki ./vault --profile obsidian --project my-app --wiki-out ./clean-wiki --graph-out ./graph.cypher
mories-lite import-wiki --dir ./CLAUDE.md --profile claude-md --project my-app
mories-lite import-graph --in ./neo4j_apoc.jsonl --project my-app
mories-lite export-graph --project my-app --format cypher --out ./graph.cypher
mories-lite audit --project my-app --auto-link [--nli]

# 0-토큰 Pull 훅, Split-Conformal 보정 & Mories Full 승급
mories-lite hook register --name team-bus --event-types agent_handoff
mories-lite calibrate --negatives ./domain_negatives.jsonl --out ~/.mories/lite/calibration.json
mories-lite migrate --from-project my-app --to-full https://mories.internal --dry-run

# 프라이버시 우선 0-LLM 암호화 메일 파이프라인 (`kek-init` + 임시파일 0B stdin 파이프 + `mail-digest`)
mories-lite kek-init --out ~/.mories_keys/corp-mail.kek
mories-lite --crypto --kek-file ~/.mories_keys/corp-mail.kek --require-kek project init my-corp-mail
python examples/mail_adapter/corp_mail_adapter_template.py --demo | \
  mories-lite --kek-file ~/.mories_keys/corp-mail.kek --require-kek \
  mail-ingest --project my-corp-mail --from-jsonl - --me me@corp.internal --internal-domain corp.internal
mories-lite --kek-file ~/.mories_keys/corp-mail.kek --require-kek mail-digest --project my-corp-mail --allow-plaintext-stdout
# 외부 클라우드 LLM 방화벽: MORIES_LITE_ALLOWED_PROJECTS="work-code,company-hr" MORIES_LITE_MCP_DISABLE_EXPORT="1"
```
</details>

---

## 명확한 비목표 (Explicit Non-Goals)

Mories Lite는 의도적으로 **지루하고, 결정론적이며, 로컬 우선인 원장**을 지향합니다:
- **내장 LLM 자동 추출 / 추론 엔진이 아님**: 쓰기 시 LLM API를 호출하지 않습니다. 호스트 코딩 에이전트가 이미 LLM을 갖고 있으며, Mories Lite는 0-LLM `possible_supersedes_candidates` 힌트와 결정론적 진실 원장 역할에 집중합니다.
- **PDF / Office 바이너리 파서가 아님**: 순수 stdlib(`dependencies = []`)과 파서 CVE 차단을 위해 `importers.py`는 `.md`/`.txt`만 처리합니다(파일당 512 KiB). PDF/DOCX는 `markitdown`·`docling` 등으로 변환 후 수집하세요.
- **Obsidian 에디터 대체재가 아님**: `mories-lite ui`는 브라우저 쓰기 공격면 0%를 위해 의도적으로 **완전 읽기 전용**입니다. 글쓰기는 Obsidian에서, 에이전트 기억 관리는 Mories Lite에서 분업하세요.
- **원격 코드 실행(RCE) 샌드박스가 아님**: 임의 스크립트 실행 도구나 `PreToolUse deny` 강제 차단을 두는 컨텍스트 압축 플러그인과 달리, RCE 공격면을 열지 않고 `| mories-lite capture` 파이프로 대용량 로그만 격리된 `0600` TTL 사이드카에 안전하게 오프로드합니다.
- **분산 멀티테넌트 서버가 아님**: SQLite WAL 기반 단일 머신 스토리지(`~2만~5만` 건 규모)입니다. 대규모 멀티테넌트 RBAC·PostgreSQL+pgvector ANN·KMS/Vault가 필요하면 `mories-lite migrate`로 Mories Full로 승급하세요.
- **기본 설치 vs 선택적 ML**: 기본 `pip install mories-lite`는 순수 stdlib BM25+FTS5(`local_ml_mode="off"`)로 동작하며, `bge-m3` 밀집 검색과 Split-Conformal NLI `certify()`는 `[local-ml]` 추가 설치 및 도메인 보정이 필요합니다(`α=0.01`에서 높은 기권율 전제).

---

## 라이선스

Apache License 2.0 — [`LICENSE`](LICENSE) 참조.
