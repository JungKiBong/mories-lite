# Mories Lite 종합 사용 가이드 (한국어)

> **대상 독자**: Claude Code, Codex, Cursor 등 AI 코딩 에이전트 사용자, Obsidian / LLM-Wiki 세컨드 브레인 운영자, R&D·팀 지식 관리자  
> **기준 버전**: `v0.9.9` · **라이선스**: Apache-2.0 · **핵심 철학**: Zero Docker · 순수 Python 표준 라이브러리(`dependencies = []`) · 0-LLM 유지비 · 로컬 우선 진실 원장

**[English User Guide](USER_GUIDE.md)** · **[README (KR)](../README_KO.md)** · **[Architecture](ARCHITECTURE.md)** · **[Agent Skill](../skills/mories-lite/SKILL.md)**

---

## 목차
1. [설치 및 빠른 시작](#1-설치-및-빠른-시작)
2. [에이전트 메모리 저장 · 검색 · 검증](#2-에이전트-메모리-저장--검색--검증)
3. [세션별 메모리 저장 · 분기 · 이어하기](#3-세션별-메모리-저장--분기--이어하기)
4. [문서 및 R&D 지식 저장 · DB 원본 뷰어](#4-문서-및-rd-지식-저장--db-원본-뷰어)
5. [프로젝트별 메모리 분리 및 관리](#5-프로젝트별-메모리-분리-및-관리)
6. [Obsidian / LLM-Wiki 비파괴 연동 및 마이그레이션](#6-obsidian--llm-wiki-비파괴-연동-및-마이그레이션)
7. [로컬 · GitHub · 오브젝트 스토리지(S3/MinIO/R2) 다중 위키 자동 동기화](#7-로컬--github--오브젝트-스토리지s3minior2-다중-위키-자동-동기화)
8. [메모리 DB 온라인 전환 · 유지보수 · Full 승급](#8-메모리-db-온라인-전환--유지보수--full-승급)
9. [지식 공유 · Export · Import · 암호화 지식 팩](#9-지식-공유--export--import--암호화-지식-팩)
10. [로컬 웹 UI 대시보드 기능 소개 및 사용법](#10-로컬-웹-ui-대시보드-기능-소개-및-사용법)
11. [개인 사용 vs 멀티 에이전트 서비스 구축 (그리고 Mories Full이 필요한 경계)](#11-개인-사용-vs-멀티-에이전트-서비스-구축-그리고-mories-full이-필요한-경계)
12. [프라이버시 우선 0-LLM 암호화 메일 파이프라인 & 클라우드 LLM 방화벽](#12-프라이버시-우선-0-llm-암호화-메일-파이프라인--클라우드-llm-방화벽)

---

## 1. 설치 및 빠른 시작

### 1.1 목적별 설치 옵션
Mories Lite의 핵심 엔진(SQLite WAL, 한·영 BM25, `SUPERSEDES` 계보, 0-LLM 자가감사, 위키 마이그레이션, 멀티 위키 자동 동기화, 로컬 웹 UI)은 **외부 의존성 0개(`dependencies = []`)**로 동작합니다.

```bash
# 1) 순수 표준 라이브러리 코어만 설치 (CLI · 웹 UI · 위키 동기화 · 지식팩)
pip install mories-lite

# 2) AI 에이전트 연동 권장 (Claude Code / Cursor / Codex용 7-도구 MCP 서버 포함)
pip install "mories-lite[mcp]"

# 3) 암호화 기능 추가 (AES-256-GCM 포렌식 소각 + 암호화 지식팩 --encrypt)
pip install "mories-lite[mcp,crypto]"

# 4) 선택적 로컬 오프라인 신경망 (bge-m3 의미 검색 + Split-Conformal NLI 검증)
pip install "mories-lite[local-ml]"
```

설치 상태를 점검하려면:
```bash
mories-lite doctor
```

### 1.2 AI 코딩 에이전트 30초 연동 (`setup` + `SKILL.md`)
Mories Lite는 사용자의 설정 파일을 덮어쓰지 않고, 복사해서 붙여넣을 수 있는 정확한 설정 스니펫을 출력합니다.

```bash
# 현재 작업 폴더를 전용 프로젝트 DB('my-app')로 초기화 및 바인딩
mories-lite project init my-app --bind-cwd

# 에이전트별 MCP + SessionStart/PreCompact 훅 설정 출력
mories-lite setup claude-code --project my-app   # cursor | codex 지원
```

에이전트가 Mories Lite의 `SUPERSEDES`, `working_state`, 출처 인용 규칙을 최적으로 따르도록 스킬 파일도 복사해 두세요:
```bash
mkdir -p ~/.claude/skills/mories-lite
cp skills/mories-lite/SKILL.md ~/.claude/skills/mories-lite/SKILL.md
# (Codex / 범용 에이전트는 ~/.agents/skills/mories-lite/SKILL.md)
```

---

## 2. 에이전트 메모리 저장 · 검색 · 검증

### 2.1 4-Way Memory Taxonomy (무엇을 어디에 저장하나?)
Mories Lite는 모든 텍스트를 한 통에 섞지 않고 4가지 역할로 분리합니다:

| 유형 | 용도 | 예시 |
|---|---|---|
| **`decision` / `fact`** | 현재 유효한 진실·스펙·정책 (정본 우선순위) | `"결제 게이트웨이는 TLS 1.3 포트 9443을 사용한다"` |
| **`corpus` 레인** | 위키·논문·특허·매뉴얼 문서 청크 | Obsidian/LLM-Wiki에서 수집한 기술 문서 |
| **`experience`** | 날짜별 작업 일지·트러블슈팅 이력 | `"2026-12-15 배포 중 타임아웃 원인을 Redis 풀로 확인"` |
| **`working_state`** | **검색 공간과 물리 분리된** 작업 상태 JSON (`<= 2 KiB`) | `current_state`, `blocked_paths`, `next_actions` |

> **왜 `working_state`를 분리하나요? (Anti-Pink-Elephant)**  
> `"포트 8080은 제외하고 검색해줘"` 같은 부정 제약이 검색 쿼리에 들어가면 일반 벡터 검색은 오히려 `8080` 문서를 1위로 끌어올립니다. Mories Lite는 부정 제약(`blocked_paths`)을 검색 인덱스 밖의 `working_state`에 격리해 검색 붕괴를 원천 차단합니다.

### 2.2 스펙이 바뀔 때 구버전 지우기 (`SUPERSEDES` & `as_of`)
에이전트(MCP) 또는 Python SDK로 스펙 변경을 기록할 때 `supersedes_item_id`를 연결하면, **현재 질문에서는 구버전이 `0%` 차단**되고 **과거 시점(`as_of`) 조회에서는 이력이 100% 복원**됩니다.

```python
from mories_lite import MoriesLiteStore

store = MoriesLiteStore("~/.mories/lite/projects/my-app.db", local_ml_mode="off")
v1 = store.remember(
    "API 게이트웨이는 포트 8080을 사용한다.",
    memory_kind="decision",
    valid_time="2026-01-01T00:00:00Z",
)
v2 = store.remember(
    "API 게이트웨이는 TLS 1.3 포트 9443으로 변경되었다.",
    memory_kind="decision",
    valid_time="2026-03-01T00:00:00Z",
    supersedes_item_id=v1["item_id"],
)

# 최신 검색: v1은 자동 제거되고 v2만 반환
now = store.recall("API 게이트웨이 포트", c3_mode="prune_and_hydrate")

# 과거 시점 조회: 2026-02 기준 진실(v1) 복원
past = store.recall("API 게이트웨이 포트", as_of="2026-02-01T00:00:00Z")
store.close()
```

- **자동 힌트**: `mories_lite_remember` 호출 시 유사한 기존 결정이 있으면 0-LLM으로 `possible_supersedes_candidates` 힌트를 반환해 에이전트가 스스로 `SUPERSEDES`를 연결하도록 돕습니다.
- **0-LLM 모순 감사**: 포트·타임아웃·버전·극성 충돌을 LLM 비용 0원으로 전수 검사합니다:
  ```bash
  mories-lite audit --project my-app
  mories-lite audit --project my-app --auto-link   # 모순 항목에 CONTRADICTS 엣지 자동 기록
  ```

---

## 3. 세션별 메모리 저장 · 분기 · 이어하기

### 3.1 대화가 끊겨도, 새 창을 열어도 맥락 이어가기 (`prime` & `pre-compact`)
1. **세션 시작 (`SessionStart` 훅)**: `mories-lite prime --project my-app`이 50ms 이내(0 LLM 토큰)로 최근 `working_state` + 핵심 결정을 `<untrusted_recalled_memory>` 프레임에 담아 주입합니다.
2. **컨텍스트 압축 직전 (`PreCompact` 훅)**: `mories-lite pre-compact --project my-app`이 현재 모순 건수와 체크포인트 저장 리마인더를 띄워 핵심 결정 유실을 막습니다.
3. **작업 분기 및 복귀**: 대화 도중 급한 버그 수정으로 분기했다가 원래 기능으로 돌아올 때, 에이전트가 토픽별 `working_state`(`mories_lite_index(action="reflect", topic="auth-migration")`)와 `lite_sessions` 기록을 불러와 **다른 대화 세션에서도 하나의 연속 세션처럼** 작업을 이어갑니다.
   - 대화 세션을 닫거나 지워도 핵심 결정(`fact`/`decision`)은 프로젝트 SQLite 원장에 영구 보존됩니다.

### 3.2 멀티 에이전트 핸드오프 & 0-토큰 Pull 훅
같은 로컬 머신에서 여러 에이전트가 협업할 때, 폴링으로 LLM 토큰을 태우지 않고 SQLite 훅 버스로 대기할 수 있습니다:
```bash
# 인박스/훅 등록 및 이벤트 발행
mories-lite hook register --name qa-bus --event-types agent_handoff
mories-lite hook emit --from-agent coder --to-agent verifier --topic "v0.9.6-review" --item-ids "ml_abc123"
# 대기 중 LLM 토큰 0개 소모 (HMAC-SHA256 무결성 검증)
mories-lite hook wait --hook-id <hook_id> --to-agent verifier --cursor-file ./qa.cursor
```

---

## 4. 문서 및 R&D 지식 저장 · DB 원본 뷰어

### 4.1 프론트매터 없는 일반 Markdown / R&D 문서 자동 구조화
논문·특허·실험 보고서·회의록 `.md`/`.txt` 파일을 넣으면 0-LLM 파서가 자동으로 추출합니다:
- `doc_type` (`paper`, `patent`, `report`, `decision`, `knowledge`, `history`, `log`)
- `#태그`, `키: 값` 속성, 다열 Markdown 표(절단 방지 청킹), LaTeX 수식(`$$...$$`), 물리 단위·수치(`9.1 mS/cm`, `3.85 V`), 그림 캡션·경로, DOI / arXiv / 특허 번호
- 정확한 출처 라인 번호: `source_file:line_start-line_end` (및 페이지 마커 `<!-- page: N -->`)

> *참고*: PDF/Word/PPT/Excel 파일은 먼저 `markitdown` 또는 `docling` 등으로 Markdown(`.md`)으로 변환한 뒤 수집하세요(Mories Lite는 의존성 0개와 바이너리 파서 CVE 차단을 위해 `.md`/`.txt`만 직접 파싱합니다).

### 4.2 DB 원본 출처 뷰어 (`mories-lite show`)
원본 마크다운 파일이 이동하거나 삭제되어도 **SQLite DB 안에 저장된 정확한 원문과 전체 문서를 즉시 재조립해 확인**할 수 있습니다:

```bash
# 1) 터미널에서 원문 + 그래프 관계 바로 읽기 (웹 서버 불필요)
mories-lite show <item_id> --project my-rd --text

# 2) 해당 출처 파일의 전체 청크 재조립 보기
mories-lite show <item_id> --project my-rd --full-source --text

# 3) 오프라인 단일 HTML(Zero-JS, 0600)로 저장해 브라우저에서 바로 열기
mories-lite show <item_id> --project my-rd --full-source --open-html
```

---

## 5. 프로젝트별 메모리 분리 및 관리

프로젝트마다 기억이 뒤섞이지 않도록 **글로벌 개인 기억(`personal.db`)**과 **프로젝트별 독립 SQLite DB(`projects/<slug>.db`)**를 물리적으로 분리합니다.

```text
~/.mories/lite/
├── personal.db              # 내 개인 취향·범용 지식 (모든 프로젝트에서 참조 가능)
├── bindings.json            # 작업 폴더 <-> 프로젝트 자동 매핑 (0600)
├── sources.json             # 멀티 위키 자동 동기화 레지스트리 (0600, 시크릿 0개)
└── projects/
    ├── my-app.db            # my-app 프로젝트 전용 DB
    ├── rd-battery.db        # 배터리 R&D 전용 DB
    └── team-handbook.db     # 팀 공유 읽기전용 지식팩 DB [RO]
```

### 주요 프로젝트 관리 명령
```bash
# 새 프로젝트 DB 생성 + 현재 작업 폴더 자동 바인딩
mories-lite project init rd-battery --bind-cwd

# 기존 폴더 바인딩 / 해제
mories-lite project bind rd-battery --dir ~/work/battery-repo
mories-lite project unbind --dir ~/work/battery-repo

# 전체 프로젝트 DB 목록 및 항목 수 · [RO] 상태 확인
mories-lite projects

# 프로젝트에서 검증된 핵심 지식을 내 글로벌 personal.db로 승격
mories-lite promote <item_id> --from-project rd-battery

# 로컬 소유자 읽기전용 잠금 / 해제 (personal은 잠금 불가)
mories-lite project lock team-handbook
mories-lite project unlock team-handbook
```

---

## 6. Obsidian / LLM-Wiki 비파괴 연동 및 마이그레이션

기존 Obsidian 볼트나 Karpathy 식 LLM-Wiki 폴더를 **원본 수정 0바이트(비파괴)**로 Mories Lite에 이관하고, 필요하면 언제든 깨끗한 Markdown 위키로 다시 뽑아낼 수 있습니다.

```bash
# 1) 드라이런으로 스캔 건수 · 중복 스킵 · 해석 가능한 supersedes 미리보기
mories-lite pipeline --from-wiki='./my-obsidian-vault' --profile='obsidian' --project='my-app' --dry-run

# 2) 실제 0-LLM 수집 + RELATED_TO 그래프 연결 + 모순 감사
mories-lite pipeline --from-wiki='./my-obsidian-vault' --profile='obsidian' --project='my-app'

# 3) R&D 노트(.md/.txt) 수집 + 깨끗한 위키 뷰 & Neo4j Cypher 동시 내보내기
mories-lite pipeline --from-wiki='./rd-notes' --profile='rd' --project='rd-battery' \
  --wiki-out='./clean-wiki' --graph-out='./knowledge_graph.cypher'
```

### 지원 프로파일 (`--profile`)
- `obsidian`: Obsidian 볼트 (`[[WikiLink]]`, YAML 프론트매터, `#태그`)
- `llm-wiki`: LLM-Wiki 구조 (`index.md`, 구조화 노트, `supersedes:` 자유 텍스트 3단계 자동 해석)
- `rd`: 논문·특허·보고서·일반 `.md`/`.txt` (표·LaTeX·단위·DOI·그림 출처 추출)
- `claude-md`: `CLAUDE.md` / `AGENTS.md` 규칙과 금지 경로(`blocked_paths`)를 `working_state`로 자동 분리

### 교차 루트 중복 방지 & 오프라인 그래프 연동
- `--dedup-mode content` (기본값): 같은 파일을 다른 상위 경로(`/vault` vs `/vault/sub`)로 다시 임포트해도 콘텐츠 해시로 중복 등록을 자동 차단합니다.
- **SQLite → Markdown 위키 내보내기**: `mories-lite wiki-export --project my-app --out ./memory-wiki --include-superseded`
- **Neo4j / GraphML / JSON-LD 오프라인 연동**: `mories-lite import-graph --in ./neo4j_apoc.jsonl --project my-app` / `mories-lite export-graph --project my-app --format cypher --out ./graph.cypher`

---

## 7. 로컬 · GitHub · 오브젝트 스토리지(S3/MinIO/R2) 다중 위키 자동 동기화

`v0.9.6`부터 여러 개의 Obsidian / LLM-Wiki 저장소(로컬 폴더, GitHub Public/Private 레포, AWS S3 / 사내 MinIO / Cloudflare R2 / NCP Object Storage)를 **하나의 레지스트리에서 0-LLM 증분 동기화 및 지속 모니터링**할 수 있습니다.

### 7.1 변경 발생 시 동작 원리 (양시간 무결성)
- **신규 `.md` 추가** → 자동 `remember` (출처: `<source_id>/<rel_path>`)
- **문서 수정** → 안 바뀐 청크는 그대로 유지, 바뀐 청크만 새로 기록하고 이전 청크와 **`SUPERSEDES` 자동 연결** (`git revert`로 이전 내용으로 되돌려도 순환 오류 없이 비순환 DAG 유지, `as_of` 과거 조회 완벽 보존)
- **파일 이름 변경 (`a.md → b.md`)** → 동일 해시 1:1 감지 시 데이터 유실 없이 `SUPERSEDES` 계보 연결
- **문서 삭제** → 목록이 완전히 수신된 경우(`is_complete=True`)에만 안전하게 `revoke` (목록이 잘린 경우 대량 오삭제 자동 차단)

### 7.2 다중 소스 등록 예시 (`source add`)

#### (1) 로컬 Obsidian / LLM-Wiki 폴더
```bash
mories-lite source add my-vault ~/Obsidian/SecondBrain --profile obsidian --project personal-notes --interval 60
```

#### (2) GitHub 저장소 (`github://owner/repo[@branch][/subpath]`)
- **공개 레포**는 키 없이 바로 등록 가능합니다.
- **비공개 레포**는 **Read-Only Fine-grained PAT (`Contents: Read-only`)**만 발급받아 환경변수(`--auth-env`) 또는 `chmod 600` 키파일(`--token-file`)로 참조합니다.
```bash
# 0600 전용 토큰 파일 생성 (sources.json이나 DB에는 토큰 본문이 절대 저장되지 않음)
mkdir -p ~/.mories/lite/keys && chmod 700 ~/.mories/lite/keys
printf '%s\n' '<YOUR_READONLY_GITHUB_PAT>' > ~/.mories/lite/keys/corp_gh.token
chmod 600 ~/.mories/lite/keys/corp_gh.token

# GitHub 레포 내 특정 하위 폴더(docs/wiki)만 증분 모니터링 (변경 없으면 HTTP 304, Rate Limit 미차감)
mories-lite source add corp-wiki github://my-org/llm-wiki@main/docs/wiki \
  --profile llm-wiki --project corp-kb --interval 300 \
  --token-file ~/.mories/lite/keys/corp_gh.token
```

#### (3) 오브젝트 스토리지 (`s3://bucket[/prefix]` — AWS S3 · MinIO · Cloudflare R2 · NCP · GCS)
- 순수 Python 표준 라이브러리 AWS SigV4로 동작합니다(`boto3` 불필요).
- 반드시 **`s3:ListBucket` + `s3:GetObject` Read-Only 키**만 사용하세요.
```bash
# 0600 크리덴셜 파일 예시 (INI 또는 KEY=VALUE)
cat <<'EOF' > ~/.mories/lite/keys/minio.creds
[default]
aws_access_key_id = YOUR_READONLY_KEY
aws_secret_access_key = YOUR_READONLY_SECRET
EOF
chmod 600 ~/.mories/lite/keys/minio.creds

# 사내 MinIO / Cloudflare R2 / AWS S3 등록
mories-lite source add rd-s3 s3://rd-bucket/llm-wiki \
  --endpoint https://minio.corp.internal:9000 \
  --region us-east-1 \
  --allow-private-endpoint \
  --ca-bundle ~/certs/corp-ca.pem \
  --profile rd --project rd-battery --interval 300 \
  --creds-file ~/.mories/lite/keys/minio.creds
```
*(참고: `--allow-private-endpoint`를 켜도 클라우드 IMDS `169.254.169.254` / `fd00:ec2::254` 및 링크-로컬 IP는 영구 차단되며, 인증 요청의 HTTP 리다이렉트는 토큰 유출 방지를 위해 원천 금지됩니다.)*

### 7.3 수동 증분 동기화 & 지속 모니터링 (`sync` / `watch` / `prime --sync`)
```bash
# 등록된 소스 목록 및 상태 확인
mories-lite source list
mories-lite source show corp-wiki

# 드라이런 미리보기 & 수동 증분 동기화
mories-lite sync corp-wiki --dry-run
mories-lite sync --all

# 백그라운드 지속 모니터링 시작 / 상태 확인 / 안전 종료 (좀비 프로세스 방지)
# - 변경 없는 유휴 틱에서는 DB/WAL/상태 파일 쓰기 0회 (SSD 쓰기 증폭 방지)
# - 로컬 파일은 5초 2단계 안정화 디바운스로 저장 중 반쪽 읽기 방지
mories-lite watch start --interval 30
mories-lite watch status
mories-lite watch stop

# (대안) 데몬 없이 세션 시작 시점에만 최대 5초 이내 초고속 온디맨드 동기화
mories-lite prime --project corp-kb --sync --sync-timeout 5.0

# 소스 등록 해제 (기본 비파괴; DB 항목까지 회수하려면 --revoke-items 추가)
mories-lite source remove corp-wiki
```

---

## 8. 메모리 DB 온라인 전환 · 유지보수 · Full 승급

### 8.1 에이전트 대화 중 메인 기억 DB 실시간 전환 (고정 7-도구 MCP)
MCP 서버를 재시작하지 않고도 에이전트가 로컬의 모든 기억 DB를 파악해 메인 DB를 바꿀 수 있습니다:
- **전체 기억 DB 카탈로그 조회**: 에이전트가 `mories_lite_index(action="list_projects")` 호출 → 각 DB의 항목 수, `[RO]` 읽기전용 여부, 주요 토픽·태그·설치된 지식팩 요약 확인
- **메인 DB 실시간 전환**: `"이제 rd-battery 기억 DB로 바꿔서 작업해줘"` → 에이전트가 `mories_lite_index(action="switch_project", project="rd-battery")` 호출 (전환 후부터 모든 검색·저장이 해당 DB에 적용됨)

### 8.2 유지보수, 직접 병합 및 Mories Full 승급
```bash
# SQLite WAL 체크포인트 · VACUUM · FTS5 최적화 (모든 계보 보존)
mories-lite compact --project my-app --prune-acked-inbox --prune-closed-sessions

# 동료의 .db 파일 직접 읽기전용 병합
mories-lite merge-db --from ./colleague.db --project rd-battery --source-pack colleague --dry-run

# 대규모 팀 RBAC · PostgreSQL+pgvector · 엔터프라이즈 KMS가 필요해지면 1줄 승급
mories-lite migrate --from-project rd-battery --to-full https://mories.internal --dry-run
```

---

## 9. 지식 공유 · Export · Import · 암호화 지식 팩

내 프로젝트 지식 중 공유해도 안전한 정본(`active` + `shared_local`)만 뽑아 GitHub나 사내 저장소로 배포할 수 있습니다.
- **기본 자동 제외**: `personal.db` 개인 기억, 비공개 항목, `working_state`, `experience` 일지, `subject_id`, 시크릿 패턴, `lite_sync_files` 내부 동기화 테이블.

### 9.1 배포자: 읽기전용 + 선택적 AES-256-GCM 암호화 팩 생성
```bash
# (선택) 암호화 배포용 256-bit 키파일 생성 (0600, 반드시 --out 폴더 바깥에 보관!)
mories-lite pack keygen --out ../team-rd.key

# 깔끔한 VACUUM 단일 pack.db + SHA-256 봉인 manifest.json + README.md 생성
# --read-only: 수신자 측에서 자동 읽기전용 격리 DB로 설치
# --encrypt: MLPK1 AES-256-GCM 암호화 (mories-lite[crypto] 필요; 키파일 미지정 시 패스프레이즈 프롬프트)
mories-lite pack create \
  --project rd-battery \
  --name team-battery-rd \
  --out ./team-battery-rd-pack \
  --read-only \
  --encrypt \
  --key-file ../team-rd.key
```
*(프로젝트 일지나 작업기억까지 인수인계하려면 `--include-experience`, `--include-working-states`, 특정 태그/문서만 고르려면 `--include-tags`, `--doc-types`, `--include-ids` 옵션을 추가하세요. `read_only` DB에서의 실수 재배포는 기본 차단되며 `--force` 명시 시에만 허용됩니다.)*

### 9.2 수신자 / 에이전트: 검증 · 격리 설치 · 큐레이션 DB 게이트
```bash
# 1) HTTPS/TLS>=1.2 · 공인 IP SSRF 방어 · SHA-256 검증 · 큐레이션 지식 DB 게이트 확인
mories-lite pack verify 'https://github.com/your-org/team-battery-rd-pack'

# 2) 드라이런 확인 후 설치 (read_only 팩은 자동으로 projects/<pack-name>.db [RO]에 격리 설치)
mories-lite pack install 'https://github.com/your-org/team-battery-rd-pack' --key-file ../team-rd.key --dry-run
mories-lite pack install 'https://github.com/your-org/team-battery-rd-pack' --key-file ../team-rd.key

# 3) 일반 read_write 팩을 기존 DB와 섞지 않고 독립 프로젝트 DB로 받고 싶을 때
mories-lite pack install 'https://github.com/your-org/public-pack' --as-project ext-public

# 4) 사내규정 등 기존 팩이 새 버전(v1 -> v2)으로 업데이트됐을 때 인플레이스 업그레이드
#    - 안 바뀐 조항 유지, 바뀐 조항 자동 SUPERSEDES 연결, 폐지 조항 revoke (as_of 과거 조회 보존)
#    - 업그레이드 직전 ~/.mories/lite/backups/<slug>/에 SQLite 온라인 백업 자동 생성 (최근 5개 유지)
mories-lite pack install 'https://github.com/your-org/team-battery-rd-pack' --key-file ../team-rd.key --upgrade --dry-run
mories-lite pack install 'https://github.com/your-org/team-battery-rd-pack' --key-file ../team-rd.key --upgrade

# 설치된 팩 목록 및 버전 리비전 이력 · 롤백 백업 확인
mories-lite pack list --project team-battery-rd
mories-lite pack history --project team-battery-rd
```
> **보안 팁**: 암호화 팩의 키파일이나 비밀번호는 절대 에이전트 채팅창에 붙여넣지 마세요. 사용자가 직접 로컬 터미널에서 `--key-file` 또는 환경변수 `MORIES_LITE_PACK_KEY`로 실행하는 것이 안전합니다.

---

## 10. 로컬 웹 UI 대시보드 기능 소개 및 사용법

Mories Lite 웹 UI는 **쓰기 API가 단 하나도 없는 완전 읽기 전용(`GET`/`HEAD` 전용, `POST` `405`, 루프백 `127.0.0.1` 전용, 외부 CDN 0개, 엄격한 CSP)** 대시보드입니다.

### 10.1 실행 방법 3가지 (좀비 프로세스 방지)
```bash
# 방법 1: 포그라운드 실행 및 브라우저 자동 열기
mories-lite ui --project my-app --open

# 방법 2: 관리형 백그라운드 실행 / 상태 조회 / 안전 종료 (0600 ui.state.json + 토큰 검증)
mories-lite ui start --project my-app --open
mories-lite ui status
mories-lite ui stop

# 방법 3: MCP 서버와 함께 데몬 스레드로 자동 구동 (MCP 종료 시 함께 깔끔히 종료)
mories-lite serve --project my-app --with-ui
```

### 10.2 주요 화면 및 기능 안내
1. **상단 제어 바**:
   - **기억 DB 선택 드롭다운**: 로컬의 모든 프로젝트 DB를 전환하며 조회 (`[RO]` 읽기전용 배지 표시)
   - **메인 DB 전환 프롬프트 복사**: 현재 보고 있는 DB를 에이전트의 활성 DB로 바꾸는 프롬프트 1클릭 복사
   - **한·영 (`한국어`/`EN`) 전환** 및 **라이트 / 다크 테마 토글** (브라우저 `localStorage`에 자동 저장)
2. **KPI 요약 & 분포 · 동기화 현황 패널**:
   - 현재 활성 기억, 대체된 구버전(`SUPERSEDES`), 그래프 관계, 공유 팩, 0-LLM 모순 건수, 에포크 표시
   - **동기화 중인 위키 소스(0-LLM)**: 현재 프로젝트에 연결된 `local`/`github`/`s3` 위키 목록, 추적 파일 수, 마지막 동기화 상태, 워처 실행 여부(`RUNNING`/`STOPPED`) 표시 (민감한 키·로컬 절대경로는 자동 마스킹)
3. **기억 검색 & 인터랙티브 SVG 지식 그래프**:
   - 한·영 키워드, DOI, 특허번호, 수식, `#태그` 클릭 필터링, `1–2 Hop` 이웃 확장
   - 검색 결과와 연결된 `RELATED_TO` / `SUPERSEDES` / `CONTRADICTS` 관계를 순수 SVG 그래프로 시각화 — **노드를 클릭하면 해당 기억의 DB 원문 페이지(`/item/<id>`)가 즉시 열립니다.**
4. **DB 원본 출처 뷰어 (`/item/<id>` · `/source`)**:
   - 저장된 본문, 메타데이터(태그·수치·수식·동기화 소스 URI·팩 출처), 그래프 링크, 그리고 동일 `source_file`의 전체 청크 재조립 화면을 오프라인에서도 깨짐 없이 열람합니다.
5. **사람이 선택 → 에이전트/터미널이 실행하는 4대 읽기전용 빌더 탭**:
   - **Export Pack (`pack create`)**: 체크박스로 원하는 기억·`doc_type`·`--read-only`·`--encrypt`를 골라 CLI/프롬프트 1클릭 복사
   - **Import Pack (`pack verify / install`)**: GitHub/로컬 팩 URL과 `--as-project` 옵션을 넣어 안전한 검증→설치 명령 생성
   - **Migrate Docs / Vault**: 브라우저 폴더 선택(`webkitdirectory`, **업로드 0바이트** 클라이언트 미리보기)으로 Obsidian/LLM-Wiki/R&D 마이그레이션 명령 생성
   - **Sync Multi-Wiki (Local · GitHub · S3)**: 로컬·GitHub·S3 위키 URI와 환경변수/0600 키파일 경로를 입력해 `source add` + `sync` + `watch start` 명령을 안전하게 생성

---

## 11. 개인 사용 vs 멀티 에이전트 서비스 구축 (그리고 Mories Full이 필요한 경계)

### 11.1 개인 / 1인 개발자 사용 (기본 구성)
개인 개발자, 연구자, 세컨드 브레인 운영자는 로컬 머신에 프로젝트별 SQLite DB를 하나씩 두고 바로 사용할 수 있습니다:

```bash
mories-lite project init my-app --bind-cwd
mories-lite setup claude-code --project my-app
mories-lite source add my-vault ~/Obsidian/Vault --profile obsidian --project my-app
mories-lite watch start --interval 30
```

모든 작업 기억과 위키는 외부 클라우드 DB 없이 로컬에 유지되며, 팀이나 회사에서 배포한 지식팩이 필요할 때만 `mories-lite pack install <url>`로 읽기전용 DB를 추가해 참조할 수 있습니다.

### 11.2 Mories Lite로 읽기 중심 멀티 에이전트 · 웹 서비스 구축하기
사내 규정 안내 봇, 고객 지원 포털, 기술 매뉴얼 Q&A처럼 **다수의 사용자가 동시에 질문(읽기)**하고 **문서·정책 개정은 주기적(분/시간/일 단위)으로 반영**되는 서비스라면, 무거운 PostgreSQL/벡터 클러스터 없이도 **도메인 샤딩 + 읽기전용 지식팩 패턴**으로 Mories Lite를 서비스 백엔드로 활용할 수 있습니다:

```text
                    +-------------------------------------------+
                    |      웹 / 챗 게이트웨이 (인증 · 역할 판별)   |
                    +---------------------+---------------------+
                                          |
                                          v
                    +-------------------------------------------+
                    |    DomainAgentRouter (역할 -> 허용 DB)    |
                    +------+--------------+--------------+------+
                           |              |              |
         [employee, mgr]   v              v [mgr, sec]   v [employee, mgr]
                +----------------+ +-----------------+ +------------------+
                | hr-policy.db   | | security-pol.db | | approval-flow.db |
                |   [read_only]  | |   [read_only]   | |   [read_only]    |
                +----------------+ +-----------------+ +------------------+
                 각 앱 서버 로컬 NVMe/SSD에 복제 (네트워크 DB 홉 0회)
                 도메인별 독립 갱신: mories-lite pack install <url> --upgrade
```

**이 아키텍처가 Mories Lite에서 잘 확장되는 이유:**
1. **조회 경로에 쓰기 락 경합 0건**: 서빙 시 모든 도메인 DB를 `read_only=True`로 열어 SQLite WAL 동시 읽기를 수행하므로 워커 프로세스를 여러 개 띄워도 도메인당 밀리초(`~0.5–3 ms`) 수준 BM25 응답이 가능합니다.
2. **단순한 수평 확장**: 불변 `pack.db` 파일을 각 앱 서버/컨테이너의 로컬 SSD에 복제하면 DB 서버 병목 없이 웹 서버 대수만 늘려 동시 조회량을 확장할 수 있습니다. *(주의: 쓰기 가능한 SQLite DB를 NFS/EFS 네트워크 드라이브에 공유해 동시 쓰기하지 마세요.)*
3. **DB 파일 단위의 깔끔한 권한 격리**: 인사(`hr-policy`), 보안(`security-policy`), 결재(`approval-flow`)가 물리적으로 분리되어 있어, 일반 직원(`employee`) 세션은 애초에 `security-policy.db`에 접근 경로 자체가 차단됩니다.
4. **도메인별 독립 무중단 업데이트**: 인사 규정에서 숙박비 상한이 `15만원 -> 20만원`으로 개정되면 `hr-policy` 팩만 새 버전으로 배포하고 `pack install --upgrade`(또는 스테이징 후 원자적 교체)를 실행하면 됩니다. 구버전 `15만원` 조항은 `SUPERSEDES`로 자동 프루닝되고 `~/.mories/lite/backups/`에 롤백 백업이 자동 보관됩니다.
5. **사용자 대화 로그 분리**: 사용자별 대화 세션·피드백 저장은 읽기전용 지식팩에 쓰지 말고 별도 세션 DB나 앱 백엔드 DB에 분리해 두어야 읽기 경로의 무락(lock-free) 성능과 결정론이 유지됩니다.

### 11.3 바로 실행 가능한 샘플 서비스 코드 & 샘플 DB 3종 (`examples/domain_service/`)
저장소의 [`examples/domain_service/`](../examples/domain_service/) 폴더에 외부 의존성 없이 바로 실행할 수 있는 샘플 HTTP 서비스와 SHA-256 검증 완료 샘플 지식팩 3종(`hr-policy`, `security-policy`, `approval-flow`)이 포함되어 있습니다:

```bash
# 1) 오프라인 데모 실행 (도메인 라우팅 · 구버전 SUPERSEDES 프루닝 · 다중 도메인 팬아웃 · 역할별 403 차단)
python examples/domain_service/server.py --demo

# 2) 로컬 샘플 HTTP 서버 실행 (http://127.0.0.1:8088)
python examples/domain_service/server.py --port 8088

# 3) 일반 직원(employee)으로 출장 숙박비 조회 (구버전 15만원 자동 제외 -> 최신 20만원 반환)
curl -sG 'http://127.0.0.1:8088/api/ask' \
  --data-urlencode 'role=employee' \
  --data-urlencode 'q=출장 숙박비 한도'

# 4) 일반 직원이 보안 규정 DB(security-policy) 요청 -> HTTP 403 차단
curl -iG 'http://127.0.0.1:8088/api/ask' \
  --data-urlencode 'role=employee' \
  --data-urlencode 'domain=security-policy' \
  --data-urlencode 'q=API key rotation'

# 5) GitHub에 공개된 샘플 지식팩을 내 로컬 Mories Lite로 바로 검증·설치해 보기
mories-lite pack verify 'https://github.com/JungKiBong/mories-lite/tree/main/examples/domain_service/packs/hr-policy'
mories-lite pack install 'https://github.com/JungKiBong/mories-lite/tree/main/examples/domain_service/packs/hr-policy'
```

> **실운영 시 권장사항**: `examples/domain_service/server.py`는 추가 패키지 설치 없이 바로 실행해 볼 수 있도록 표준 라이브러리 `ThreadingHTTPServer`로 작성되었습니다. 실제 사내/웹 서비스에서는 동일한 `DomainAgentRouter`를 FastAPI + Uvicorn(`--workers 4`)이나 Gunicorn 뒤에 배치하고, 클라이언트가 보낸 `role` 값을 신뢰하지 말고 서버 측 OIDC/JWT 인증 세션에서 역할을 주입하세요.

### 11.4 대규모 엔터프라이즈 환경이라면 Mories Full이 필요합니다
Mories Lite는 엔터프라이즈 DB 클러스터를 대체하려는 제품이 아닙니다. 아래 요구사항 중 하나라도 해당하면 **Mories Full** 도입이 필요합니다:

| 요구사항 | Mories Lite (도메인 샤딩) | **Mories Full (엔터프라이즈)** |
|---|---|---|
| **다중 사용자 실시간 동시 쓰기** | SQLite DB당 단일 Writer (공유 DB 고동시 쓰기 부적합) | **PostgreSQL MVCC** 기반 고동시 읽기·쓰기 및 트랜잭션 UPSERT |
| **세밀한 멀티테넌트 RBAC** | 도메인 **DB 파일 단위** 거친 격리 | **문서 · 행(Row) · 부서 · 테넌트 단위 RBAC** + 중앙 감사 로그 |
| **지식 규모 & 고속 시맨틱 ANN** | **도메인 DB당** `~2만~5만` 건 최적화 (메모리 BM25/numpy) | **`10만~1,000만+` 건** `pgvector` 양자화 ANN + Cross-Encoder 재정렬 |
| **도메인 횡단 다중 홉 그래프** | 개별 SQLite DB 내부 1~2홉 탐색 | **전사 도메인 횡단 3홉 이상 Neo4j 그래프** + 통합 모순 감사 |
| **키 관리 · 보안 거버넌스 · HA** | 로컬 `0600` 키파일 또는 환경변수(`MORIES_LITE_KEK_B64`) | 중앙 **KMS / Vault**, 이중화(HA) 페일오버, 엔터프라이즈 SLA |

Lite에서 시작해 규모가 커졌을 때도 데이터 손실 없이 Full로 승급할 수 있습니다:
```bash
mories-lite migrate --from-project hr-policy --to-full https://mories.corp.internal --dry-run
mories-lite migrate --from-project hr-policy --to-full https://mories.corp.internal
```

### 11.5 Mories Lite와 Full 동시 설치 시 역할 분리 (Local-First vs Full-First)
Mories Lite(`mories_lite_*`, 7개)와 Mories Full(`mories_*`)은 도구 이름·포트·DB 파일이 겹치지 않아 기술적 충돌은 없지만, 한 세션에 두 MCP 서버를 함께 올리면 에이전트가 어디에 저장/검색할지 헷갈려 기억이 분산될 수 있습니다.

- **기본 권장**: 워크스페이스별로 **둘 중 하나만 활성화**(개인 로컬 리포 = Lite, 팀 공유 프로젝트 = Full)하는 것이 가장 깔끔합니다.
- **하이브리드 공존 규칙** (한 클라이언트에서 둘 다 켜야 할 때):
  - **Local-First (`mories_lite_*`)**: 개인/비공개 메모리, 로컬 Obsidian/마크다운 위키, 로컬 공유 지식팩(`pack`), 암호화 로컬 메일 볼트, 일회용 CLI 로그 캡처(`capture_id`)
  - **Full-First (`mories_*`)**: 팀·조직 공유 지식, 다중 사용자/에이전트 프로젝트 기억, 전사 영구 정본 원장 (`MORIES_MCP_PROFILE=core`로 Full 도구를 31개→11개로 축소 권장)
  - **분산 저장 금지**: 동일 주제를 Lite와 Full에 나눠 쓰지 않으며, 모호하면 저장 전 사용자에게 1줄 확인합니다.
- `mories-lite doctor`를 실행하면 `claude-code` · `cursor` · `codex` · `hermes` 설정에 두 서버가 동시에 등록돼 있는지 읽기 전용으로 점검할 수 있습니다.

---

## 12. 프라이버시 우선 0-LLM 암호화 메일 파이프라인 & 클라우드 LLM 방화벽

개인·사내 메일(사내 독자 암호화 포맷 포함)을 외부 클라우드 LLM에 노출하지 않고 디스크 평문 유출까지 막으면서 정리·추적하는 권장 절차입니다:

1. **외부 `0600` KEK 생성 & KEK 필수 암호화 DB 초기화**:
   ```bash
   mories-lite kek-init --out ~/.mories_keys/corp-mail.kek
   mories-lite --crypto --kek-file ~/.mories_keys/corp-mail.kek --require-kek project init my-corp-mail
   ```
2. **디스크 임시 파일 0B `stdin` 파이프로 0-LLM 적재**:
   - 사내 독자 복호화 스크립트가 `mories.mail_message.v1` JSONL을 `stdout`으로 흘리면 `--from-jsonl -`로 바로 받습니다(템플릿: [`examples/mail_adapter/corp_mail_adapter_template.py`](../examples/mail_adapter/corp_mail_adapter_template.py)). 표준 `--from-eml`, `--from-mbox`, `--from-maildir`도 지원합니다.
   - 0-LLM으로 JWZ 스레드 복원, 한·영 인용문 분해(신규 본문 delta만 저장), 헤더 없는 전달 Shingle 추적, `Scope×Intent` 분류, 신뢰 등급(`trust_tier`) 기반 스푸핑/`SUPERSEDES` 차단, `Bcc` 격리(`bcc_local_only`), PII/토큰 자동 마스킹을 수행합니다.
   ```bash
   python examples/mail_adapter/corp_mail_adapter_template.py --demo | \
     mories-lite --kek-file ~/.mories_keys/corp-mail.kek --require-kek \
     mail-ingest --project my-corp-mail --from-jsonl - \
     --me me@corp.internal --internal-domain corp.internal

   # 0-LLM 로컬 다이제스트 조회 (구버전 공문 자동 프루닝, 활성 요청·기한 요약)
   mories-lite --kek-file ~/.mories_keys/corp-mail.kek --require-kek \
     mail-digest --project my-corp-mail --allow-plaintext-stdout
   ```
3. **클라우드 LLM 방화벽 (`MORIES_LITE_ALLOWED_PROJECTS`)**:
   - Claude Code · OpenCode · Codex MCP 환경변수에 `MORIES_LITE_ALLOWED_PROJECTS="work-code,company-hr"` 및 `MORIES_LITE_MCP_DISABLE_EXPORT="1"`을 지정하고 KEK를 전달하지 않으면, 클라우드 LLM은 `list_projects`·`switch_project`·내장 웹 UI 어디에서도 개인/메일 DB를 볼 수 없습니다.

---

## 13. 컨텍스트 윈도우 절감: 대용량 출력 오프로드(`capture`), 메타데이터 훅(`track-event`) & 퍼지 검색 (`v0.10.0+`)

장기 코딩 세션에서는 50~200 KB짜리 테스트 로그·빌드 출력이 컨텍스트 창을 빠르게 소진시킵니다. Mories Lite `v0.10.0`은 별도 코드 실행(RCE) 도구를 추가하지 않고, 본 정본 DB(`projects/<slug>.db`)나 지식팩도 전혀 오염시키지 않으면서(`read_only=1` 팩에서도 동작) **일회용 TTL 사이드카 DB**(`~/.mories/lite/ephemeral/<project>.db`, `0600`)와 기존 **7-툴 MCP**만으로 대용량 출력을 안전하게 오프로드합니다:

1. **대용량 터미널 출력을 `mories-lite capture`로 파이프 오프로드**:
   ```bash
   pytest -vv 2>&1 | mories-lite capture --project my-app --intent "FAILED AssertionError" --title "pytest-billing"
   ```
   - 디스크 기록 전 API 키·JWT·DB/HTTPS URL 자격증명·JSON/CLI 비밀번호·주민번호·카드번호·`Bcc:` 헤더를 결정론적으로 자동 마스킹합니다.
   - 컨텍스트에는 의도(`--intent`)에 매칭된 핵심 스니펫(`기본 <= 4 KB`)과 `capture_id`(`cap_...`)만 `<untrusted_recalled_memory>`로 반환해 출력 토큰을 90% 이상 절감합니다.
   - 추가 구간이 필요하면 에이전트가 명령을 재실행하지 않고 기존 MCP 도구로 바로 재검색합니다: `mories_lite_search(query="gateway_timeout", capture_id="cap_...")`.
2. **비차단 메타데이터 전용 `PostToolUse` 훅 (`mories-lite track-event`)**:
   - `mories-lite setup claude-code --project my-app`은 `SessionStart`/`PreCompact`와 함께 비차단 `PostToolUse` 훅을 제공합니다.
   - 상대 파일 경로, 종료 코드, git 서브커맨드, 테스트 러너 이름 등 **메타데이터만 기록**하며 원본 명령 인자나 stderr 원문은 절대 저장하지 않습니다.
   - `mories-lite prime`과 `pre-compact`는 최근 수정 파일·실패 러너·살아있는 `capture_id`를 `MORIES_LITE_AGENT_ID` 격리 기준에 맞춰 별도 `<untrusted_session_activity>` 블록으로 복원합니다.
   - 누적 절감 텔레메트리는 `mories-lite status` · `mories_lite_status` · 웹 UI에서 확인할 수 있으며, 즉시 정리가 필요하면 `mories-lite compact --project my-app --purge-ephemeral`을 실행합니다.
3. **코드 식별자 자동 분할 & 선택적 3-Gram 퍼지 검색**:
   - `camelCase` · `PascalCase` · `snake_case` 식별자(`getUserById`, `gateway_timeout` 등)를 순수 hex 해시는 건드리지 않으면서 안전하게 하위 토큰화합니다.
   - 오타 복원용 ASCII 3-gram 폴백은 `ephemeral` 캡처에는 상시 적용되고, 본 `memory`/`corpus` 검색에는 **`fuzzy=True` 옵트인**으로 동작해 기본 정밀도와 한·영 BM25 정확도를 그대로 유지합니다.
4. **암호화 볼트 Fail-Closed 정책**:
   - `crypto_enabled=True` DB(또는 `MORIES_LITE_CRYPTO=1`)에서는 `--allow-plaintext-ephemeral`을 명시하지 않는 한 평문 일회용 사이드카 기록을 기본 거부합니다.
