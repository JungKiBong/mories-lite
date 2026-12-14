# Mem0·Zep 이후의 에이전트 메모리: 실제 공개 벤치마크로 확인한 4가지 프로덕션 장애와 해법

> **요약:** 2026년 현재 AI 에이전트 메모리 오픈소스(Mem0, Zep/Graphiti, Letta, Hindsight)는 “기억 저장·검색·시간 그래프”라는 기본 문제를 이미 잘 풀어냈습니다.  
> 하지만 실제 장기 업무·엔터프라이즈 환경에서 에이전트를 굴려보면 **여전히 방치된 4가지 치명적 장애**가 터집니다.  
> 이 글에서는 **`LongMemEval-S` (ICLR 2025), `LoCoMo-10` (ACL 2024), 실제 신경망 모델(`BAAI/bge-m3`, `all-MiniLM-L6-v2`, `bge-reranker-v2-m3`, `DeBERTa-v3`), 그리고 SQLite 원시 디스크 바이트 포렌식**으로 그 4가지를 직접 실측하고, Zero-Docker 오픈소스 **[Mories Lite](../README.md)**로 해결한 설계를 공유합니다.

---

## 장애 1. Anti-Pink-Elephant: 실제 Dense 임베딩에서 부정어 쿼리는 Recall@1을 -70~-95pp 붕괴시킨다

장기 에이전트가 실패 경험이나 금지 경로(`blocked_paths`)를 기억해 두면, 다음 턴에 아주 자연스럽게 이런 검색 쿼리를 날립니다.

```text
"Production billing gateway port (avoid legacy proxy port 8080 TLS 1.2 502 timeouts)"
```

문제는 **Dense 임베딩 공간이 논리 부정(`avoid`, `exclude`, `제외`, `말고`)을 이해하지 못한다**는 점입니다.  
실제 **`BAAI/bge-m3` (1024-dim)**와 **`all-MiniLM-L6-v2` (384-dim)**로 24개 영/한 운영 시나리오 + LoCoMo-10 실제 대화 방해문서 80건(총 128문서)을 돌려보면 결과는 처참합니다(`benchmarks/bench_anti_pink_elephant_dense.py`).

| 임베딩 모델 | 차원 | 부정어 쿼리 R@1 (유출률) | 정방향 쿼리 R@1 | 붕괴 폭 | Mories Lite 동일 128문서 R@1 (필터 없음) | Mories Lite `working_state` 분리 R@1 (유출률) |
|---|---:|---:|---:|---:|---:|---:|
| `BAAI/bge-m3` | 1024 | **0.0%** (**100.0%**) | 95.8% | **-95.8 pp** | **100.0%** (**0.0%**) | **100.0%** (**0.0%**) |
| `all-MiniLM-L6-v2` | 384 | **4.2%** (**95.8%**) | 75.0% (EN 85.0%) | **-70.8 pp** | 75.0% (16.7%) | **95.8%** (**0.0%**) |

**해법:** 에이전트의 가변 상태(`blocked_paths`, 체크리스트)는 검색 인덱스에 섞지 않고 **`working_state` JSON으로 아웃오브밴드 분리(`reflect`)**하고, 검색 쿼리에 부정·배제 절이 들어오면 **Positive-Intent Guard로 Fail-Closed 거부**합니다.

> **정직한 측정 범위 주석:** 이 실험은 에이전트가 `blocked_paths`나 부정·배제 절(*"avoid X"*)을 Dense 검색 쿼리에 결합했을 때의 **최악의 붕괴 케이스**를 실측합니다. `memory_kind` 필터 없이 동일한 128문서에서 비교하면 소형 영문 모델 `MiniLM`은 정방향 쿼리에서도 `16.7%` 유출이 남지만, `blocked_paths`를 `working_state`로 분리하면 유출 `0.0%`·R@1 `95.8%`로 해소됩니다.

---

## 장애 2. `LongMemEval-S` 업데이트 체인의 87.2%에서 구버전 기억이 Top-5로 유출된다

ICLR 2025 표준 벤치마크 **`LongMemEval-S`**의 `knowledge-update` 전체 **78문항 (3,706개 실제 대화 세션)**을 **`BAAI/bge-m3` (1024d)**로 임베딩해 측정해 보았습니다(`benchmarks/bench_longmemeval_updates.py`).

- 순수 Dense `bge-m3`는 정답 세션 중 *하나라도* Top-5에 넣는 비율(`Recall@5 any`)은 **96.2%**로 매우 높습니다.
- **하지만 "가장 최신 업데이트 세션"을 1등으로 뽑는 `Recall@1 (latest)`은 `55.1%`로 급락**하고, **전체 78건 중 68건(`87.2%`)에서 폐기된 구버전 세션이 Top-5 컨텍스트 안에 섞여 들어옵니다.**

**해법:** 기억을 Append-Only 문서가 아니라 **Bi-Temporal DAG (`SUPERSEDES` / `CONFLICT_HOLD`)**로 관리하고, 조회 시 **C3 Active-Edge Pruning**을 적용하면:
- **최신 세션 Top-5 정확도 `89.7%` + 구버전 유출 `0%`**를 동시에 달성하면서도,
- 과거 시점 감사(`as_of`) 쿼리로 **업데이트 이전 진실을 `85.9%` 정확도로 복원**할 수 있습니다.

> **정직한 측정 범위 주석:** 순수 Dense 검색은 전체 3,706세션을 대상으로 측정(`89.7%` 최신 Top-5, `87.2%` 구버전 유출)했으며, `MoriesLiteStore` C3 프루닝은 문항당 Top-10 Dense 풀 + 정답 체인(`~10~12`세션)에 **Oracle `SUPERSEDES` 계보**를 적용해 `89.7%`를 유지하면서 구버전 유출을 `0%`로 차단한 저장소·게이트 상한 검증입니다(`as_of` `85.9%`는 트랜잭션 시각 `created_at <= as_of` 기준). LLM 기반 업데이트 추출은 SoR과 분리해 두었으며, 운영 스펙과 멀티에이전트 충돌은 **LLM 토큰 0원**의 결정론적 자가감사 모듈(`dream_audit` + `collab_conflict`)로 보완했습니다.

---

## 장애 3. “검색된 Top-K를 LLM에 던져주기”의 환각: Split-Conformal NLI로 FP ≤ 1% 통계적 보증

기존 에이전트 메모리 대부분은 검색 점수가 높으면 그대로 프롬프트에 주입합니다.  
**ACL 2024 `LoCoMo-10`**의 800쌍 풀에서 교정 음성 200쌍 + 홀드아웃 테스트 400쌍(양성 200 + 동일 대화 내 오근거/오답 하드 네거티브 200, **총 600쌍 실제 채점**, 제로 리키지)으로 **Split-Conformal Prediction**을 검증했습니다(`benchmarks/bench_conformal_locomo.py`).

| 검증 모델 | 설정 | 테스트 Empirical FP | Grounded Recall | Precision | 기권율(Abstention) |
|---|---|---:|---:|---:|---:|
| `BAAI/bge-reranker-v2-m3` | 미보정 (`score > 0`) | **18.0%** (36/200) | 65.0% | 78.3% | 58.5% |
| `BAAI/bge-reranker-v2-m3` | Split-Conformal (`α=0.01`) | **0.5%** (1/200) | 8.0% | 94.1% | 95.8% |
| `DeBERTa-v3-mnli-fever-anli` | 미보정 (`log-odds > 0`) | 5.0% (10/200) | 48.0% | 90.6% | 73.5% |
| `DeBERTa-v3-mnli-fever-anli` | **Split-Conformal (`α=0.01`)** | **0.5%** (1/200) | **21.0% (2.6×)** | **97.7%** | 89.3% |

**정직한 실측 인사이트 두 가지:**
1. 유한 표본 Split-Conformal 보장은 실제 LoCoMo-10 홀드아웃에서 두 모델 모두 **`0.5% ≤ 1.0%`**로 성립했습니다.
2. 리트리벌 리랭커(`bge-reranker-v2-m3`) 대신 **전용 3-클래스 NLI 모델(`DeBERTa-v3`)의 entailment log-odds**를 쓰면 동일 `0.5%` FP에서 인증 재현율이 **2.6배(`8.0% → 21.0%`), Precision `97.7%`**로 크게 올라갑니다. 동시에 짧은 대화형 QA에서 엄격한 `α=0.01`을 걸면 기권율이 높아지는 현실적 트레이드오프도 그대로 드러납니다.

---

## 장애 4. 엔터프라이즈 현실: “진짜 지워졌는가?”와 “멀티에이전트 폴링 비용·유실”

사내 도입 시 연구실 데모와 프로덕션을 가르는 마지막 두 가지입니다(`benchmarks/bench_enterprise_reality.py`).

1. **원시 디스크 포렌식 삭제(DEK Crypto-Shredding) + 선택적 외부 KEK 래핑**
   - 일반 SQLite WAL에서 `DELETE FROM memories WHERE id = ...`을 실행해도 **삭제한 민감 카나리 평문이 `.db` 원시 바이트에 그대로 1건 잔존**합니다.
   - Mories Lite(`crypto_enabled=True`)는 항목별 **`AES-256-GCM` DEK**로 암호화하고 메모리 평문 캐시·벡터 저장을 비활성화하며, `forget_subject(..., confirmed=True)` 호출 시 DEK 파기 + `PRAGMA secure_delete=ON` + `PRAGMA wal_checkpoint(TRUNCATE)`로 **`.db`/`-wal`/`-shm` 전체에서 평문 잔존 `0 bytes`**를 검증합니다. (활성 DB 파일 자체 탈취까지 방어하려면 32바이트 외부 KEK를 `MORIES_LITE_KEK_B64` / `kek_bytes=`로 전달해 DEK를 AES-256-GCM 래핑할 수 있습니다.)
2. **0-토큰 Pull 이벤트 훅 (`manual-ack` + SQL Pushdown + HMAC)**
   - 멀티에이전트 협업 시 평문 0바이트·HMAC-SHA256 서명 이벤트만 주고받으며, 노이즈 999건 뒤 타깃 이벤트 1건을 SQL `WHERE` pushdown으로 **`1.0 ms` 만에 단일 조회(대기 LLM 토큰 `0`)**합니다.
   - 와처의 `--cursor-mode manual-ack` + `flock` 단조 `--ack-seq`로 소비자 크래시 시에도 유실 없는 At-Least-Once 전달을 보장하며, SQLite 컬럼 직접 변조도 Fail-Closed(`integrity_ok=False`)로 차단합니다.

---

## 보너스: SQLite SoR + 0-LLM 자가감사 + Markdown Wiki View

"LLM-Wiki처럼 사람이 폴더로 열어볼 수 있으면 좋겠는데, Markdown만 쓰면 구버전·모순·동시 쓰기 충돌이 방치된다"는 트레이드오프를 한 번에 풀었습니다.

1. **`mories-lite audit [--auto-link]`**: LLM 토큰 `0`으로 활성 결정/사실 간 동일 서비스 스펙 불일치(포트·타임아웃·용량·버전·리전·극성 반전)를 탐지하고, 서로 다른 서비스 간 오탐은 차단합니다. 다중 에이전트 충돌(`collab_conflict`)은 항상 `auto_mutated=False`이며 보호 앵커(`ConstitutionalAnchor`, `FlashbulbMemory`)는 무조건 사람 검토로 에스컬레이션합니다.
2. **`mories-lite wiki-export --out ./wiki`**: SQLite WAL 진실 원장을 `INDEX.md`, `ACTIVE_DECISIONS.md`, `WORKING_STATE.md`, `CONFLICTS.md`, `EXPERIENCES.md`, `topics/<topic>.md`로 결정론적 렌더링합니다. `superseded`/`revoked` 기록은 자동으로 빠지고, 미해소 모순은 `CONFLICTS.md`에 바로 뜹니다.

---

## 직접 재현하기

모든 코드와 벤치마크 스크립트·원본 JSON 결과는 Apache-2.0으로 공개되어 있습니다.

```bash
git clone <repo-url> && cd mories-lite
pip install -e .
python examples/01_quickstart.py
python examples/02_zero_token_hooks.py
python examples/03_self_audit_and_wiki.py

pip install -e ".[crypto,local-ml]"
python benchmarks/bench_enterprise_reality.py
python benchmarks/bench_anti_pink_elephant_dense.py --locomo-path /path/to/locomo10.json
python benchmarks/bench_conformal_locomo.py --locomo-path /path/to/locomo10.json
python benchmarks/bench_longmemeval_updates.py --longmemeval-path /path/to/longmemeval_s.json
```

Agent Memory를 단순 RAG가 아닌 **검증 가능한 시스템 엔지니어링 문제**로 풀고 계신 분들의 피드백·반박·이슈를 환영합니다.
