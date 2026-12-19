# central-docs-collector

- **소개**: `~/githubs` 및 형제 `~/github-gardenning` 워크스페이스의 설계·운영·보안·의사결정 문서·Git 커밋 이력과 4대 글로벌 AI 경로(`~/.claude`, `~/.gemini`, `~/.codex`, `~/.cursor`)의 규칙·메모리·스킬·프롬프트·실행 궤적을 `~/central-docs`에 평탄 사본과 `L0`~`L4` 계층별 `by-repo/<저장소>/` 트리로 통합 수집하는 Python 표준 라이브러리 전용 명령줄 도구입니다.
- **실측 · 특징**: 버전 `central-docs 2.0.0`, 외부 런타임 패키지 0건(Python 3.9+ 표준 라이브러리 전용), `collector/` 44개 계층 모듈(`L0`~`L5`), 테스트 스위트 11종(빠른 단위 테스트 3종 69건 및 `central-docs --test` 33건 통과), 원본 파일 무수정 및 6계층 공개 민감정보·법적위험 정화 필터 기본 활성.
- **설치 · CLI**: `~/githubs/bin/central-docs` 심볼릭 링크 (`central-docs`, `central-docs -f`, `central-docs --test`, `--git-snapshot`, `--install-launchd`, `--format json|ndjson`) · [명령줄 계약 및 옵션 사전](docs/GUIDE.md#3-명령줄-인터페이스-계약-collectorclipy)
- **설계 · 운영 문서**: [상세 가이드 · 아키텍처](docs/GUIDE.md) · [명령줄 인터페이스 계약](docs/GUIDE.md#3-명령줄-인터페이스-계약-collectorclipy) · [6계층 정화 및 보안 경계](docs/GUIDE.md#4-공개-대비-6계층-민감정보--법적위험-정화-필터-및-보안-경계) · [전체 문서 디렉터리 (`docs/`)](docs/)
- **실측 · 근거**: [실측 검증 리포트 (`VERIFICATION.md`)](docs/docsync/VERIFICATION.md) · [로컬 검증 및 11개 테스트 스위트](docs/GUIDE.md#5-로컬-검증-및-테스트-스위트) · [라이선스 (`LICENSE`)](LICENSE)

---

## 1. 핵심 구조

```mermaid
flowchart LR
    Repos["~/githubs · ~/github-gardenning<br/>설계·운영·ADR·Git 이력"] --> San["6계층 민감정보·법적위험 정화 필터<br/>자격증명 · 개인정보 · 저작권 · 로컬 경로"]
    AI["~/.claude · ~/.gemini<br/>~/.codex · ~/.cursor"] --> San
    San --> Flat["~/central-docs/ 평탄 사본<br/>INDEX.md · MANIFEST.json · COVERAGE_AUDIT.md"]
    San --> Layers["by-repo/{저장소}/ (L0~L4 트리)<br/>prompts/ · trajectories/ · prompt-hierarchy/"]
```

| 계층 | 주요 모듈 | 핵심 역할 |
| :--- | :--- | :--- |
| **`L0`~`L1` 커널 · 도메인** | `config.py`, `models.py`, `classifier.py`, `buckets.py`, `dedup.py`, `redaction.py` | 6대 관점 분류, `L0`~`L4` 계층 명세, 결정론 병합, 6계층 민감정보·법적위험 정화 |
| **`L2` 인프라 · 보안 포트** | `runtime.py`, `locking.py`, `path_security.py`, `filesystem.py`, `io_adapters.py` | `O_NOFOLLOW` 심볼릭 링크 차단, `fcntl.flock` 배타 락, 원자적 파일 쓰기, 읽기 전용 SQLite WAL |
| **`L3` 추출 · 라이터 · 운영** | `scanners.py`, `extractors.py`, `writers/`(10개), `ops.py` | 워크스페이스·4대 AI 스캔, 프롬프트·Git·L4 궤적 추출, 산출물 10종 생성, 검색·스냅샷·`launchd` |
| **`L4`~`L5` 파이프라인 · 진입점** | `pipeline.py`, `syncer.py`, `cleanup.py`, `cli.py`, `central-docs-collector.py` | `CollectCommand` 7단계 수집, POSIX/`JSON`/`NDJSON` 명령줄 인터페이스, `PEP 562` 지연 파사드 |

---

## 2. 저장소 구조

```text
central-docs-collector/
├── central-docs-collector.py        # 실행 진입점 (~/githubs/bin/central-docs 심볼릭 링크 대상)
├── collector/                       # L0~L5 수집·분류·5계층 인덱싱·6계층 정화 필터 핵심 패키지 (44개 모듈)
│   └── writers/                     # 평탄 인덱스·by-repo·prompt-hierarchy·prompts·trajectories·references·감사 라이터
├── test_*.py (11개 스위트)          # 단위·통합·행위·차분·변이·속성 기반·회복탄력성·보안 회귀 테스트
└── docs/                            # GUIDE.md 상세 가이드 및 docsync/ 사실 원장·증거·검증 리포트
```

### 주요 산출물 요약 (`~/central-docs/`)

| 산출물 | 내용 |
| :--- | :--- |
| **`INDEX.md` · `MANIFEST.json` · `COVERAGE_AUDIT.md`** | 6대 관점 마스터 인덱스, `SHA-256` 매니페스트, 누락 0건·단조 증가·정화 집계 감사 보고서 |
| **`by-repo/<저장소>/` · `DECISIONS_INDEX.md`** | 저장소별 `00-L0`~`04-L4` 트리, `PROMPTS.md`, `GIT_LOG.md`, `REPO_SUMMARY.md`, 통합 결정 인덱스 |
| **`prompt-hierarchy/` · `PROMPT_HIERARCHY.md`** | 최상위 통합 5계층 디렉터리(`LAYER_SPEC.md`, `LAYER_INDEX.md`) 및 계층 현황 요약 인덱스 |
| **`prompts/` · `trajectories/` · `prompt__EXTRACTED__*`** | 400 KB 이하 분할 공개 프롬프트 쇼케이스, L4 실행 궤적, 4대 AI Append-only 영구 보존 데이터셋(`JSONL`/MD) |
| **`references/`** | Chip Huyen 15종 링크, 핵심 논문 9종, 보유 도서·논문 234건 서지 대장(사용자 추가 파일 영구 보존) |

---

## 3. 빠른 시작

```bash
# 전체 수집 실행 (사전 단위·통합 검증 테스트 자동 통과 후 6계층 정화 필터 적용 수집)
central-docs

# 수동 온디맨드 수집 (변경 시 로컬 스냅샷 커밋 및 원격 push)
central-docs --git-snapshot
central-docs --git-snapshot --git-push

# 수집된 문서 경로·프롬프트·L4 궤적 통합 검색 (읽기 전용, JSON/NDJSON 파이프 지원)
central-docs -f "PostgreSQL"
central-docs -f decision --format ndjson

# (선택) macOS launchd 주기 실행 설치 / 상태 확인 / 해제 (알림 기본 꺼짐, --notify 명시 시 활성)
central-docs --install-launchd
central-docs --install-launchd --launchd-interval 3600 --git-push
central-docs --launchd-status --json
central-docs --uninstall-launchd

# 사전 검증 테스트 및 빠른 단위 테스트 단독 실행
central-docs --test
python3 -B -m unittest test_unit_domain_and_cli.py test_unit_security_and_io.py test_unit_writers_ops_and_facade.py
```

---

## 4. 문서 지도

| 문서 | 경로 | 내용 |
| :--- | :--- | :--- |
| **상세 가이드 (아키텍처 · 계약 · 보안)** | [`docs/GUIDE.md`](docs/GUIDE.md) | `L0`~`L5` 모듈 구조, 7단계 파이프라인, `~/central-docs/` 전체 산출물, 명령줄 옵션·종료 코드, 6계층 정화 필터, 11개 테스트 스위트 |
| **실측 검증 리포트** | [`docs/docsync/VERIFICATION.md`](docs/docsync/VERIFICATION.md) | `docsync v2` 사실 원장(`facts.v1.json`) 및 증거 매니페스트(`evidence.v1.json`) 기반 검증 요약 |
| **전체 문서 디렉터리** | [`docs/`](docs/) | 상세 가이드 및 `docsync` 메타데이터 산출물 전체 |
| **라이선스 전문** | [`LICENSE`](LICENSE) | `GNU AGPL-3.0-only` 라이선스 원문 |

---

## 5. 적용 경계 및 라이선스

- **원본 보존 및 정화 기본값**: 원본 워크스페이스와 4대 글로벌 AI 경로는 단 1바이트도 수정하지 않으며, 공개 대비 6계층 정화 필터(자격증명, 개인정보, 저작권, 로컬 계정·사설 IP 비식별화, `~/.config/coralstay/central-docs-redaction.json` 비공개 사전, 표현 정화)를 기본 적용합니다(`--no-sanitize` 시 출력 권한 `0600` 제한).
- **적용 경계 및 플랫폼 한계**: 정적 아카이브 분류(`L0`~`L4`)는 모델 런타임 프롬프트 인젝션 방어를 대체하지 않습니다. `launchd` 스케줄러와 알림(`--notify`)은 macOS(`darwin`) 전용이며, `fcntl.flock` 배타 락은 로컬 POSIX 파일시스템에만 적용됩니다. 원격 지속적 통합 워크플로가 없는 로컬 도구로 `unittest`·`ruff`·`source-header`·`docsync`로 검증합니다.
- **라이선스**: `GNU AGPL-3.0-only` ([LICENSE](LICENSE)).
