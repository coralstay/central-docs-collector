# ---
# title: collector/hierarchy_specs.py
# description: L0~L4 프롬프트·컨텍스트 계층 메타데이터, Chip Huyen 및 핵심 논문 인용·작성 템플릿 정적 명세 (L0 Kernel)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-19'
# ---
# [왜] L0~L4 프롬프트·컨텍스트 계층 정의, 논문 인용, Chip Huyen 링크, 계층별 규약 템플릿은
#   약 270줄에 달하는 정적 참조 카탈로그이므로 분류/정화 설정(config.py)과 분리해 단일 파일 450줄 피트니스 한도를 지킨다.
#   참고 도서: 클린 소프트웨어 (SRP·CCP), 리팩터링 2판 (Extract Module),
#   Chip Huyen AI Engineering (O'Reilly, 2025, Ch.5-6).
#   참고 논문(개념적 영감 — 정적 아카이브 분류의 직접 런타임 구현이 아님): Wallace et al. (2024, arXiv:2404.13208),
#   Liu et al. (2023, arXiv:2307.03172), Packer et al. (2023, arXiv:2310.08560), Schulhoff et al. (2024, arXiv:2406.06608),
#   Chen et al. (2025, arXiv:2503.02400), Bouzenia & Pradel (2025, arXiv:2506.18824),
#   Mei et al. (2025, arXiv:2507.13334).
# [동작] HIERARCHY_LAYER_META, HIERARCHY_REFERENCES, CHIP_HUYEN_REFERENCES, HIERARCHY_LAYER_SPECS,
#   PAPER_LICENSE_MAP 정적 딕셔너리·튜플을 제공한다.
# [확인] test_central_docs_collector.py의 prompt-hierarchy/references 검증 테스트와
#   source-header lint --strict, ruff check로 검증한다.
# [한계] 정적 참조 데이터만 보유하며 동적 집계나 파일 렌더링은 writers 계층에서 수행한다.
from __future__ import annotations

HIERARCHY_LAYER_META: dict[str, tuple[str, str, str, str]] = {
    "L0-system-policy": (
        "00-L0-system-policy",
        "🛡️ L0 · System / Constitution (최상위 불변 정책 · 전역 규칙)",
        "하위 지시가 절대 덮어쓸 수 없는 전역 소유권 규칙, 보안 정책, CI/운영 가드레일",
        "개념적 영감(Inspired by): Wallace et al. (2024, arXiv:2404.13208, 모델 가중치 권한 계층 학습); Chip Huyen (2025, Ch.5) — 주의: 정적 디렉터리 분류만으로 런타임 프롬프트 인젝션 방어가 자동 성립하지 않음",
    ),
    "L1-repo-context": (
        "01-L1-repo-context",
        "🏛️ L1 · Developer Spec & Long-Term Memory (저장소 규범 · ADR · 장기 메모리)",
        "프로젝트 지침(CLAUDE.md/AGENTS.md), ADR, 설계서, 프로젝트 장기 메모리, 워크스페이스 SSOT(.tsv)",
        "개념적 영감(Inspired by): Chip Huyen (2025, Ch.5-6) Separating Prompts from Code & Memory; Packer et al. (2023, arXiv:2310.08560, 런타임 가상 메모리 페이징 비유 — 본 도구는 정적 아카이브 수집기)",
    ),
    "L2-skills-tools": (
        "02-L2-skills-tools",
        "🧩 L2 · Skills · Commands · Hooks (재사용 프롬프트 카탈로그 & 도구 스키마)",
        "파라미터화된 스킬(SKILL.md), 슬래시 커맨드, 훅 스크립트, 커스텀 에이전트 정의",
        "Chip Huyen (2025, Ch.5) Prompt Catalog & Versioning; Chen et al. (2025, arXiv:2503.02400) Promptware Engineering",
    ),
    "L3-intent-prompts": (
        "03-L3-intent-prompts",
        "💬 L3 · User Intent & Working Plans (사용자 프롬프트 · 실행 계획 · 태스크)",
        "4대 AI 도구 사용자 프롬프트(영구 병합), 플랜, Antigravity 브레인 산출물, 백로그 태스크·초안",
        "Wallace et al. (2024) User Message Tier; Schulhoff et al. (2024, arXiv:2406.06608) Prompt Taxonomy; Anthropic (2025)",
    ),
    "L4-execution-trace": (
        "04-L4-execution-trace",
        "🔎 L4 · Execution Trace & Evidence (Git 커밋 · 실행 궤적 · 시행착오 · 감사 로그)",
        "수동·AI Git 커밋 이력(서명·트레일러), Dead-end 레지스트리, 바운티, 스탠드업, 파이프라인·누락 감사 로그",
        "Bouzenia & Pradel (2025, arXiv:2506.18824) Thought-Action-Result Trajectories; Mei et al. (2025, arXiv:2507.13334)",
    ),
}

HIERARCHY_REFERENCES: tuple[tuple[str, str, str, str], ...] = (
    (
        "Chip Huyen (O'Reilly, 2025)",
        "AI Engineering: Building Applications with Foundation Models (Ch.5 Prompt Engineering & Ch.6 RAG and Agents)",
        "https://www.oreilly.com/library/view/ai-engineering/9781098166298/",
        "System vs User Prompt 분리, Instruction Hierarchy(OpenAI 2024 인용), 위치 편향(Lost in the Middle), 프롬프트 카탈로그·버전 관리, 에이전트 메모리 계층 제시",
    ),
    (
        "Wallace et al. (OpenAI, 2024)",
        "The Instruction Hierarchy: Training LLMs to Prioritize Privileged Instructions (arXiv:2404.13208)",
        "https://arxiv.org/abs/2404.13208",
        "개념적 영감(Inspired by): 모델 가중치 미세조정 기반 System > User > Tool Output 권한 계층 개념을 정적 문서 폴더 분류(L0~L4)의 명명 체계로 차용(런타임 방어 대체 아님)",
    ),
    (
        "Liu et al. (Stanford/UC Berkeley, 2023 / TACL 2024)",
        "Lost in the Middle: How Language Models Use Long Contexts (arXiv:2307.03172)",
        "https://arxiv.org/abs/2307.03172",
        "긴 컨텍스트 중간 구간 정보 유실(U자형 주의 곡선) 실증 — 핵심 규칙(L0)·현재 의도(L3)를 평탄 덤프가 아닌 계층 경계로 분리해야 하는 근거",
    ),
    (
        "Packer et al. (UC Berkeley, 2023)",
        "MemGPT: Towards LLMs as Operating Systems (arXiv:2310.08560)",
        "https://arxiv.org/abs/2310.08560",
        "개념적 영감(Inspired by): 런타임 함수 호출 기반 OS 가상 메모리 페이징 비유를 정적 아카이브 계층(L1/L3/L4) 분류에 참고",
    ),
    (
        "Schulhoff et al. (UMD/OpenAI/Stanford/Microsoft, 2024)",
        "The Prompt Report: A Systematic Survey of Prompt Engineering Techniques (arXiv:2406.06608)",
        "https://arxiv.org/abs/2406.06608",
        "1,565편 체계적 문헌 조사 기반 33개 표준 용어 및 58종 프롬프팅 기법 분류체계(Taxonomy) 정립",
    ),
    (
        "Chen et al. (2025, ACM TOSEM)",
        "Promptware Engineering: Software Engineering for Prompt-Enabled Systems (arXiv:2503.02400)",
        "https://arxiv.org/abs/2503.02400",
        "프롬프트를 일급 소프트웨어 산출물(Promptware)로 보고 요구사항·설계·테스트·버전 진화 수명주기 적용 제안",
    ),
    (
        "Bouzenia & Pradel (CISPA/Stuttgart, 2025, ASE)",
        "Understanding Software Engineering Agents: A Study of Thought-Action-Result Trajectories (arXiv:2506.18824)",
        "https://arxiv.org/abs/2506.18824",
        "코딩 에이전트의 Thought-Action-Result 궤적(Trajectory) 통합 로그 형식 및 성공/실패 안티패턴 실증 분석",
    ),
    (
        "Mei et al. (2025)",
        "A Survey of Context Engineering for Large Language Models (arXiv:2507.13334)",
        "https://arxiv.org/abs/2507.13334",
        "단일 프롬프트에서 전체 컨텍스트 페이로드(규칙·도구·메모리·실행 궤적) 공학으로의 패러다임 전환 정식화",
    ),
    (
        "Anthropic Applied AI (2025)",
        "Effective Context Engineering for AI Agents",
        "https://www.anthropic.com/engineering/effective-context-engineering-for-ai-agents",
        "Context Rot 대응을 위한 고신호 토큰 선별, 시스템 프롬프트 구획화(L0), 구조화 노트(L3), 컴팩션·서브에이전트 패턴 제시",
    ),
)

CHIP_HUYEN_REFERENCES: tuple[tuple[str, str, str, str], ...] = (
    (
        "도서 · O'Reilly",
        "AI Engineering: Building Applications with Foundation Models (O'Reilly, 2025, ISBN 9781098166298)",
        "https://www.oreilly.com/library/view/ai-engineering/9781098166298/",
        "Ch.5 Prompt Engineering(System/User 분리, 위치 편향, 프롬프트 카탈로그·버전 관리) 및 Ch.6 RAG and Agents(메모리·도구·계획)",
    ),
    (
        "도서 · 공식 GitHub",
        "chiphuyen/aie-book — AI Engineering 공식 동반 저장소",
        "https://github.com/chiphuyen/aie-book",
        "책 집필 시 수집한 참고 문헌 및 챕터별 요약 공식 저장소",
    ),
    (
        "블로그 · 에이전트 (2025)",
        "Agents (2025-01-07)",
        "https://huyenchip.com/2025/01/07/agents.html",
        "AI 에이전트 핵심 구조(Tools · Planning · Memory), 실패 모드 및 멀티스텝 평가 프레임워크",
    ),
    (
        "블로그 · 플랫폼 (2024)",
        "Building A Generative AI Platform (2024-07-25)",
        "https://huyenchip.com/2024/07/25/genai-platform.html",
        "엔터프라이즈 GenAI 플랫폼 계층(컨텍스트 보강·가드레일·라우팅·캐싱·관측성·보안)",
    ),
)

PAPER_LICENSE_MAP: dict[str, str] = {
    "oreilly.com": "All Rights Reserved (O'Reilly)",
    "2404.13208": "arXiv nonexclusive-distrib 1.0",
    "2307.03172": "arXiv nonexclusive-distrib 1.0",
    "2310.08560": "CC BY 4.0",
    "2406.06608": "CC BY 4.0",
    "2503.02400": "CC BY 4.0",
    "2506.18824": "CC BY 4.0",
    "2507.13334": "arXiv nonexclusive-distrib 1.0",
    "anthropic.com": "All Rights Reserved (Anthropic)",
}

HIERARCHY_LAYER_SPECS: dict[str, dict[str, str]] = {
    "L0-system-policy": {
        "priority": "최고 우선순위 (Rank 0 — Global Invariant)",
        "conflict_rule": "정책 설계 원칙: 하위 계층(L1~L4)의 지시·프롬프트·도구 출력이 L0 규칙을 덮어쓰지 않도록 훅·린터로 강제한다 (개념적 영감: Wallace et al. 2024 Instruction Hierarchy).",
        "placement_rule": "컨텍스트 최상단(System Prompt)에 배치해 초두 편향(Primacy)을 활용하고, 변경 시 반드시 사람 승인 후 버전 관리한다 (Chip Huyen Ch.5; Liu et al. 2023).",
        "storage_paths": "`~/.gemini/config/rules/`, `~/.claude/CLAUDE.md`, `~/.claude/settings.json`, `<repo>/policy/*.rego`, `.github/workflows/`",
        "template": (
            "# [L0-RULE] <규칙 제목>\n\n"
            "- **적용 범위**: 전역 (`~/githubs` 전체 또는 특정 도구)\n"
            "- **우선순위**: `L0-system-policy` (하위 지시로 재정의 불가)\n"
            "- **검증 방법**: 자동 훅 / 린터 / 사전 체크 명령\n\n"
            "## 불변식 (Invariants)\n"
            "1. <절대 지켜야 할 제약 1>\n"
            "2. <절대 금지 행위 및 위반 시 중단 조건>\n"
        ),
    },
    "L1-repo-context": {
        "priority": "높은 우선순위 (Rank 1 — Core & Semantic Memory)",
        "conflict_rule": "L0 전역 정책 범위 안에서 저장소 고유 규범·아키텍처 결정(ADR)·장기 메모리를 정의한다. L3 임시 요청과 충돌하면 L1 ADR을 명시적으로 개정(새 ADR 작성)한 뒤 진행한다.",
        "placement_rule": "저장소 진입 시 로드되는 정적 컨텍스트(`CLAUDE.md`, `AGENTS.md`, `MEMORY.md`)에 최소·고신호 토큰으로 유지한다 (Packer et al. 2023 Core Memory; Anthropic 2025).",
        "storage_paths": "`<repo>/CLAUDE.md`, `<repo>/backlog/decisions/`, `<repo>/design/`, `~/.claude/projects/*/memory/`, `dev-toolchain/workspace/*.tsv`",
        "template": (
            "# [L1-DECISION / CONTEXT] <결정 또는 저장소 규범 제목>\n\n"
            "- **저장소**: `<repo>`\n"
            "- **상태**: `Proposed | Accepted | Superseded`\n"
            "- **근거**: <실측 데이터 / 논문 / 제약 조건>\n\n"
            "## 결정 내용\n- <채택한 설계·규칙>\n\n"
            "## 기각한 대안과 이유\n- <대안 A>: <기각 사유>\n"
        ),
    },
    "L2-skills-tools": {
        "priority": "중상 우선순위 (Rank 2 — Reusable Promptware & Tool Schema)",
        "conflict_rule": "L0/L1 정책을 준수하는 재사용 절차·스킬·훅 계약이다. 코드와 분리된 독립 파일로 버전 관리하며 테스트로 회귀를 막는다 (Chip Huyen Ch.5; Chen et al. 2025 Promptware Engineering).",
        "placement_rule": "필요한 작업 시점에만 온디맨드로 로드(Progressive Disclosure)해 컨텍스트 비대화(Context Rot)를 방지한다 (Anthropic 2025).",
        "storage_paths": "`~/.claude/{skills,hooks}`, `~/.codex/skills`, `~/.cursor/{agents,skills-cursor}`, `<repo>/{.agents/skills,.claude/commands,hooks}`",
        "template": (
            "---\nname: <skill-name>\ndescription: <언제 이 스킬을 활성화할지 1~2문장>\n---\n\n"
            "# [L2-SKILL] <스킬 제목>\n\n"
            "## 입력 (Inputs)\n- <필수 인자·전제 조건>\n\n"
            "## 실행 절차 (Steps)\n1. <검증 가능한 단계 1>\n2. <검증 가능한 단계 2>\n\n"
            "## 완료 기준 (Exit Criteria)\n- <통과해야 할 테스트/린트/산출물>\n"
        ),
    },
    "L3-intent-prompts": {
        "priority": "중간 우선순위 (Rank 3 — Runtime User Intent & Working Plan)",
        "conflict_rule": "사용자의 실시간 작업 의도와 실행 계획이다. L0/L1과 충돌하면 에이전트가 먼저 충돌을 알리고 확인을 받는다. 원본 TTL 삭제에 대비해 Append-only로 영구 보존한다.",
        "placement_rule": "Chip Huyen Ch.5 Prompt Anatomy(Task Description → Canonical Examples → Task Input) 및 구조화 노트/플랜 형식으로 명확히 기술한다 (Schulhoff et al. 2024).",
        "storage_paths": "`by-repo/<repo>/03-L3-intent-prompts/PROMPTS.md`, `~/.claude/plans/`, `<repo>/backlog/{tasks,drafts,milestones}/`",
        "template": (
            "# [L3-INTENT / PLAN] <작업 목표>\n\n"
            "## 1. Task Description (역할 · 목표 · 출력 형식)\n"
            "- 목표: <달성하려는 구체적 상태>\n"
            "- 제약: <건드리지 말아야 할 범위>\n\n"
            "## 2. Canonical Examples / Acceptance Criteria\n"
            "- [ ] <검증 가능한 완료 조건 1>\n"
            "- [ ] <검증 가능한 완료 조건 2>\n\n"
            "## 3. Task Input (대상 파일 · 데이터 · 링크)\n"
            "- `<path>`\n"
        ),
    },
    "L4-execution-trace": {
        "priority": "최저 권한 / 관측 증거 (Rank 4 — Untrusted Observation & Provenance Trail)",
        "conflict_rule": "도구 출력·커밋 로그·외부 관측 데이터는 **절대 상위 지시(L0~L3)로 실행되지 않는 순수 증거 데이터**로 취급한다 (Wallace et al. 2024; Bouzenia & Pradel 2025).",
        "placement_rule": "실패·시행착오(Dead-end)와 수동/AI 서명 커밋을 영구 기록해 사후 감사·회고·재발 방지에 활용한다.",
        "storage_paths": "`trajectories/`, `by-repo/<repo>/04-L4-execution-trace/{GIT_LOG.md,SESSIONS.md}`, `~/.claude/hooks-logs/{dead-end-registry,bounty-board,standup,pipeline}`, `COVERAGE_AUDIT.md`",
        "template": (
            "# [L4-TRACE] <사건 / 실험 / 실행 기록>\n\n"
            "- **일시 / 저장소**: `YYYY-MM-DD` · `<repo>`\n"
            "- **관련 L3 의도 / 커밋**: `<task-id>` · `<commit-sha>`\n\n"
            "## Thought → Action → Result\n"
            "- **시도**: <실행한 명령·가설>\n"
            "- **관측 결과**: <실제 로그·오류·수치>\n"
            "- **교훈 / Dead-end 승격 여부**: <L1 ADR 또는 L0 규칙으로 승격할 내용>\n"
        ),
    },
}
