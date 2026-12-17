# ---
# title: collector/config.py
# description: 6대 수집 관점·분류 규칙·제외 폴더·시크릿 차단·다계층 정화 패턴·L4 요약 상수 SSOT (L0 Kernel)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 분류 규칙, 차단 확장자, 문서 확장자(EC-28), 정화 정규식(EC-09)이 여러 함수에 중복·산재되어
#   Connascence of Value 불일치(COVERAGE_AUDIT 오탐 등)가 발생하던 문제를 단일 정적 설정 커널로 수렴한다.
#   참고 도서: 소프트웨어 아키텍처 The Hard Parts (Connascence of Value 제거),
#   실용주의 프로그래머 (DRY·Defense in Depth), Code Complete 2 Ch.8 (방어적 경계).
#   참고 표준: RFC 1918 (Private IPv4), RFC 3629 (UTF-8), RFC 3986 §3.2.1 (URI Userinfo),
#   MITRE CWE-200/CWE-538, NIST SP 800-218 (SSDF PW.4).
# [동작] 외부 부작용 없는 불변 상수·정규식 패턴·분류 집합을 정의하며 상위 계층(L1~L5)에 제공한다.
# [확인] test_central_docs_collector.py, test_properties_central_docs_collector.py,
#   test_mutation_quality.py (변이 테스트), test_differential_quality.py (차분 테스트),
#   test_advanced_quality.py (L0 경계 피트니스) 및 ruff check, source-header lint --strict로 검증한다.
# [한계] 동적 런타임 경로와 사용자 정의 비공개 치환 사전은 이 모듈에 두지 않고 paths.py·ports.py가 처리한다.
from __future__ import annotations

import re

MAX_FLAT_FILENAME_BYTES: int = 240
SHOWCASE_MAX_MD_BYTES: int = 380 * 1024
TRAJECTORY_MAX_TOOL_OUTPUT_CHARS: int = 1200
TRAJECTORY_MAX_ARG_CHARS: int = 600

# 분류기와 커버리지 감사기가 공유하는 단일 워크스페이스 문서 확장자 SSOT (EC-28)
WORKSPACE_DOC_EXTENSIONS: frozenset[str] = frozenset({".md", ".markdown", ".adoc", ".rst", ".org"})  # ---- 1

TEXT_LIKE_EXTENSIONS: frozenset[str] = frozenset({
    "", ".md", ".markdown", ".adoc", ".rst", ".org", ".txt", ".json", ".jsonl",
    ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".sh", ".bash", ".zsh",
    ".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".go", ".rs", ".c", ".h",
    ".cpp", ".hpp", ".sql", ".csv", ".tsv", ".xml", ".html", ".css", ".rego",
    ".hcl", ".dot", ".mmd", ".gv", ".puml", ".tla", ".bib", ".env", ".example",
})

CATEGORY_META: dict[str, tuple[str, str]] = {
    "decision": (
        "🧭 의사결정 (Decisions & ADR)",
        "프로젝트 진행 중 확정된 아키텍처·기술·정책 의사결정 및 시행착오(Dead-end) 기록",
    ),
    "prompt": (
        "💬 프롬프트 & 대화 기록 (Prompts)",
        "Claude, Antigravity, Gemini 등에 입력한 모든 프롬프트 히스토리·명세·스탠드업 및 추출 아카이브",
    ),
    "agent": (
        "🤖 AI 에이전트 & Antigravity",
        "Claude, Antigravity, Gemini, Agents 지침·플랜·브레인 산출물 및 규칙 설정",
    ),
    "skill": (
        "🧩 Skill · Command · Hook",
        "에이전트 스킬, 슬래시 커맨드, Git/에이전트 훅 스크립트 및 정책 계약",
    ),
    "design": (
        "📐 설계 & 구현 (Design & Impl)",
        "소프트웨어 요구사항·아키텍처 설계서·구조 문서·다이어그램 및 구현 컨벤션 설정",
    ),
    "ops-sec": (
        "🛡️ 운영 & 보안 (Ops & Security)",
        "보안 스캔·시크릿 가드레일·인프라·컨테이너·CI/CD·품질 게이트 정책 및 설정",
    ),
}

PROMPT_EXACT_NAMES: set[str] = {"PROMPT_SPEC.md", "PROMPTS.md", "refined_prompt_spec.md"}

AGENT_EXACT_NAMES: set[str] = {
    "CLAUDE.md", "GEMINI.md", "AGENTS.md", "AI_AGENT_INTERFACE.md", "copilot-instructions.md",
    ".cursorrules", ".windsurfrules", ".clinerules", ".claude-code-agile-hooks.json",
    ".claude-code-agile-hooks.json.example", ".claude-rails.json", "settings.hooks.json",
}

DESIGN_DOC_NAMES: set[str] = {
    "PROJECT_STRUCTURE.md", "ARCHITECTURE.md", "DATABASE_SYSTEMS.md", "EXTERNAL_LIBRARIES.md",
    "CHEATSHEET.md", "PRACTICE_GUIDE.md", "PRACTICAL_VIM_MAP.md",
    "JETBRAINS_VIM_KEYMAP_PRACTICE.md", "ADVANCED.md", "BUILD.md",
}

DESIGN_CONFIG_NAMES: set[str] = {
    ".editorconfig", ".rubocop.yml", ".shellspec", "pyproject.toml", "ruff.toml", "mermaid-theme.json",
}

OPS_SEC_EXACT_NAMES: set[str] = {
    "SECURITY.md", ".gitleaks.toml", ".trivy.yaml", ".trivy.yml", ".checkov.yaml", ".checkov.yml",
    "RELEASE.md", ".pre-commit-config.yaml", ".pre-commit-config.yml", ".tflint.hcl",
    ".terraform-docs.yml", "infracost.yml", "docker-compose.yml", "docker-compose.yaml",
    "compose.yaml", "compose.yml", "Dockerfile", ".goreleaser.yml", ".goreleaser.yaml",
    ".tool-versions", "layout.yaml", "dependabot.yml", "dependabot.yaml", "labeler.yml",
    "Makefile", ".env.example",
}

SECURITY_POLICY_NAMES: set[str] = {
    "SECURITY.md", ".gitleaks.toml", ".trivy.yaml", ".trivy.yml", ".checkov.yaml", ".checkov.yml",
}

ALLOWED_SKILL_HOOK_EXTS: set[str] = {
    ".md", ".json", ".yaml", ".yml", ".toml",
    ".py", ".sh", ".zsh", ".bash", ".js", ".ts",
}

EXCLUDED_DIR_NAMES: set[str] = {
    ".git", "node_modules", ".venv", "venv", "dist", "build", ".next",
    ".ruff_cache", ".pytest_cache", "__pycache__", ".idea", ".vscode",
    ".locks", ".tla-tools", "central-docs", ".system_generated",
    ".user_uploaded", "scratch", "backups", "cache", "file-history",
    "hooks-logs", "paste-cache", "session-env", "sessions",
    "shell-snapshots", "conversations", "annotations", "implicit",
    "presence", "crashes", "log", "updater", "builtin", "lib", "bin",
}

EXTERNAL_NOISE_DIRS: set[str] = {
    "references", "practice", "tlpi-dist", "official_sources", "contents", "fzf", "opensource", ".opensource",
}

SECRET_FILE_NAMES: set[str] = {
    ".env", ".env.local", ".env.development", ".env.production", ".envrc",
    "credentials.json", "token.json", ".claude.json",
    "antigravity-oauth-token", "jetski-standalone-oauth-token",
    "stats-cache.json",
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
    "id_ed25519_sk", "id_ecdsa_sk",
    "authorized_keys", "known_hosts",
    ".netrc", ".npmrc", ".pypirc", ".git-credentials", ".pgpass", ".my.cnf",
}

SECRET_DIR_NAMES: frozenset[str] = frozenset({
    ".ssh", ".gnupg", ".aws", ".kube",
})

SECRET_SUFFIXES: tuple[str, ...] = (
    ".pem", ".key", ".p12", ".pfx", ".bak", ".coverage",
    ".db", ".db-shm", ".db-wal", ".pb", ".pbtxt", ".lock",
)

USER_REQUEST_RE: re.Pattern[str] = re.compile(r"<USER_REQUEST>(.*?)</USER_REQUEST>", re.DOTALL)
CURSOR_QUERY_RE: re.Pattern[str] = re.compile(r"<user_query>(.*?)</user_query>", re.DOTALL)
CURSOR_TS_RE: re.Pattern[str] = re.compile(r"<timestamp>(.*?)</timestamp>", re.DOTALL)
UUID_DIR_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
BACKTICK_RUN_RE: re.Pattern[str] = re.compile(r"`+")
GENERATED_TS_LINE_RE: re.Pattern[str] = re.compile(
    r"^(- \*\*(?:최종 갱신|추출 일시|검증 일시|갱신 일시|최종 스냅샷)\*\*: `)[^`]+(`)$",
    re.MULTILINE,
)
AUDIT_BASELINE_ROW_RE: re.Pattern[str] = re.compile(
    r"^(\| (?:총 수집 파일|핵심 결정·메모리·규칙·플랜|영구 보존 프롬프트 \(Append-only\)) \| )"
    r"[^|]+( \| [^|]+ \| )[^|]+( \| [^|]+ \|)$",
    re.MULTILINE,
)
PURE_PASTED_PLACEHOLDER_RE: re.Pattern[str] = re.compile(r"^\[Pasted text #\d+ \+\d+ lines\]$")
WORKSPACE_PATH_PATTERN: re.Pattern[str] = re.compile(
    r"(?:Active Workspaces:\s*\n-\s*|Command Working Directory:\s*)(\S+)"
)
YEAR_MONTH_RE: re.Pattern[str] = re.compile(r"^\d{4}-\d{2}$")
ISO_DATE_RE: re.Pattern[str] = re.compile(r"^\d{4}-\d{2}-\d{2}$")

TRIVIAL_CLI_COMMANDS: set[str] = {
    "/exit", "/quit", "exit", "quit",
    "/usage", "/model", "/clear", "/help", "/status",
    "/login", "/logout", "/compact", "/config", "/cost",
    "/effort", "/permissions", "/quota", "/rate-limit-options",
    "/resume", "/rewind", "/statusline", "/terminal-setup",
    "/upgrade", "/agents", "/list-agents", "/auto-mode-setup",
    "/feedback", "/routines",
}

SYSTEM_INTERRUPT_MARKERS: set[str] = {
    "[Request interrupted by user]",
    "[Request interrupted by user for tool use]",
}

INTERNAL_MESSAGE_PREFIXES: tuple[str, ...] = (
    "<local-command",
    "<command-name>",
    "<agent-message",
    "<task-notification",
    "<system-reminder",
    "<SYSTEM_MESSAGE>",
    "<cross-session-message",
    "<bash-stdout>",
    "<bash-stderr>",
    "The following is the Codex agent history",
    "<environment_context>",
    "<permissions instructions>",
    "<INSTRUCTIONS>",
    "<collaboration_mode>",
    "# AGENTS.md instructions for ",
)

PUBLIC_BLOCKED_FILENAMES: set[str] = {
    "books_overview_and_tocs.md",
    "books_overview_and_tocs.md.metadata.json",
    "deep_people_science_mine.md",
    "clean_timeline_exact_lines.md",
    "central-docs-redaction.json",
    "patterns.sh",
    "biblio_lookup_cache.json",
    "local_pdf_colophons.json",
    "verified_234_results.json",
}

PUBLIC_BLOCKED_UUID_TOKENS: tuple[str, ...] = ("cbfbdc01", "771eb024")
PUBLIC_BLOCKED_UUID_PREFIXES: tuple[str, ...] = tuple(f"{token}-" for token in PUBLIC_BLOCKED_UUID_TOKENS)
PUBLIC_BLOCKED_PATH_TOKENS: tuple[str, ...] = (*PUBLIC_BLOCKED_UUID_TOKENS, "subagent_outputs")

MANAGED_GLOBAL_OUTPUT_DIRS: tuple[str, ...] = ("prompts", "trajectories")
MANAGED_OUTPUT_DIRS: tuple[str, ...] = ("by-repo", "prompt-hierarchy", *MANAGED_GLOBAL_OUTPUT_DIRS)
MANAGED_ALL_DIRS: tuple[str, ...] = (*MANAGED_OUTPUT_DIRS, "references")
MANAGED_REFERENCE_FILENAMES: tuple[str, ...] = (
    "README.md", "chip-huyen-ai-engineering.md", "prompt-hierarchy-papers.md", "verified-library-catalog.md",
)
MANAGED_ROOT_MARKDOWN_FILES: tuple[str, ...] = (
    "README.md", "DECISIONS_INDEX.md", "PROMPT_HIERARCHY.md", "COVERAGE_AUDIT.md",
)

SAFE_EMAIL_DOMAINS: tuple[str, ...] = (
    "users.noreply.github.com",
    "example.com",
    "example.org",
    "local",
    "localhost",
    "coralstay.dev",
    "anthropic.com",
)

EMAIL_RE: re.Pattern[str] = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64})@((?:[A-Za-z0-9-]{1,63}\.){1,32}[A-Za-z]{2,63})\b"
)

SECRET_JSON_KEY_RE: re.Pattern[str] = re.compile(
    r"^(?:[A-Za-z0-9_-]{0,40}[_-])?(?:api[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token"
    r"|refresh[_-]?token|secret[_-]?(?:access[_-]?)?key|private[_-]?key|password|passwd)$",
    re.IGNORECASE,
)

# EC-09: 문장 마침표 뒤 사설 IPv4 탐지 + CIDR(/16) 보존, 실제 옥텟 유효성은 redaction.py의 IPv4Address가 검증
PRIVATE_IPV4_RE: re.Pattern[str] = re.compile(  # ---- 2
    r"(?<![\d.])(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?!(?:\.\d|\d|/\d))"
)

REDACTION_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:(?!-----BEGIN ).)*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----",
            re.DOTALL,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "API_SECRET",
        re.compile(
            r"\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|GOCSPX-[0-9A-Za-z\-_]{20,}"
            r"|sk-(?:proj-|ant-)?[A-Za-z0-9\-_]{20,}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}"
            r"|github_pat_[A-Za-z0-9_]{30,}|xox[baprs]-[A-Za-z0-9\-]{10,}|glpat-[A-Za-z0-9\-_]{20,})\b"
        ),
        "[REDACTED_API_KEY]",
    ),
    (
        "URL_BASIC_AUTH",
        re.compile(r"(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]{0,31}://)([^/\s:@\"'`]*):([^/\s@\"'`]+)@"),
        r"\1[REDACTED_AUTH]@",
    ),
    (
        "BEARER_JWT",
        re.compile(r"\bBearer\s+eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-=]+", re.IGNORECASE),
        "Bearer [REDACTED_JWT]",
    ),
    (
        "JWT_TOKEN",
        re.compile(r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{4,}\.ey[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-=]{6,}(?![A-Za-z0-9_\-=])"),
        "[REDACTED_JWT]",
    ),
    (
        "GENERIC_KEY_ASSIGN",
        re.compile(
            r"((?:SonarCloud\s+|이슈\s*)?(?<![A-Za-z0-9_-])"
            r"(?:(?:[A-Za-z0-9_-]{0,40}[_-])?"
            r"(?:api[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token"
            r"|refresh[_-]?token|secret[_-]?(?:access[_-]?)?key|private[_-]?key"
            r"|password|passwd)|key)['\"]?\s*[:=]\s*['\"]?)"
            r"(?!\[REDACTED)(?!https?://)[A-Za-z0-9_\-./+=]{18,}(['\"]?)",
            re.IGNORECASE,
        ),
        r"\1[REDACTED_KEY]\2",
    ),
    (
        "GDRIVE_PRIVATE_URL",
        re.compile(r"https?://drive\.google\.com/(?:file/d/|drive/folders/|open\?id=)[A-Za-z0-9_\-]+(?:/[^\s)\"'>\]]*)?"),
        "[REDACTED_GDRIVE_URL]",
    ),
    (
        "GDRIVE_ENV_ID",
        re.compile(r"\b(GOOGLE_DRIVE_FOLDER_ID\s*=\s*['\"]?)[A-Za-z0-9_\-]{15,}(['\"]?)"),
        r"\1[REDACTED_DRIVE_ID]\2",
    ),
    (
        "PII_RRN",
        re.compile(r"(?<!\d)\d{6}-[1-8]\d{6}(?!\d)"),
        "[REDACTED_RRN]",
    ),
    (
        "PII_PHONE",
        re.compile(r"(?<!\d)01[016789]-\d{3,4}-\d{4}(?!\d)"),
        "[REDACTED_PHONE]",
    ),
    (
        "PII_CERT_NO",
        re.compile(r"\b(?:\d{4}-\d{3}-\d{4}-\d{3}|[A-Z0-9]{4}-[A-Z0-9]{5}-[A-Z0-9]{4,5}(?:-[A-Z0-9]{3,5})?|ADsP-\d{4,}|SQLD-\d{4,})\b"),
        "[REDACTED_CERT_NO]",
    ),
    (
        "PRIVATE_IPV4",
        PRIVATE_IPV4_RE,
        "[PRIVATE_IP]",
    ),
    (
        "HARDWARE_MAC",
        re.compile(r"\b(?!(?:00(?::00){5}|ff(?::ff){5})\b)(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{1,2}\b"),
        "[REDACTED_MAC]",
    ),
    (
        "UTM_VM_UUID",
        re.compile(
            r"\b(utmctl\s+(?:status|start|stop|suspend|resume|delete|clone|ip-address)\s+)"
            r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\b",
            re.IGNORECASE,
        ),
        r"\1[REDACTED_VM_UUID]",
    ),
    (
        "PROFANITY",
        re.compile(r"(?:\uc528\ubc1c|\uc2dc\ubc1c|\uc528\ubc14|\ubcd1\uc2e0|\uac1c\uc0c8\ub07c|\uc886\uac19[\uac00-\ud7a3]*|\uc886)"),
        "[감정표현_정제]",
    ),
)

DECISION_DIGEST_SUBCATS: set[str] = {
    "backlog-decision",
    "decision-index",
    "architecture-decision",
    "adr",
    "lesson-learned",
    "backlog-draft",
    "claude-project-memory",
    "claude-plan",
    "antigravity-global-rule",
    "agent-rule",
    "cursor-project-rule",
    "codex-memory-goal",
    "dead-end-registry",
    "bounty-board",
    "dead-rules-audit",
}

L1_DECISION_SUBCATS: frozenset[str] = frozenset({
    "backlog-decision",
    "decision-index",
    "architecture-decision",
    "adr",
    "lesson-learned",
    "claude-project-memory",
    "codex-memory-goal",
})

LEGACY_PROJECT_ALIASES: dict[str, str] = {
    "EasyEnv": "dev-tools/dev-toolchain",
    "langtoolchain": "dev-tools/dev-toolchain",
    "git-format": "coralstay-software-factory/coding-agent-git-commit-tool",
    "git-trail": "coralstay-software-factory/coding-agent-git-commit-tool",
    "claude-rails": "coralstay-software-factory/claude-code-agile-hooks",
    "aws-launcher": "freeride/devOps-LifeCycle",
    "gdrive-book-markdown-pipeline": "freeride/doctree",
    "pdf-to-markdown": "freeride/doctree",
    "doctree": "freeride/doctree",
    "react-next-spring-postgresql-terraform-aws": "toy-project/react-next-spring-postgresql-terraform-aws",
    "simple-react-spring-web": "toy-project/react-next-spring-postgresql-terraform-aws",
    "stoneCpp": "freeride/handcrafted-cpp",
    "jls": "freeride/handcrafted-java",
    "ebpf-wire-to-code-tracer": "dev-tools/ebpf-wire-to-code-tracer",
}

READ_ONLY_BULK_TOOLS: set[str] = {
    "read_file",
    "Read",
    "view_file",
    "grep_search",
    "Grep",
    "find_by_name",
    "Glob",
}

SHORT_COMMON_USERNAMES: frozenset[str] = frozenset({
    "root", "user", "test", "coralstay", "dev", "app", "mac", "kim", "lee",
    "park", "admin", "guest", "local", "build", "work", "home", "bin", "var",
})


# ======== 노트 ========
# 1 문서 확장자 단일 진실 공급원(SSOT)
#   설명: 기존에는 분류기가 .md만 수집하고 COVERAGE_AUDIT가 5종 확장자를 검사해 오탐 경고가 발생했다(EC-28).
#     WORKSPACE_DOC_EXTENSIONS를 양쪽이 공유하도록 통일해 Connascence of Value를 제거했다.
#   관련: 소프트웨어 아키텍처 The Hard Parts, 실용주의 프로그래머 (DRY)
#   개념: SSOT, Connascence of Value 제거
# 2 RFC 1918 사설 IPv4 정규식 경계
#   설명: (?!(?:\.\d|\d|/\d)) 전방탐색으로 "192.168.1.42." 문장 끝 마침표를 허용하면서도
#     CIDR 표기("10.0.0.0/16")와 5옥텟 버전 번호("10.0.0.1.2")는 오탐하지 않는다(EC-09).
#   관련: RFC 1918 (https://www.rfc-editor.org/info/rfc1918), Code Complete 2 Ch.8
#   개념: RFC 1918, 정규식 경계 조건
