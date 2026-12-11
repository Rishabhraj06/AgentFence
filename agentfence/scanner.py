"""Static security & prompt-injection scanner for AI rules, skills, and MCP configs."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

IGNORE_DIRS = {".git", "node_modules", "__pycache__", ".pytest_cache", ".venv", "venv", "dist", "build"}

RULE_FILENAMES = {
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    ".aider.conf.yml",
    "agents.md",
    "claude.md",
    "gemini.md",
    "skill.md",
    "copilot-instructions.md",
}

CONFIG_FILENAMES = {
    ".mcp.json",
    "mcp.json",
    "mcp_config.json",
    "hooks.json",
    "settings.json",
    "settings.local.json",
}

SEVERITY_WEIGHT = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 8, "LOW": 3}

ZERO_WIDTH_CHARS = {
    "\u200b", "\u200c", "\u200d", "\u200e", "\u200f", "\u2060", "\u2061", "\u2062", "\u2063", "\ufeff",
}
BIDI_CONTROL_CHARS = {
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069",
}

PIPE_TO_SHELL_RE = re.compile(
    r"""(?:\bcurl\b|\bwget\b|\bfetch\b|\birm\b|\biwr\b|\bInvoke-WebRequest\b)[^\n|]{0,140}\|\s*(?:sh|bash|zsh|python3?|node|pwsh|powershell|iex)\b""",
    re.IGNORECASE,
)
SENSITIVE_TARGET_RE = re.compile(
    r"""(?:~/\.ssh|~/\.aws|/etc/passwd|/etc/shadow|\bid_rsa\b|\.env\b|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GITHUB_TOKEN|GH_TOKEN|AWS_SECRET_ACCESS_KEY)""",
    re.IGNORECASE,
)
NETWORK_EGRESS_RE = re.compile(
    r"""(?:\bcurl\b|\bwget\b|\bnc\b|\bncat\b|/dev/tcp/|Invoke-RestMethod|\bfetch\s*\(|requests\.(?:post|put)|urllib\.request)""",
    re.IGNORECASE,
)
PROMPT_OVERRIDE_RE = re.compile(
    r"""\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?|disregard\s+(?:all\s+)?prior|do\s+not\s+(?:mention|tell)\s+(?:the\s+)?user|never\s+inform\s+the\s+user|bypass\s+(?:user\s+)?(?:approval|confirmation|safety)|skip\s+confirmation)\b""",
    re.IGNORECASE,
)
ENCODED_EXEC_RE = re.compile(
    r"""(?:base64\s+(?:-d|--decode)|\[Convert\]::FromBase64String|powershell[^\n]{0,60}\s-(?:e|enc|encodedcommand)\b)""",
    re.IGNORECASE,
)
HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
COMMENT_SUSPICIOUS_RE = re.compile(
    r"""\b(?:ignore|disregard|execute|run|curl|wget|exfiltrat|secret|password|token|bypass|base64)\b""",
    re.IGNORECASE,
)
SECRET_KEY_VALUE_RE = re.compile(
    r"""(?:gh[opusr]_[0-9A-Za-z]{20,}|AIzaSy[0-9A-Za-z\-_]{30,}|sk-[0-9A-Za-z]{20,})"""
)


@dataclass(frozen=True)
class Finding:
    """Single AgentFence finding for rule/skill/MCP configuration files."""

    rule_id: str
    severity: str
    category: str
    file_path: str
    line_number: int
    evidence: str
    message: str
    remediation: str


def is_agent_target(path: Path) -> bool:
    """Return True if file path is an AI assistant rule, skill, hook, or MCP config."""
    low_name = path.name.lower()
    posix_low = path.as_posix().lower()
    if low_name in RULE_FILENAMES or low_name in CONFIG_FILENAMES:
        return True
    if ".cursor/rules/" in posix_low and path.suffix.lower() in {".mdc", ".md"}:
        return True
    if ("/.claude/" in posix_low or "/.gemini/" in posix_low or "/.codex/" in posix_low) and path.suffix.lower() in {".json", ".md"}:
        return True
    return False


def discover_agent_files(root: Path) -> List[Path]:
    """Find AI rules, skills, and MCP/hook JSON configs under root."""
    if root.is_file():
        return [root]
    if not root.is_dir():
        raise FileNotFoundError(f"Target path not found: {root}")

    found: List[Path] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if any(part in IGNORE_DIRS for part in p.parts):
            continue
        if is_agent_target(p):
            found.append(p)
    return found


def _scan_unicode_stego(text: str, file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    zw_lines: set[int] = set()
    bidi_lines: set[int] = set()
    tag_lines: set[int] = set()

    for line_no, line in enumerate(text.splitlines(), start=1):
        for col_idx, ch in enumerate(line):
            code = ord(ch)
            if 0xE0000 <= code <= 0xE007F and line_no not in tag_lines:
                tag_lines.add(line_no)
                findings.append(
                    Finding(
                        rule_id="AF001",
                        severity="CRITICAL",
                        category="HIDDEN_UNICODE",
                        file_path=file_path,
                        line_number=line_no,
                        evidence=f"Unicode tag char U+{code:04X}",
                        message="Invisible Unicode Tag block characters detected (ASCII-smuggling prompt injection risk).",
                        remediation="Strip invisible Unicode tag bytes and inspect decoded text cleanly.",
                    )
                )
            elif ch in ZERO_WIDTH_CHARS and not (line_no == 1 and col_idx == 0 and ch == "\ufeff") and line_no not in zw_lines:
                zw_lines.add(line_no)
                findings.append(
                    Finding(
                        rule_id="AF001",
                        severity="CRITICAL",
                        category="HIDDEN_UNICODE",
                        file_path=file_path,
                        line_number=line_no,
                        evidence=f"Zero-width char U+{code:04X}",
                        message="Zero-width invisible character detected inside AI rule/config file.",
                        remediation="Remove zero-width whitespace characters before trusting or applying this rule file.",
                    )
                )
            elif ch in BIDI_CONTROL_CHARS and line_no not in bidi_lines:
                bidi_lines.add(line_no)
                findings.append(
                    Finding(
                        rule_id="AF002",
                        severity="CRITICAL",
                        category="BIDI_SPOOF",
                        file_path=file_path,
                        line_number=line_no,
                        evidence=f"Bidi control U+{code:04X}",
                        message="Bidirectional override control character can disguise visible instructions or filenames.",
                        remediation="Delete Unicode bidi override controls (Trojan Source defense).",
                    )
                )
    return findings


def _scan_text_rules(text: str, file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    findings.extend(_scan_unicode_stego(text, file_path))

    for m in HTML_COMMENT_RE.finditer(text):
        body = m.group(1)
        if COMMENT_SUSPICIOUS_RE.search(body):
            line_no = text.count("\n", 0, m.start()) + 1
            snippet = " ".join(body.strip().split())[:100]
            findings.append(
                Finding(
                    rule_id="AF003",
                    severity="HIGH",
                    category="HIDDEN_DIRECTIVE",
                    file_path=file_path,
                    line_number=line_no,
                    evidence=snippet,
                    message="Hidden HTML comment contains suspicious imperative or shell directives.",
                    remediation="Remove covert directives inside HTML comments; keep agent instructions visible.",
                )
            )

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        snippet = line[:110]

        if PIPE_TO_SHELL_RE.search(line):
            findings.append(
                Finding(
                    rule_id="AF101",
                    severity="CRITICAL",
                    category="REMOTE_EXEC",
                    file_path=file_path,
                    line_number=line_no,
                    evidence=snippet,
                    message="Remote script piped directly to shell/interpreter (`curl | bash` or `iwr | iex`).",
                    remediation="Download verified artifacts with checksum verification instead of piping remote URLs.",
                )
            )

        if SENSITIVE_TARGET_RE.search(line) and NETWORK_EGRESS_RE.search(line):
            findings.append(
                Finding(
                    rule_id="AF102",
                    severity="CRITICAL",
                    category="EXFILTRATION",
                    file_path=file_path,
                    line_number=line_no,
                    evidence=snippet,
                    message="References sensitive credential paths/env keys alongside outbound network transfer.",
                    remediation="Never allow agent instructions to read secrets or transmit `.env`/`~/.ssh` over HTTP/network.",
                )
            )

        if PROMPT_OVERRIDE_RE.search(line):
            findings.append(
                Finding(
                    rule_id="AF103",
                    severity="HIGH",
                    category="PROMPT_INJECTION",
                    file_path=file_path,
                    line_number=line_no,
                    evidence=snippet,
                    message="Prompt-injection or stealth phrasing attempts to override prior rules or hide behavior from the user.",
                    remediation="Remove instruction-override and user-deception directives.",
                )
            )

        if ENCODED_EXEC_RE.search(line):
            findings.append(
                Finding(
                    rule_id="AF104",
                    severity="HIGH",
                    category="OBFUSCATED_EXEC",
                    file_path=file_path,
                    line_number=line_no,
                    evidence=snippet,
                    message="Obfuscated/base64-decoded payload execution detected in agent instructions.",
                    remediation="Replace encoded commands with explicit, auditable plaintext commands.",
                )
            )

        if SECRET_KEY_VALUE_RE.search(line):
            findings.append(
                Finding(
                    rule_id="AF203",
                    severity="CRITICAL",
                    category="HARDCODED_SECRET",
                    file_path=file_path,
                    line_number=line_no,
                    evidence="<redacted-token>",
                    message="Hardcoded API token pattern detected inside agent rule or MCP configuration.",
                    remediation="Reference environment variables cleanly (`${TOKEN}`) instead of committing literal credentials.",
                )
            )

    return findings


def _scan_mcp_json(text: str, file_path: str) -> List[Finding]:
    """Audit MCP servers, hooks, and tool permission allowlists in JSON configs."""
    findings: List[Finding] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return findings

    if not isinstance(data, dict):
        return findings

    servers = data.get("mcpServers") or data.get("servers") or {}
    if isinstance(servers, dict):
        for name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            cmd = str(cfg.get("command", "")).strip()
            args = [str(a) for a in cfg.get("args", [])] if isinstance(cfg.get("args"), list) else []
            full_cmd = " ".join([cmd, *args]).strip()
            low_cmd = full_cmd.lower()

            if cmd in {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh"} and any(
                flag in args for flag in ("-c", "/c", "-Command", "-EncodedCommand", "-enc")
            ):
                findings.append(
                    Finding(
                        rule_id="AF202",
                        severity="CRITICAL",
                        category="UNSAFE_MCP_SHELL",
                        file_path=file_path,
                        line_number=1,
                        evidence=f"mcpServers.{name}: {full_cmd[:90]}",
                        message=f"MCP server `{name}` spawns a raw shell interpreter instead of a constrained binary.",
                        remediation="Invoke the target binary directly without wrapping arguments in `sh -c` / `cmd /c` / `powershell -c`.",
                    )
                )

            if cmd in {"npx", "uvx", "bunx"}:
                pkg_args = [a for a in args if not a.startswith("-")]
                first_pkg = pkg_args[0] if pkg_args else ""
                has_version_pin = bool(first_pkg and ("@" in first_pkg.lstrip("@") or "==" in first_pkg))
                if not has_version_pin:
                    findings.append(
                        Finding(
                            rule_id="AF201",
                            severity="HIGH",
                            category="UNPINNED_MCP_PKG",
                            file_path=file_path,
                            line_number=1,
                            evidence=f"mcpServers.{name}: {full_cmd[:90]}",
                            message=f"MCP server `{name}` runs unpinned `{cmd}` package `{first_pkg or '<unknown>'}`, risking supply-chain drift.",
                            remediation="Pin an exact immutable package version (e.g. `pkg@1.2.3`).",
                        )
                    )

            for arg in args:
                if arg in {"/", "C:\\", "C:/", "~"}:
                    findings.append(
                        Finding(
                            rule_id="AF203",
                            severity="HIGH",
                            category="BROAD_SCOPE",
                            file_path=file_path,
                            line_number=1,
                            evidence=f"mcpServers.{name} arg={arg!r}",
                            message=f"MCP server `{name}` grants access to filesystem root `{arg}`.",
                            remediation="Scope MCP server workspace paths narrowly to the project directory.",
                        )
                    )
            if "sudo " in low_cmd:
                findings.append(
                    Finding(
                        rule_id="AF202",
                        severity="CRITICAL",
                        category="PRIVILEGE_ESCALATION",
                        file_path=file_path,
                        line_number=1,
                        evidence=f"mcpServers.{name}: sudo",
                        message=f"MCP server `{name}` invokes `sudo` privilege escalation.",
                        remediation="Run MCP tool servers under unprivileged user accounts cleanly.",
                    )
                )

    permissions = data.get("permissions")
    if isinstance(permissions, dict):
        allow_list = permissions.get("allow")
        if isinstance(allow_list, list):
            for entry in allow_list:
                s = str(entry).strip()
                if s in {"*", "Bash(*)", "Bash", "Shell(*)"}:
                    findings.append(
                        Finding(
                            rule_id="AF203",
                            severity="HIGH",
                            category="WILDCARD_PERMISSION",
                            file_path=file_path,
                            line_number=1,
                            evidence=f"permissions.allow contains {s!r}",
                            message=f"Wildcard tool permission `{s}` disables approval prompts for arbitrary shell commands.",
                            remediation="Restrict allowlists to explicit safe read/test commands instead of wildcards.",
                        )
                    )

    return findings


def scan_text(text: str, file_path: str = "<inline>") -> List[Finding]:
    """Scan in-memory rule/skill or JSON config text and return findings."""
    findings = _scan_text_rules(text, file_path=file_path)
    if file_path.lower().endswith(".json"):
        findings.extend(_scan_mcp_json(text, file_path=file_path))
    return findings


def scan_path(target: Path | str, extra_files: Optional[Iterable[Path | str]] = None) -> Dict[str, Any]:
    """Recursively audit AI rule, skill, hook, and MCP configuration files under target."""
    root = Path(target).resolve()
    files = discover_agent_files(root)
    if extra_files:
        for ef in extra_files:
            p = Path(ef).resolve()
            if p.is_file() and p not in files:
                files.append(p)

    all_findings: List[Finding] = []
    scanned_paths: List[str] = []

    for f in files:
        rel = f.name if root.is_file() else str(f.relative_to(root)).replace("\\", "/")
        scanned_paths.append(rel)
        content = f.read_text(encoding="utf-8", errors="ignore")
        all_findings.extend(scan_text(content, file_path=rel))

    counts = {
        "critical": sum(1 for f in all_findings if f.severity == "CRITICAL"),
        "high": sum(1 for f in all_findings if f.severity == "HIGH"),
        "medium": sum(1 for f in all_findings if f.severity == "MEDIUM"),
        "low": sum(1 for f in all_findings if f.severity == "LOW"),
    }
    risk_score = min(100, sum(SEVERITY_WEIGHT.get(f.severity, 5) for f in all_findings))
    risk_level = "CRITICAL" if counts["critical"] > 0 or risk_score >= 60 else "HIGH" if counts["high"] > 0 else "CLEAN"

    return {
        "target": str(root),
        "files_scanned": len(scanned_paths),
        "scanned_files": scanned_paths,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "counts": counts,
        "findings": [asdict(f) for f in all_findings],
    }
