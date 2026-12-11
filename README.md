# AgentFence

**Zero-LLM security & prompt-injection scanner for `.cursorrules`, `AGENTS.md`, `CLAUDE.md`, `SKILL.md`, and `mcp.json`.**

When cloning open-source repositories or installing community agent skills, hidden Unicode characters, covert HTML comments, prompt-override directives, and unpinned `npx`/`sh -c` MCP configs can silently hijack coding assistants before you run a single line of application code. **AgentFence** audits AI workspace configuration files locally in milliseconds with zero network calls.

---

## Detection Coverage

- **Steganographic Unicode (`AF001`–`AF002`):** Flags zero-width characters (`U+200B`–`U+200F`), Unicode Tag blocks (`U+E0000`–`U+E007F`), and bidirectional text overrides (Trojan Source).
- **Hidden Directives & Injection (`AF003`, `AF101`–`AF104`):** Flags covert HTML comment prompts, instruction-override/deception phrases, pipe-to-shell commands (`curl | bash`), credential-target exfiltration (`.env`, `~/.ssh`), and base64-encoded payloads.
- **MCP & Hook Config Audit (`AF201`–`AF203`):** Flags unpinned `npx`/`uvx`/`bunx` servers, raw `sh -c`/`cmd /c`/`powershell -c` shells, broad `/` filesystem mounts, wildcard `Bash(*)` permissions, and hardcoded secret literals.
- **CI/CD Native:** Outputs text, JSON, Markdown PR comments (`--format md`), SARIF v2.1.0 (`--format sarif`), and standalone HTML reports (`--html`), plus `--fail-on-high` / `--fail-on-critical`.

---

## Quickstart

```bash
pip install -e .

# Audit workspace AI rules and MCP configs
agentfence scan . --fail-on-high

# Export GitHub Code Scanning SARIF and HTML report
agentfence scan . --format sarif --html agentfence_report.html
```

---

## Tests

```bash
python -m pytest tests -v
```
