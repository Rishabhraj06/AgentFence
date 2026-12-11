"""AgentFence: Zero-LLM security & prompt-injection scanner for AI coding configs."""

__version__ = "0.1.0"
__author__ = "Rishabh Raj"

from agentfence.scanner import Finding, discover_agent_files, scan_path, scan_text

__all__ = [
    "__version__",
    "Finding",
    "discover_agent_files",
    "scan_path",
    "scan_text",
]
