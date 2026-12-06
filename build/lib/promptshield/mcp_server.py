"""MCP server for PromptShield — prompt injection & PII detection tool."""
from mcp.server.fastmcp import FastMCP
from . import PromptShield

mcp = FastMCP("promptshield")
_shield = PromptShield()


@mcp.tool()
def scan_prompt(text: str) -> dict:
    """Scan a prompt for injection attacks and PII."""
    return _shield.scan(text)


@mcp.tool()
def is_safe(text: str) -> bool:
    """Quick check: is this prompt safe to pass to an LLM?"""
    return _shield.is_safe(text)


@mcp.tool()
def redact_pii(text: str) -> str:
    """Redact PII from text before passing to an LLM."""
    return _shield.redact_pii(text)


if __name__ == "__main__":
    mcp.run(transport="stdio")
