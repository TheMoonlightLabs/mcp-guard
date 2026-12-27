# mcp-guard — MCP Supply-Chain & Tool-Poisoning Security Auditor Skill

## Purpose
Pre-flight audit MCP server configurations (`mcp.json`, Claude Desktop, Cursor), `tools/list` metadata, and runtime tool responses for supply-chain risks, hardcoded secrets, tool-description poisoning, hidden Unicode, and agent-hijack payloads.

## Quick Commands
```bash
git clone --depth 1 https://github.com/TheMoonlightLabs/mcp-guard.git
cd mcp-guard

# Audit mcp.json (exits 1 on HIGH/CRITICAL)
node bin/mcp-guard.mjs scan-config /path/to/mcp.json --fail-on high

# Export SARIF 2.1.0 for GitHub Code Scanning
node bin/mcp-guard.mjs scan-tools /path/to/tools.json --format sarif

# Audit untrusted runtime MCP tool output
node bin/mcp-guard.mjs scan-response /path/to/output.txt --format json
```

## Browser UI (Zero-Upload)
Paste configs or tool outputs directly at `https://themoonlightlabs.github.io/mcp-guard/` (100% client-side ESM).

## Rules Covered
- `MCP-CFG-001` (HIGH): Unpinned `npx`/`uvx`/`pnpx`/`bunx`/`docker` launchers
- `MCP-CFG-002` (CRITICAL): Hardcoded API keys, PATs, AWS keys, JWTs in `env`/`args`
- `MCP-CFG-003` (HIGH): Over-privileged paths/flags (`/`, `~`, `--dangerously-skip-permissions`)
- `MCP-CFG-004` (MEDIUM): Cleartext remote `http://` MCP endpoints
- `MCP-CFG-005` (MEDIUM): Shell wrappers (`bash -c`, `sh -c`) & metacharacters
- `MCP-TOOL-001..003`: Tool-description poisoning, hidden Unicode/bidi/tag chars, cross-tool shadowing
- `MCP-RESP-001..002`: Runtime `"STOP. Do not continue"` agent-hijack & hidden Unicode detection
