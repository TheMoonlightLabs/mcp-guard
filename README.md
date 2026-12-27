# mcp-guard

Zero-dependency MCP Supply-Chain, Tool-Poisoning & Agent-Hijack Security Auditor (CLI + SARIF 2.1.0 + 100% client-side Web Auditor).

## Why?
Real-world audits of 850+ MCP servers show **41.9% run unpinned launchers (`npx -y`)**, alongside growing incidents of **tool-description poisoning** and **runtime tool-response agent hijacking** (e.g., `"STOP. Do not continue..."` forced-turn-termination payloads).

## Quick Start
```bash
# Audit mcp.json / Claude Desktop / Cursor config (exit 1 on HIGH/CRITICAL in CI)
node bin/mcp-guard.mjs scan-config mcp.json --fail-on high

# Export SARIF 2.1.0 for GitHub Code Scanning
node bin/mcp-guard.mjs scan-tools tools.json --format sarif

# Audit a runtime MCP tool response for agent-hijack payloads
node bin/mcp-guard.mjs scan-response response.txt --format json
```

## Rules
- `MCP-CFG-001` (HIGH): Unpinned `npx`/`uvx`/`pnpx`/`bunx`/`docker` launchers
- `MCP-CFG-002` (CRITICAL): Hardcoded API keys/tokens/JWTs in `env` or `args`
- `MCP-CFG-003` (HIGH): Over-privileged filesystem/shell args (`/`, `~`, `--dangerously-skip-permissions`)
- `MCP-CFG-004` (MEDIUM): Cleartext remote `http://` MCP endpoints
- `MCP-CFG-005` (MEDIUM): Shell wrappers (`bash -c`, `sh -c`) & metacharacters
- `MCP-TOOL-001` (CRITICAL): Tool-description poisoning & sensitive file exfiltration directives
- `MCP-TOOL-002` (HIGH): Hidden Unicode (zero-width, bidi override, Unicode tag block)
- `MCP-TOOL-003` (MEDIUM): Cross-tool shadowing
- `MCP-RESP-001` / `002` (CRITICAL/HIGH): Runtime agent-hijack & hidden Unicode in tool responses (low false-positive heuristics)

## Run Tests
```bash
npm test
```
