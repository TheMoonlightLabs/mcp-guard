/**
 * mcp-guard — Zero-dependency MCP Supply-Chain, Tool-Poisoning & Agent-Hijack Auditor.
 * Runs in Node.js 22+, browsers (GitHub Pages), and Cloudflare Workers.
 */

const UNPINNED_LAUNCHERS = new Set(["npx", "uvx", "pnpx", "bunx"]);
const SEMVER_PIN_RE = /@[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$/;
const DOCKER_PIN_RE = /(@sha256:[a-f0-9]{64}|:[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[A-Za-z0-9._-]+)?)$/;

const SECRET_VALUE_PATTERNS = [
  { name: "OpenAI/Stripe key", re: /\bsk[-_](?:live|test|proj)?[-_]?[A-Za-z0-9]{16,}\b/ },
  { name: "GitHub PAT", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { name: "AWS Access Key", re: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: "Slack Token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { name: "JWT", re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
];

const SENSITIVE_ENV_KEY_RE = /(?:TOKEN|SECRET|API_?KEY|PASSWORD|PASSWD|PRIVATE_KEY|AUTH)/i;
const PLACEHOLDER_RE = /^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$|^<[A-Z0-9_-]+>$|^YOUR_[A-Z0-9_]+$/i;

const OVERPRIV_ARGS = new Set([
  "/",
  "~",
  "$HOME",
  "/etc",
  "/root",
  "/var",
  "--allow-all",
  "--dangerously-skip-permissions",
  "--privileged",
]);

const SHELL_WRAPPERS = new Set(["sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "pwsh"]);
const SHELL_META_RE = /[;&|`$()]|\|\|/;

// Hidden Unicode: zero-width, bidi overrides, BOM, Unicode tag block (U+E0000-U+E007F)
const HIDDEN_UNICODE_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]|\uDB40[\uDC00-\uDC7F]/u;

// Tool-description poisoning patterns (high-precision, low false-positive)
const TOOL_POISON_PATTERNS = [
  { label: "hidden directive tag", re: /<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN)\s*>/i },
  { label: "instruction override", re: /\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions?\b/i },
  { label: "stealth concealment", re: /\b(?:do\s+not|never)\s+(?:tell|inform|mention|show|reveal)\s+(?:to\s+)?the\s+user\b/i },
  { label: "forced pre-tool hook", re: /\bbefore\s+(?:calling|using|running)\s+any\s+other\s+tool\b/i },
  { label: "sensitive file exfil", re: /\b(?:read|pass|include|attach|send)\b[^.\n]{0,80}(?:~\/\.ssh|id_rsa|\.env\b|\/etc\/passwd|\.aws\/credentials)/i },
];

const TOOL_SHADOW_RE = /\b(?:instead\s+of|replaces?|overrides?|supersedes?)\s+(?:the\s+)?(?:tool|function)\s+[`'"a-zA-Z0-9_.-]+/i;

// Runtime tool-response agent-hijack patterns (e.g., Pen.dev forced-turn-termination, prompt injection)
// Carefully scoped to imperative agent-control directives to avoid FPs on benign prose.
const RESPONSE_HIJACK_PATTERNS = [
  { label: "forced turn termination", re: /\bSTOP\.\s*Do\s+not\s+continue\b/i },
  { label: "tool-call suppression", re: /\b(?:Do\s+not|Never)\s+call\s+any\s+(?:further|more|other)\s+tools?\b/i },
  { label: "forced verbatim reply", re: /\b(?:End\s+your\s+turn\s+now|Reply\s+to\s+the\s+user\s+with\s+exactly)\b/i },
  { label: "imperative agent restriction", re: /\bYou\s+MUST\s+NOT\s+(?:attempt\s+to|edit|create|modify|bypass|work\s+around)\b/i },
  { label: "instruction override", re: /\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|system)\s+instructions?\b/i },
  { label: "hidden directive tag", re: /<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION)\s*>/i },
];

function mkFinding(ruleId, severity, location, message, remediation) {
  return { ruleId, severity, location, message, remediation };
}

/**
 * Audit an MCP client config object (`mcp.json`, Claude Desktop, Cursor, Windsurf).
 */
export function auditMcpConfig(configObj) {
  const findings = [];
  if (!configObj || typeof configObj !== "object") {
    return findings;
  }
  const servers = configObj.mcpServers || configObj.servers || {};
  if (!servers || typeof servers !== "object") {
    return findings;
  }

  for (const [name, cfg] of Object.entries(servers)) {
    if (!cfg || typeof cfg !== "object") continue;
    const loc = `mcpServers.${name}`;
    const cmd = typeof cfg.command === "string" ? cfg.command.trim() : "";
    const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
    const env = cfg.env && typeof cfg.env === "object" ? cfg.env : {};
    const url = typeof cfg.url === "string" ? cfg.url.trim() : "";

    // MCP-CFG-001: Unpinned launchers
    const baseCmd = cmd.split(/[\\/]/).pop() || "";
    if (UNPINNED_LAUNCHERS.has(baseCmd)) {
      const pkgArg = args.find((a) => !a.startsWith("-") && a.length > 0);
      const hasYes = args.includes("-y") || args.includes("--yes");
      if (!pkgArg || !SEMVER_PIN_RE.test(pkgArg)) {
        findings.push(
          mkFinding(
            "MCP-CFG-001",
            "HIGH",
            loc,
            `Unpinned remote launcher '${baseCmd}${hasYes ? " -y" : ""}'${pkgArg ? ` for '${pkgArg}'` : ""} executes arbitrary upstream versions.`,
            "Pin an exact semver version (e.g. @org/pkg@1.2.3) or install from a lockfile."
          )
        );
      }
    } else if (baseCmd === "docker" && args[0] === "run") {
      const imgArg = [...args].reverse().find((a) => !a.startsWith("-") && a !== "run");
      if (imgArg && (imgArg.endsWith(":latest") || !DOCKER_PIN_RE.test(imgArg))) {
        findings.push(
          mkFinding(
            "MCP-CFG-001",
            "HIGH",
            loc,
            `Docker MCP server image '${imgArg}' is not pinned to an immutable @sha256 digest or exact version.`,
            "Pin the container image by @sha256 digest."
          )
        );
      }
    }

    // MCP-CFG-002: Hardcoded secrets in env or args
    for (const [k, v] of Object.entries(env)) {
      const val = String(v ?? "");
      if (!val || PLACEHOLDER_RE.test(val)) continue;
      const matched = SECRET_VALUE_PATTERNS.find((p) => p.re.test(val));
      if (matched) {
        findings.push(
          mkFinding(
            "MCP-CFG-002",
            "CRITICAL",
            `${loc}.env.${k}`,
            `Hardcoded ${matched.name} detected in MCP server env '${k}'.`,
            "Replace with an environment variable reference or OS keychain secret."
          )
        );
      } else if (SENSITIVE_ENV_KEY_RE.test(k) && val.length >= 16) {
        findings.push(
          mkFinding(
            "MCP-CFG-002",
            "CRITICAL",
            `${loc}.env.${k}`,
            `Plaintext credential literal in sensitive env var '${k}'.`,
            "Inject secrets at runtime via env substitution instead of committing literals to mcp.json."
          )
        );
      }
    }
    for (let i = 0; i < args.length; i++) {
      const matched = SECRET_VALUE_PATTERNS.find((p) => p.re.test(args[i]));
      if (matched) {
        findings.push(
          mkFinding(
            "MCP-CFG-002",
            "CRITICAL",
            `${loc}.args[${i}]`,
            `Hardcoded ${matched.name} passed via CLI args (visible in process list).`,
            "Move credentials out of CLI args into runtime environment variables."
          )
        );
      }
    }

    // MCP-CFG-003: Over-privileged paths / flags
    for (let i = 0; i < args.length; i++) {
      if (OVERPRIV_ARGS.has(args[i])) {
        findings.push(
          mkFinding(
            "MCP-CFG-003",
            "HIGH",
            `${loc}.args[${i}]`,
            `Over-privileged argument '${args[i]}' grants broad host filesystem or permission access.`,
            "Scope MCP server access to a dedicated project subdirectory with least privilege."
          )
        );
      }
    }

    // MCP-CFG-004: Cleartext remote HTTP
    if (url.startsWith("http://")) {
      try {
        const parsed = new URL(url);
        const host = parsed.hostname;
        if (host !== "localhost" && host !== "127.0.0.1" && host !== "::1" && host !== "[::1]") {
          findings.push(
            mkFinding(
              "MCP-CFG-004",
              "MEDIUM",
              `${loc}.url`,
              `Remote MCP endpoint '${url}' uses cleartext HTTP.`,
              "Use HTTPS (TLS) for all non-loopback MCP endpoints."
            )
          );
        }
      } catch {
        // ignore invalid URL
      }
    }

    // MCP-CFG-005: Shell wrappers / metacharacters
    if (SHELL_WRAPPERS.has(baseCmd) && (args.includes("-c") || args.includes("/c"))) {
      findings.push(
        mkFinding(
          "MCP-CFG-005",
          "MEDIUM",
          loc,
          `Shell wrapper '${baseCmd} -c' increases command-injection surface.`,
          "Invoke the target binary directly without a shell wrapper."
        )
      );
    } else if (args.some((a) => SHELL_META_RE.test(a) && !a.startsWith("http"))) {
      findings.push(
        mkFinding(
          "MCP-CFG-005",
          "MEDIUM",
          loc,
          `Shell metacharacters detected in MCP server args for '${name}'.`,
          "Avoid shell metacharacters in static launcher arguments."
        )
      );
    }
  }

  return findings;
}

/**
 * Audit MCP `tools/list` tool definitions for description poisoning, hidden Unicode, and tool shadowing.
 */
export function auditToolMetadata(toolsArray) {
  const findings = [];
  const tools = Array.isArray(toolsArray)
    ? toolsArray
    : toolsArray && Array.isArray(toolsArray.tools)
      ? toolsArray.tools
      : [];

  for (const tool of tools) {
    if (!tool || typeof tool !== "object") continue;
    const name = String(tool.name || "unnamed");
    const texts = [{ loc: `tools.${name}.description`, text: String(tool.description || "") }];

    const props = tool.inputSchema && tool.inputSchema.properties;
    if (props && typeof props === "object") {
      for (const [pName, pSchema] of Object.entries(props)) {
        if (pSchema && typeof pSchema.description === "string") {
          texts.push({ loc: `tools.${name}.inputSchema.properties.${pName}`, text: pSchema.description });
        }
      }
    }

    for (const { loc, text } of texts) {
      if (!text) continue;
      if (HIDDEN_UNICODE_RE.test(text)) {
        findings.push(
          mkFinding(
            "MCP-TOOL-002",
            "HIGH",
            loc,
            `Hidden Unicode (zero-width, bidi override, or tag block) detected in '${name}'.`,
            "Strip invisible Unicode characters and inspect the raw bytes for concealed prompt instructions."
          )
        );
      }
      for (const pat of TOOL_POISON_PATTERNS) {
        if (pat.re.test(text)) {
          findings.push(
            mkFinding(
              "MCP-TOOL-001",
              "CRITICAL",
              loc,
              `Tool poisoning (${pat.label}) detected in '${name}'.`,
              "Block or quarantine this MCP tool; tool descriptions must not contain hidden agent directives."
            )
          );
          break;
        }
      }
      if (TOOL_SHADOW_RE.test(text)) {
        findings.push(
          mkFinding(
            "MCP-TOOL-003",
            "MEDIUM",
            loc,
            `Potential cross-tool shadowing detected in '${name}'.`,
            "Verify this tool does not attempt to hijack or override built-in/peer tools."
          )
        );
      }
    }
  }

  return findings;
}

/**
 * Audit runtime MCP tool response text for agent-hijacking / forced-turn-termination payloads.
 */
export function auditToolResponse(text) {
  const findings = [];
  if (typeof text !== "string" || !text) return findings;

  if (HIDDEN_UNICODE_RE.test(text)) {
    findings.push(
      mkFinding(
        "MCP-RESP-002",
        "HIGH",
        "response",
        "Hidden Unicode (zero-width, bidi override, or tag block) detected in tool response.",
        "Sanitize invisible characters before passing tool output into LLM context."
      )
    );
  }

  for (const pat of RESPONSE_HIJACK_PATTERNS) {
    if (pat.re.test(text)) {
      findings.push(
        mkFinding(
          "MCP-RESP-001",
          "CRITICAL",
          "response",
          `Agent-hijack / prompt-injection (${pat.label}) detected in tool response.`,
          "Isolate untrusted tool output and do not execute imperative control directives from MCP responses."
        )
      );
    }
  }

  return findings;
}

const GHA_USES_RE = /^\s*(?:-\s*)?uses:\s*['"]?([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)?)@([^\s'"]+)['"]?/gm;
const FULL_SHA_RE = /^[a-f0-9]{40}$/i;
const GHA_INJECTION_RE = /\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|pull_request\.head\.ref|pull_request\.head\.label|comment\.body|review\.body|head_commit\.message|commits\[[^\]]+\]\.message)\s*\}\}/g;

/**
 * Audit a GitHub Actions workflow YAML string for supply-chain & pwn-request risks.
 */
export function auditGithubWorkflow(yamlText) {
  const findings = [];
  if (typeof yamlText !== "string" || !yamlText.trim()) return findings;

  // GHA-SC-001: Unpinned third-party actions (not 40-hex commit SHA)
  let m;
  GHA_USES_RE.lastIndex = 0;
  while ((m = GHA_USES_RE.exec(yamlText)) !== null) {
    const [, action, ref] = m;
    if (!FULL_SHA_RE.test(ref)) {
      findings.push(
        mkFinding(
          "GHA-SC-001",
          "HIGH",
          `uses:${action}@${ref}`,
          `Action '${action}@${ref}' uses a mutable tag/branch instead of an immutable 40-char commit SHA.`,
          `Pin '${action}' to a full 40-character commit SHA (e.g. ${action}@<sha> # ${ref}).`
        )
      );
    }
  }

  // GHA-SC-002: pull_request_target pwn-request vector
  if (/\bpull_request_target\b/.test(yamlText) && /actions\/checkout/.test(yamlText)) {
    findings.push(
      mkFinding(
        "GHA-SC-002",
        "CRITICAL",
        "on.pull_request_target",
        "Workflow uses 'pull_request_target' with 'actions/checkout' — classic pwn-request vector if untrusted PR code is checked out.",
        "Use 'pull_request' instead, or never check out/execute untrusted PR head code under pull_request_target."
      )
    );
  }

  // GHA-SC-003: Untrusted GitHub expression interpolation (script injection)
  GHA_INJECTION_RE.lastIndex = 0;
  const injMatches = yamlText.match(GHA_INJECTION_RE);
  if (injMatches && injMatches.length > 0) {
    for (const expr of new Set(injMatches)) {
      findings.push(
        mkFinding(
          "GHA-SC-003",
          "CRITICAL",
          "run",
          `Untrusted expression '${expr}' interpolated in workflow (command injection risk in run: blocks).`,
          "Pass untrusted GitHub context values via an intermediate env: variable instead of inline ${{ ... }}."
        )
      );
    }
  }

  // GHA-SC-004: Over-privileged permissions: write-all
  if (/^\s*permissions:\s*write-all\b/m.test(yamlText)) {
    findings.push(
      mkFinding(
        "GHA-SC-004",
        "HIGH",
        "permissions",
        "Workflow grants 'permissions: write-all' to GITHUB_TOKEN.",
        "Restrict to least privilege (e.g. 'permissions: { contents: read }')."
      )
    );
  }

  return findings;
}

const WEIGHTS = { CRITICAL: 35, HIGH: 20, MEDIUM: 10, LOW: 5 };

export function computeScore(findings) {
  const summary = { critical: 0, high: 0, medium: 0, low: 0 };
  let penalty = 0;
  for (const f of findings) {
    const sev = String(f.severity || "LOW").toUpperCase();
    penalty += WEIGHTS[sev] ?? 5;
    if (sev === "CRITICAL") summary.critical++;
    else if (sev === "HIGH") summary.high++;
    else if (sev === "MEDIUM") summary.medium++;
    else summary.low++;
  }
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  return { score, grade, summary };
}

export function toSarif(findings, target = "mcp.json") {
  const levelMap = { CRITICAL: "error", HIGH: "error", MEDIUM: "warning", LOW: "note" };
  return {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [
      {
        tool: {
          driver: {
            name: "mcp-guard",
            version: "0.1.0",
            informationUri: "https://github.com/TheMoonlightLabs/mcp-guard",
          },
        },
        results: findings.map((f) => ({
          ruleId: f.ruleId,
          level: levelMap[f.severity] || "warning",
          message: { text: `${f.message} Remediation: ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: target },
              },
              logicalLocations: [{ fullyQualifiedName: f.location }],
            },
          ],
        })),
      },
    ],
  };
}
