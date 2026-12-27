#!/usr/bin/env node
import fs from "node:fs";
import process from "node:process";
import { auditGithubWorkflow, auditMcpConfig, auditToolMetadata, auditToolResponse, computeScore, toSarif } from "../src/scanner.mjs";

const SEV_RANK = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

function usage() {
  console.error(
    "Usage: mcp-guard <scan-config|scan-tools|scan-response|scan-workflow> <file> [--format text|json|sarif] [--fail-on low|medium|high|critical]"
  );
  process.exit(2);
}

const args = process.argv.slice(2);
if (args.length < 2) usage();

const [cmd, filePath, ...rest] = args;
let format = "text";
let failOn = null;

for (let i = 0; i < rest.length; i++) {
  if (rest[i] === "--format" && rest[i + 1]) {
    format = rest[++i].toLowerCase();
  } else if (rest[i] === "--fail-on" && rest[i + 1]) {
    failOn = rest[++i].toUpperCase();
  }
}

const raw = fs.readFileSync(filePath, "utf8");
let findings = [];
if (cmd === "scan-config") {
  findings = auditMcpConfig(JSON.parse(raw));
} else if (cmd === "scan-tools") {
  findings = auditToolMetadata(JSON.parse(raw));
} else if (cmd === "scan-response") {
  findings = auditToolResponse(raw);
} else if (cmd === "scan-workflow") {
  findings = auditGithubWorkflow(raw);
} else {
  usage();
}

const scoreObj = computeScore(findings);

if (format === "sarif") {
  console.log(JSON.stringify(toSarif(findings, filePath), null, 2));
} else if (format === "json") {
  console.log(JSON.stringify({ target: filePath, ...scoreObj, findings }, null, 2));
} else {
  console.log(`mcp-guard audit: ${filePath}`);
  console.log(`Score: ${scoreObj.score}/100 (Grade ${scoreObj.grade}) | Findings: ${findings.length}`);
  for (const f of findings) {
    console.log(`  [${f.severity}] ${f.ruleId} @ ${f.location}: ${f.message}`);
  }
}

if (failOn && SEV_RANK[failOn]) {
  const minRank = SEV_RANK[failOn];
  if (findings.some((f) => (SEV_RANK[f.severity] || 0) >= minRank)) {
    process.exit(1);
  }
}
