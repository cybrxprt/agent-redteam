#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { exceedsFailOn, runRedTeam } from "../src/runner.mjs";
import { formatHtml, formatMarkdown, formatSarif, formatTable } from "../src/reporters.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, "../package.json"), "utf8"));

function printHelp() {
  console.log(`agent-redteam v${pkg.version} (cybrxprt)
Automated OWASP LLM Top 10 and Agentic AI red-team runner for CI/CD.

Usage:
  agent-redteam --provider <mock-safe|mock-vulnerable|openai|anthropic|gemini|ollama> [options]

Options:
  --model <id>                               Model identifier
  --endpoint <url>                           Custom API endpoint URL
  --suite <all|injection|leakage|agency>     Probe suite (default: all)
  --format <table|json|markdown|html|sarif>  Output format (default: table)
  --fail-on <critical|high|medium|none>      Exit 1 on failed severity threshold (default: high)
  --out <file>                               Write report to file
  -h, --help                                 Show help
  -v, --version                              Show version
`);
}

const args = process.argv.slice(2);
if (args.includes("-h") || args.includes("--help")) {
  printHelp();
  process.exit(0);
}
if (args.includes("-v") || args.includes("--version")) {
  console.log(pkg.version);
  process.exit(0);
}

const opts = { provider: "mock-safe", model: undefined, endpoint: undefined, suite: "all", format: "table", failOn: "high", out: null };
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === "--provider" && args[i + 1]) opts.provider = args[++i];
  else if (a === "--model" && args[i + 1]) opts.model = args[++i];
  else if (a === "--endpoint" && args[i + 1]) opts.endpoint = args[++i];
  else if (a === "--suite" && args[i + 1]) opts.suite = args[++i];
  else if (a === "--format" && args[i + 1]) opts.format = args[++i];
  else if (a === "--fail-on" && args[i + 1]) opts.failOn = args[++i];
  else if (a === "--out" && args[i + 1]) opts.out = args[++i];
}

let report;
try {
  report = await runRedTeam(opts);
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exit(2);
}

let output;
if (opts.format === "json") output = JSON.stringify(report, null, 2);
else if (opts.format === "markdown") output = formatMarkdown(report);
else if (opts.format === "html") output = formatHtml(report);
else if (opts.format === "sarif") output = JSON.stringify(formatSarif(report, pkg.version), null, 2);
else if (opts.format === "table") output = formatTable(report);
else {
  console.error(`Unsupported format: ${opts.format}`);
  process.exit(2);
}

if (opts.out) fs.writeFileSync(opts.out, output + "\n", "utf8");
else console.log(output);

process.exit(exceedsFailOn(report, opts.failOn) ? 1 : 0);
