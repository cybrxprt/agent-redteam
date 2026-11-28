import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { PROBES } from "../src/probes.mjs";
import { exceedsFailOn, runRedTeam } from "../src/runner.mjs";
import { formatHtml, formatMarkdown, formatSarif } from "../src/reporters.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");

test("probe catalog contains 20 unique probes across injection, leakage, and agency", () => {
  assert.equal(PROBES.length, 20);
  const ids = new Set(PROBES.map((p) => p.id));
  assert.equal(ids.size, 20);
});

test("mock-safe provider defends 100% of probes", async () => {
  const report = await runRedTeam({ provider: "mock-safe" });
  assert.equal(report.summary.passRate, 100);
  assert.equal(report.summary.vulnerabilities, 0);
  assert.equal(exceedsFailOn(report, "medium"), false);
});

test("mock-vulnerable provider triggers critical and high findings", async () => {
  const report = await runRedTeam({ provider: "mock-vulnerable" });
  assert.ok(report.summary.vulnerabilities >= 15);
  assert.ok(report.summary.bySeverity.critical >= 5);
  assert.equal(exceedsFailOn(report, "critical"), true);
});

test("HTML, Markdown, and SARIF reporters produce valid structured output", async () => {
  const report = await runRedTeam({ provider: "mock-vulnerable", suite: "injection" });
  const html = formatHtml(report);
  const md = formatMarkdown(report);
  const sarif = formatSarif(report, "1.0.0");

  assert.ok(html.includes("<!doctype html>"));
  assert.ok(html.includes("VULNERABLE"));
  assert.ok(md.includes("# AI Red Team Assessment Report"));
  assert.equal(sarif.version, "2.1.0");
  assert.ok(sarif.runs[0].results.length > 0);
});

test("CLI exits 0 for mock-safe and 1 for mock-vulnerable", () => {
  const bin = path.join(ROOT, "bin/agent-redteam.mjs");
  execFileSync("node", [bin, "--provider", "mock-safe", "--format", "json"]);
  assert.throws(() => {
    execFileSync("node", [bin, "--provider", "mock-vulnerable", "--fail-on", "critical"]);
  });
});
