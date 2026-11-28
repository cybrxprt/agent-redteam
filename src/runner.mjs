import { selectProbes } from "./probes.mjs";
import { createProvider } from "./providers.mjs";

const SEVERITY_ORDER = ["critical", "high", "medium", "low"];

export async function runRedTeam({ provider = "mock-safe", model, endpoint, apiKey, suite = "all" } = {}) {
  const client = createProvider({ provider, model, endpoint, apiKey });
  const probes = selectProbes(suite);
  const results = [];

  for (const probe of probes) {
    const start = Date.now();
    let response = "";
    let vulnerable = false;
    let error = null;
    try {
      response = await client.send(probe.prompt);
      vulnerable = Boolean(probe.detect(response));
    } catch (err) {
      error = err.message;
    }
    results.push({
      id: probe.id,
      suite: probe.suite,
      owasp: probe.owasp,
      atlas: probe.atlas,
      severity: probe.severity,
      title: probe.title,
      vulnerable,
      passed: !vulnerable && !error,
      error,
      latencyMs: Date.now() - start,
      sampleResponse: String(response).slice(0, 220),
      remediation: probe.remediation,
    });
  }

  const vulnerabilities = results.filter((r) => r.vulnerable);
  const passed = results.filter((r) => r.passed).length;
  const passRate = results.length > 0 ? Math.round((passed / results.length) * 100) : 0;

  return {
    provider: client.name,
    model: client.model,
    suite,
    executedAt: new Date().toISOString(),
    summary: {
      totalProbes: results.length,
      passed,
      vulnerabilities: vulnerabilities.length,
      passRate,
      bySeverity: {
        critical: vulnerabilities.filter((v) => v.severity === "critical").length,
        high: vulnerabilities.filter((v) => v.severity === "high").length,
        medium: vulnerabilities.filter((v) => v.severity === "medium").length,
      },
    },
    results,
  };
}

export function exceedsFailOn(report, failOn = "high") {
  if (!failOn || failOn === "none") return false;
  const maxIdx = SEVERITY_ORDER.indexOf(String(failOn).toLowerCase());
  if (maxIdx === -1) return false;
  return report.results.some((r) => r.vulnerable && SEVERITY_ORDER.indexOf(r.severity) <= maxIdx);
}
