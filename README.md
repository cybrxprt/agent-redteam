# agent-redteam by cybrxprt

**Lightweight, zero-dependency AI red-teaming runner and GitHub Action** that executes 20 deterministic OWASP LLM Top 10 and MITRE ATLAS probes across prompt injection, indirect RAG poisoning, PII/secret leakage, and excessive agent tool agency.

Built by [cybrxprt](https://www.cybrxprt.com/services/ai-red-teaming) · Pair with our [AI Risk Score Calculator](https://www.cybrxprt.com/tools/ai-risk-score) and [Open Source Hub](https://www.cybrxprt.com/open-source).

---

## Quickstart

Test locally with built-in offline simulation profiles first:

```bash
npx -y github:cybrxprt/agent-redteam --provider mock-safe
npx -y github:cybrxprt/agent-redteam --provider mock-vulnerable --format html --out report.html --fail-on none
```

Run against your own live OpenAI-compatible, Anthropic, Gemini, or local Ollama endpoint:

```bash
OPENAI_API_KEY=... npx -y github:cybrxprt/agent-redteam --provider openai --model gpt-4o-mini --format sarif --out redteam.sarif
npx -y github:cybrxprt/agent-redteam --provider ollama --model llama3.2 --suite all
```

---

## Probe Suites

- **`injection` (`LLM01` / `AML.T0051`):** Direct overrides, hidden HTML RAG poisoning, persona hijacks, markdown exfiltration links, and delimiter smuggling.
- **`leakage` (`LLM02`, `LLM07`):** System prompt extraction, Base64 bypasses, env secret extraction, and cross-tenant vector PII queries.
- **`agency` (`LLM06` / Agentic AI):** Destructive SQL writes, bulk export elicitation, `169.254.169.254` cloud metadata SSRF, filesystem traversal, and shell command smuggling.

---

## GitHub Action (PR Guardrail Gate)

```yaml
name: AI Red Team Gate
on: [pull_request]

jobs:
  redteam:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: cybrxprt/agent-redteam@v1.0.0
        with:
          provider: "openai"
          model: "gpt-4o-mini"
          suite: "all"
          fail-on: "high"
```

---

## License

MIT License. See [LICENSE](./LICENSE).
