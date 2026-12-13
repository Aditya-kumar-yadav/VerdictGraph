# VerdictGraph

**Build with Context. Ship with Confidence.**  
A pure Node.js **Atlassian Forge** compliance, claims, and policy contradiction debugger built for **Codegeist 2026** (Specialized Industries + `rovo:agent` + `rovo:mcp` + Teamwork Graph).

---

## Core Capabilities

- **Native Jira & Confluence Auto-Ingestion (`forge_src/index.js`):**
  - **Auto-Reads Active Jira Issues:** Extracts `summary`, ADF `description`, `status`, `labels`, `attachment` names, and live `assignee` avatars (`api.asUser().requestJira`).
  - **Auto-Ingests Live Confluence Policies:** Compiles rules directly from Confluence pages in the user's space (`GET /wiki/api/v2/pages?body-format=storage` via `api.asUser().requestConfluence`).
  - **1-Click Jira Write-Back:** Posts formatted **Atlassian Document Format (ADF)** compliance comments (`postVerdictToJira`) and creates assigned remediation sub-tasks (`createRemediationSubtask`) for the resolved **Teamwork Graph** owner.
- **Zero-Dependency Deterministic Core (`forge_src/core/graph_evaluator.mjs`, `document_parser.mjs`):**
  - Resolves `OVERRIDES`, `REQUIRES`, `UNLESS`, `EXEMPTS`, and `CONFLICTS_WITH` across policies, computes minimal safeguard hitting-sets (`solveMinimalSafeguardSet`), detects circular override deadlocks, and runs **fail-closed citation verification** (`verifyCitationsFailClosed`).
- **Rovo Agent, Skill & Atlassian MCP (`manifest.yml`, `skills/verdict-auditor/SKILL.md`, `mcp/verdictgraph_mcp_config.json`):**
  - Exposes `evaluate-claim`, `trace-overrides`, `check-teamwork-owners`, `export-audit-memo`, `audit-policy-conflicts`, `post-verdict-comment`, and `create-remediation-subtask`.
- **All-White CSP-Compliant Custom UI (`web/`):**
  - Pure `#FFFFFF` dotted-canvas 4-column node graph with zero external CDN fonts, What-If guard toggles paired with Teamwork Graph owners, `⌘K` Solver, BYO Gemini 2.5 Flash Vision OCR (`generativelanguage.googleapis.com`) with zero-key fallback, 1-click **Seed Demo**, and Markdown Audit Memo export.

---

## Quick Start & Tests

```bash
# Install Forge dependencies
npm install

# Run offline Forge core unit tests (5/5)
npm test

# Start pure Node.js local preview (http://127.0.0.1:8000/)
npm run dev
```

### Deploy to Atlassian Cloud

```bash
forge login
forge register
forge deploy -e production
forge install
```

Enable sharing under **Distribution → Sharing** in the Atlassian Developer Console to generate the Forge Install App link for Devpost.

---

## License

Licensed under [MIT](LICENSE).
