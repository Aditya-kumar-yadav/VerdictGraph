# VerdictGraph

**Build with Context. Ship with Confidence.**  
A deterministic, multi-hop **Atlassian Forge** compliance, claims, and policy contradiction debugger built for **Codegeist 2026**—unifying native **Jira**, **Confluence**, **Teamwork Graph**, **Rovo Agent + Skill**, and **Atlassian MCP (`rovo:mcp`)** in a zero-dependency Node.js rule engine and an all-white interactive graph canvas.

---

## Why VerdictGraph Wins Over Flat Vector RAG

Enterprise claims and security policies fail on **multi-hop precedence** (`OVERRIDES`, `Notwithstanding`, `Subject to`, `UNLESS`, `REQUIRES`, `CONFLICTS_WITH`). Flat top-k chunk retrieval surfaces baseline permissions (`POL-INS-101` or `POL-4.1`) while missing higher-priority overrides (`PRIV-HIPAA-9.3` or `POL-4.4`) buried in another document:

| Evaluation Approach | Multi-Hop Scenario Benchmark (`24` Scenarios) | Citation & Hallucination Gate |
| :--- | :---: | :--- |
| **Flat Vector RAG Baseline** | `11 / 24` (**`45.8%`**) | Unchecked top-k prose snippets |
| **VerdictGraph Deterministic Core** | **`24 / 24` (`100%`)** | Fail-closed verbatim `file:line` & substring audit |

---

## Codegeist 2026 Track & Module Coverage (`manifest.yml`)

| Track / Requirement | Forge Modules & APIs | What VerdictGraph Delivers |
| :--- | :--- | :--- |
| **Main App (Jira + Confluence)** | `jira:globalPage`, `jira:issuePanel`, `confluence:contentBylineItem` | Auto-reads active Jira issues (`api.asUser().requestJira`), compiles Confluence storage pages (`api.asUser().requestConfluence`), and writes back **ADF comments** + **remediation sub-tasks**. |
| **Best Rovo / Assignable Agents** | `rovo:agent`, `rovo:skill` (`skills/verdict-auditor/SKILL.md`), `action` | **VerdictGraph Compliance Officer** evaluates claims, traces override chains, and enforces fail-closed verbatim citations. |
| **Best App with Atlassian MCP** | `rovo:mcp`, `mcp/verdictgraph_mcp_config.json` | Exposes `evaluate-claim`, `trace-overrides`, `check-teamwork-owners`, `export-audit-memo`, `audit-policy-conflicts`, `post-verdict-comment`, and `create-remediation-subtask` to Claude Desktop, Cursor, and VS Code. |
| **Teamwork Graph Integration** | `api.asUser().requestGraph(...)` | Resolves live Jira/Confluence safeguard owners (`CISO_SIGNOFF` → Security Lead, `PHI_REDACTED` → Privacy Lead, `DPA_EXECUTED` → Legal) onto interactive What-If guard cards. |

---

## System Architecture

```mermaid
flowchart LR
  A["PDFs / Images / Jira / Confluence"] --> B["Layer 1: Zero-LLM Pre-Scan"]
  B -->|"Digital PDF / MD / JSON"| C["Layer 2: Compile Engine"]
  B -->|"Scanned PDF (<30 chars/pg) / Image"| C
  C --> D["Deterministic Core + LLM Audit"]
  D --> E["Multi-Hop Graph Evaluator"]
  E --> F["All-White SmoothStep Canvas"]
  E --> G["Rovo Agent & rovo:mcp"]
  E --> H["Jira ADF Comment & Sub-Task"]
```

---

## Key Engineering Highlights

- **2-Layer Ingestion Pipeline (`dev-preview/server.mjs`, `forge_src/core/document_parser.mjs`):**
  - **Layer 1 — Zero-LLM Upload Pre-Scan (`/api/prescan-file`):** Inspects digital PDF layout via `pdfjs-dist` (`allowOcr: false`), flags image-only PDFs (`< 30` readable chars/page) as `scanned_pdf`, runs local OCR checks, and looks up mode-scoped SHA-256 cache (`${sha}:${mode}`) with **0 LLM calls**.
  - **Layer 2 — Full Compilation on Compile (`/api/upload-file`):** Runs `extractClausesDeterministic` (grouping nested sub-clauses `4.a` / `4.b` / `(a)` via `groupSubClauses`, mapping `Notwithstanding`, `Supersedes`, `Subject to`, and `Except as provided in` to verified `OVERRIDES` edges) plus BYO/env Vision LLM extraction (`forge_src/core/llm_bridge.mjs`) verified by **Post-LLM Substring Audit (`verifyLlmClausesAgainstSource`)** to reject ungrounded rules.
  - **Mode-Aware SHA-256 Cache & `↻ Re-run Fresh`:** Hashes `fileBytes + mode` (`offline` vs `llm`) so adding an API key never serves stale offline cache, and exposes an instant `Re-run Fresh (Bypass Cache)` action on repeated uploads.
- **Zero-Dependency Forge Core (`forge_src/core/`):**
  - `graph_evaluator.mjs`, `document_parser.mjs`, and `llm_bridge.mjs` contain **zero `@forge/*` imports**, making the full rule engine, minimal hitting-set solver (`solveMinimalSafeguardSet`), differential actor comparison, conflict/cycle detector, and fail-closed citation gate testable offline via `node --test`.
- **All-White CSP-Compliant Custom UI (`web/`):**
  - Pure `#FFFFFF` dotted compiler canvas with zero external CDN dependencies.
  - **ELK-style column overlap resolver** (`resolveColumnOverlaps`), **orthogonal SmoothStep / Manhattan obstacle-aware wire routing** (`buildRoutedWirePath`), **`n8n`-style hover path highlighting**, live **What-If guard toggles**, **`⌘K` Workspace** (Evidence, All Clashes, Docs & Rules, Judge Proof), and **Markdown Audit Memo** export.

---

## Quick Start & Verification

```bash
# 1. Install dependencies
npm install

# 2. Run offline core unit test suite (12/12 passing)
npm test

# 3. Start local Node.js preview server (http://127.0.0.1:8000/)
npm run dev
```

### 3-Step Judge Demo Flow
1. Open the app (`jira:globalPage` or `http://127.0.0.1:8000/`), select **Scenarios → EU PII Override** (or upload a policy/claim via the frosted folder).
2. Toggle **What-If Guards** (`PHI_REDACTED`, `DPA_EXECUTED`, `CISO_SIGNOFF`) to watch `OVERRIDES` (`PRIV-HIPAA-9.3` / `POL-4.4`) flip live between `DENIED` and `ALLOWED` alongside resolved **Teamwork Graph** owners.
3. Press **`⌘K` / Workspace** to inspect **Judge Proof** (`24/24` vs `11/24` Vector RAG), export a **Markdown Audit Memo**, or trigger **Post to Jira** / **+ Sub-Task**.

---

## Deploy to Atlassian Cloud (Forge)

```bash
forge lint
forge register
forge deploy -e production
forge install
```

Enable **Distribution → Sharing** in the Atlassian Developer Console to generate the installable Forge Sharing link for evaluation.

---

## License

Licensed under [MIT](LICENSE).
