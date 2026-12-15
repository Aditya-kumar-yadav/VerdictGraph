<div align="center">

# VerdictGraph

**Deterministic Multi-Hop Policy, Claims & Compliance Debugger for Atlassian Forge**

[![Codegeist 2026](https://img.shields.io/badge/Codegeist-2026-0F172A?style=for-the-badge)](https://developer.atlassian.com/platform/forge/)
[![Atlassian Forge](https://img.shields.io/badge/Atlassian-Forge-0052CC?style=for-the-badge&logo=atlassian&logoColor=white)](manifest.yml)
[![Rovo MCP](https://img.shields.io/badge/Rovo-Agent%20%2B%20MCP-0F172A?style=for-the-badge)](mcp/verdictgraph_mcp_config.json)
[![Core Tests](https://img.shields.io/badge/Tests-13%2F13%20Passing-059669?style=for-the-badge)](tests/core.test.mjs)
[![License: MIT](https://img.shields.io/badge/License-MIT-64748B?style=for-the-badge)](LICENSE)

*Build with Context. Ship with Confidence.*  
Unifying **Jira**, **Confluence**, **Teamwork Graph**, **Rovo Agent + Skill**, and **Atlassian MCP (`rovo:mcp`)** in a zero-dependency Node.js rule engine and an all-white interactive graph compiler.

<br />

<img src="docs/screenshots/hero-canvas.png" alt="VerdictGraph All-White Compliance Compiler Canvas" width="100%" />

</div>

---

## Why VerdictGraph Wins Over Flat Vector RAG

Enterprise security, privacy, and claims policies fail on **multi-hop precedence** (`OVERRIDES`, `Notwithstanding`, `Subject to`, `UNLESS`, `REQUIRES`, `CONFLICTS_WITH`). Flat top-k vector retrieval surfaces baseline permissions (`POL-INS-101` or `POL-4.1`) while missing higher-priority overrides (`PRIV-HIPAA-9.3` or `POL-4.4`) buried in another Confluence page or PDF addendum.

| Evaluation Approach | Multi-Hop Scenario Benchmark (`24` Scenarios) | Hallucination & Citation Gate | Live Remediation |
| :--- | :---: | :--- | :--- |
| **Flat Vector RAG Baseline** | `11 / 24` (**`45.8%`**) | Unchecked top-k prose chunks | Static text summary |
| **VerdictGraph Deterministic Core** | **`24 / 24` (`100%`)** | Fail-closed verbatim `file:line` + substring audit | Minimal hitting-set solver + live canvas & Jira write-back |

---

## Product Tour

### 1. Canvas-Operating AI Compliance Copilot
Ask *"How do I make this permitted?"* and VerdictGraph doesn't just reply with text. It computes the **minimal safeguard hitting-set** (`solveMinimalSafeguardSet`), spotlights the active proof path, glides a live **`✦ Verdict AI`** cursor across the canvas to flip the exact required **What-If** guard toggles (`PHI_REDACTED`, `DPA_EXECUTED`, `CISO_SIGNOFF`), and cites verbatim `file:line` clauses with one-click **`▶ Graph`** replay and **`Jira`** write-back.

<img src="docs/screenshots/solver-copilot.png" alt="VerdictGraph AI Solver operating the live graph canvas" width="100%" />

---

### 2. Proximity `LineSidebar` Policy Explorer & Rule Preview
Browse compiled Confluence policies and uploaded addenda with a smooth `requestAnimationFrame` proximity-reactive index rail, semantic status bars (red for `DENY`, amber for `OVERRIDE`, green for `ALLOW`), and instant hover rule previews with line-range citations.

<img src="docs/screenshots/policy-sidebar.png" alt="Policy dropdown with LineSidebar proximity effect and hover rule preview" width="100%" />

---

### 3. Cross-Document Clashes, Override Cycles & Audit Export (`⌘K`)
Press **`⌘K`** (or open **Workspace**) to surface cross-document contradictions, circular override loops (`POL-FIN-2.1 → POL-FIN-2.2 → POL-FIN-2.1`), exemption loopholes (`EXC-VIP-02`), side-by-side **Judge Proof** benchmarks, one-click **Post to Jira** (ADF), and **Export Audit** (Markdown).

<img src="docs/screenshots/workspace-clashes.png" alt="Workspace Clashes inspector showing override cycles and exemption loopholes" width="100%" />

---

### 4. 2-Layer Zero-Friction Ingestion (`PDF`, `PNG/JPG`, `MD`, `JSON`)
Drop policies or claims directly onto the canvas. Digital PDFs, Markdown, and JSON compile deterministically with **0 LLM calls**; scanned PDFs (`< 30` readable chars/page) and images route through local OCR + BYO Vision LLM extraction verified by a **post-LLM substring audit** (`verifyLlmClausesAgainstSource`).

<img src="docs/screenshots/upload-dropzone.png" alt="Upload Claim or Policy modal dropzone" width="100%" />

---

## Codegeist 2026 Track & Module Coverage (`manifest.yml`)

| Track / Capability | Forge Modules & APIs | What VerdictGraph Delivers |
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
  C --> D["Deterministic Core + Substring Audit"]
  D --> E["Multi-Hop Graph Evaluator"]
  E --> F["All-White SmoothStep Canvas + AI Copilot"]
  E --> G["Rovo Agent & rovo:mcp"]
  E --> H["Jira ADF Comment & Sub-Task"]
```

---

## Key Engineering Highlights

- **2-Layer Ingestion Pipeline (`dev-preview/server.mjs`, `forge_src/core/document_parser.mjs`):**
  - **Layer 1 — Zero-LLM Pre-Scan (`/api/prescan-file`):** Inspects digital PDF layout via `pdfjs-dist` (`allowOcr: false`), flags image-only PDFs (`< 30` readable chars/page) as `scanned_pdf`, and checks mode-scoped SHA-256 cache (`${sha}:${mode}`) with **0 LLM calls**.
  - **Layer 2 — Full Compilation (`/api/upload-file`):** Groups nested sub-clauses (`groupSubClauses`), extracts legal overrides (`Notwithstanding`, `Supersedes`, `Subject to`, `Except as provided in`) into verified `OVERRIDES` edges, and enforces `verifyLlmClausesAgainstSource` so ungrounded rules never enter the graph.
- **Zero-Dependency Forge Core (`forge_src/core/`):**
  - `graph_evaluator.mjs`, `document_parser.mjs`, and `llm_bridge.mjs` have **zero `@forge/*` imports**, enabling full deterministic offline testing via `node --test`.
- **All-White CSP-Compliant Custom UI (`web/`):**
  - Pure `#FFFFFF` dotted compiler canvas with zero external CDN dependencies, ELK-style column overlap resolution (`resolveColumnOverlaps`), obstacle-aware orthogonal wire routing (`buildRoutedWirePath`), Spotlight Mode, and multiplayer AI cursor animations.

---

## Quick Start & Verification

```bash
# 1. Install dependencies
npm install

# 2. Run offline core unit test suite (13/13 passing)
npm test

# 3. Start local Node.js preview server (http://127.0.0.1:8000/)
npm run dev
```

### 60-Second Judge Demo Flow
1. Open the app (`jira:globalPage` or `http://127.0.0.1:8000/`) and click **Run Sample Trace** (or select **EU PII Override** from the top-right scenario menu).
2. Open the **VerdictGraph Solver** (bottom-right) and ask *"How do I make this permitted?"* — watch **Spotlight Mode** and the **`✦ Verdict AI`** cursor flip the minimal required safeguards (`PHI_REDACTED`, `DPA_EXECUTED`, `CISO_SIGNOFF`) on the canvas.
3. Press **`⌘K`** (or click **Workspace**) to inspect **Clashes**, **Evidence**, and the **24/24 vs 11/24 Judge Proof** benchmark, then export a **Markdown Audit Memo** or trigger **Post to Jira**.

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
