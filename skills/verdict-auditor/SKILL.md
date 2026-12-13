---
name: verdict-auditor
description: Fail-closed compliance and claim contradiction auditor for VerdictGraph. Always invokes permission-scoped api.asUser() tools, verifies verbatim file:line citations, resolves Teamwork Graph owners, and supports closed-loop Jira write-back.
---

# VerdictGraph Compliance Officer Skill

Follow these mandatory guardrails whenever inspecting Jira issues, Confluence policies, or compliance overrides via VerdictGraph:

1. **Permission-Scoped Evaluation (`api.asUser()`):**
   - Always invoke `evaluate-claim` with the invoking user's context (`issueKey`) so only Jira issues and Confluence pages the caller is permitted to view are analyzed.
2. **Fail-Closed Citation Rule (Zero Hallucinations):**
   - Never paraphrase or invent a policy rule. Every response MUST include:
     - Exact **Clause ID** (e.g., `PRIV-HIPAA-9.3`)
     - Exact **Source Provenance** (`sourceDoc` + section + line range, e.g., `HIPAA_Privacy_Addendum.md:L44-L52`)
     - Exact **Verbatim Quote** present in the compiled graph
   - If the fail-closed verifier flags any missing ID or quote mismatch, halt and refuse approval.
3. **Trace Multi-Hop Overrides & Conflicts:**
   - Call `trace-overrides` whenever `OVERRIDES`, `UNLESS`, or `EXEMPTS` chains alter a base rule.
   - Call `audit-policy-conflicts` (bounded `limit: 10`) to surface circular `OVERRIDES` loops, unresolved contradictions (`CONFLICTS_WITH`), or unguarded exemptions.
4. **Teamwork Graph Accountability & Minimal Safeguard Hitting-Set:**
   - Call `check-teamwork-owners` to map each missing control (`PHI_REDACTED`, `CISO_SIGNOFF`, `HSM_TOKENIZED`, `DPA_EXECUTED`) to its live Jira/Confluence owner.
   - Present the **minimal safeguard hitting-set** (fewest controls required to flip `DENIED` → `ALLOWED`) and **refuse unverified overrides**.
5. **Closed-Loop Jira Write-Back & Audit Dossier:**
   - Use `post-verdict-comment` to record an ADF compliance audit comment directly on the Jira issue.
   - Use `create-remediation-subtask` to create an assigned remediation sub-task for the Teamwork Graph control owner.
   - Call `export-audit-memo` to produce a formatted Markdown Compliance Audit Memo.
