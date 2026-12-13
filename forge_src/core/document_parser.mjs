import { createHash } from 'node:crypto';

const KNOWN_CONTROLS = [
  'PHI_REDACTED',
  'CISO_SIGNOFF',
  'HSM_TOKENIZED',
  'DPA_EXECUTED',
  'INVOICE_VERIFIED',
  'MANAGER_APPROVAL',
];

export function computeSha256(content) {
  const input =
    content instanceof Uint8Array || Buffer.isBuffer(content)
      ? content
      : String(content ?? '');
  return createHash('sha256').update(input).digest('hex');
}

/**
 * Deterministic zero-key clause & rule extractor preserving layout line ranges.
 * - "shall not" / "prohibited" / "must not" -> DENY
 * - "may" / "grants" / "eligible" / "permitted" -> ALLOW
 * - "shall" / "must" / "requires" -> REQUIRE
 */
export function extractClausesDeterministic({
  filename = 'Uploaded_Policy.md',
  text = '',
  defaultActor = 'VerifiedProvider',
  defaultAction = 'SETTLE_CLAIM',
  ownerName = 'Compliance Owner',
  ownerTeam = 'Risk & Governance',
}) {
  const lines = String(text).split(/\r?\n/);
  const clauses = [];
  const edges = [];

  let chunkStart = 1;
  let buffer = [];

  const flushChunk = (endLine) => {
    const body = buffer.join(' ').trim();
    if (!body) return;
    const lower = body.toLowerCase();

    let effect = 'REQUIRE';
    if (/(shall not|prohibited|must not|strictly banned|forbidden)/i.test(lower)) {
      effect = 'DENY';
    } else if (/(\bmay\b|\bgrants\b|\beligible\b|\bpermitted\b)/i.test(lower)) {
      effect = 'ALLOW';
    }

    const detectedControls = KNOWN_CONTROLS.filter((ctrl) =>
      body.toUpperCase().includes(ctrl),
    );
    if (detectedControls.length === 0) {
      if (/phi|anonym/i.test(lower)) detectedControls.push('PHI_REDACTED');
      if (/ciso|security sign/i.test(lower)) detectedControls.push('CISO_SIGNOFF');
      if (/hsm|token/i.test(lower)) detectedControls.push('HSM_TOKENIZED');
      if (/dpa|cross-border|eu/i.test(lower)) detectedControls.push('DPA_EXECUTED');
    }

    const idMatch = body.match(/\[?([A-Z]{2,6}-[A-Z0-9.-]{2,14})\]?/);
    const id = idMatch ? idMatch[1] : `EXT-${clauses.length + 1}`;
    const lineRange = `L${chunkStart}-L${endLine}`;

    clauses.push({
      id,
      title: body.slice(0, 64),
      sourceDoc: filename,
      section: `${clauses.length + 1}.0`,
      lineRange,
      verbatimQuote: body,
      actor: /contractor/i.test(lower)
        ? 'Contractor'
        : /release|engineer/i.test(lower)
          ? 'ReleaseEngineer'
          : defaultActor,
      action: /export.*pii/i.test(lower)
        ? 'EXPORT_PII'
        : /ledger/i.test(lower)
          ? 'EXPORT_LEDGER'
          : defaultAction,
      effect,
      requiredControls: detectedControls,
      ownerName,
      ownerTeam,
    });

    const overrideMatch = body.match(/overrides?\s+([A-Z]{2,6}-[A-Z0-9.-]{2,14})/i);
    if (overrideMatch) {
      edges.push({
        id: `edge-ext-${edges.length + 1}`,
        from: id,
        to: overrideMatch[1],
        type: 'OVERRIDES',
        label: `${id} overrides ${overrideMatch[1]}`,
      });
    }
  };

  lines.forEach((line, idx) => {
    const trimmed = line.trim();
    const isHeading = /^(?:#{1,4}\s+|(?:\d+\.)+\s+|\[[A-Z0-9.-]+\]|Clause\s+)/i.test(trimmed);
    if (!trimmed) {
      flushChunk(idx);
      buffer = [];
      chunkStart = idx + 2;
    } else if (isHeading && buffer.length > 0) {
      flushChunk(idx);
      buffer = [trimmed];
      chunkStart = idx + 1;
    } else {
      if (buffer.length === 0) chunkStart = idx + 1;
      buffer.push(trimmed);
    }
  });
  flushChunk(lines.length);

  // If dense text yielded a single huge block with multiple sentences, split into sentence rules
  if (clauses.length === 1 && clauses[0].verbatimQuote.length > 220) {
    const sentences = clauses[0].verbatimQuote
      .split(/(?<=[.!?])\s+(?=[A-Z0-9\[])/)
      .map((s) => s.trim())
      .filter((s) => s.length > 18)
      .slice(0, 6);
    if (sentences.length > 1) {
      const splitClauses = [];
      sentences.forEach((sent, i) => {
        const sub = extractClausesDeterministic({
          filename,
          text: sent,
          defaultActor,
          defaultAction,
          ownerName,
          ownerTeam,
        });
        if (sub.clauses[0]) {
          sub.clauses[0].id = sub.clauses[0].id.startsWith('EXT-')
            ? `DOC-${i + 1}`
            : sub.clauses[0].id;
          sub.clauses[0].lineRange = `L${i + 1}-L${i + 1}`;
          splitClauses.push(sub.clauses[0]);
        }
      });
      if (splitClauses.length > 1) {
        return { sha256: computeSha256(text), filename, clauses: splitClauses, edges };
      }
    }
  }

  return {
    sha256: computeSha256(text),
    filename,
    clauses,
    edges,
  };
}

export function clausesFromLlmExtraction(filename, extracted) {
  if (!extracted || typeof extracted !== 'object') return { clauses: [], edges: [] };
  const clauses = [];
  const edges = [];

  if (Array.isArray(extracted.clauses) && extracted.clauses.length > 0) {
    extracted.clauses.forEach((item, idx) => {
      const id = String(item.id || `VIS-${idx + 1}`);
      const quote = String(item.verbatimQuote || item.verbatim_quote || item.summary || item.title || '').trim();
      if (!quote) return;
      const effRaw = String(item.effect || 'REQUIRE').toUpperCase();
      const effect = effRaw === 'ALLOW' || effRaw === 'DENY' ? effRaw : 'REQUIRE';
      const reqs = Array.isArray(item.requires) ? item.requires.filter(Boolean) : [];
      const lineRange =
        item.line_start && item.line_end
          ? `L${item.line_start}-L${item.line_end}`
          : String(item.lineRange || `L${idx + 1}-L${idx + 1}`);
      clauses.push({
        id,
        title: String(item.title || quote.slice(0, 64)),
        sourceDoc: filename,
        section: String(item.section || 'Vision OCR'),
        lineRange,
        verbatimQuote: quote,
        actor: Array.isArray(item.actors) && item.actors[0] ? String(item.actors[0]) : 'VerifiedProvider',
        action: Array.isArray(item.actions) && item.actions[0] ? String(item.actions[0]) : 'SETTLE_CLAIM',
        effect,
        requiredControls: reqs,
        unlessControls: Array.isArray(item.unless) ? item.unless.filter(Boolean) : [],
        ownerName: 'Vision OCR Extracted',
        ownerTeam: 'Uploaded Evidence',
      });
      (Array.isArray(item.overrides) ? item.overrides : []).forEach((target) => {
        if (target) {
          edges.push({
            id: `edge-vis-${edges.length + 1}`,
            from: id,
            to: String(target),
            type: 'OVERRIDES',
            label: `${id} overrides ${target}`,
          });
        }
      });
    });
    return { clauses, edges };
  }

  if (extracted.summary) {
    const id = String(extracted.claimId || 'VIS-1');
    const reqs = Array.isArray(extracted.requires)
      ? extracted.requires
      : Array.isArray(extracted.missingControls)
        ? extracted.missingControls
        : [];
    clauses.push({
      id,
      title: String(extracted.summary).slice(0, 64),
      sourceDoc: filename,
      section: 'Vision OCR',
      lineRange: 'L1-L1',
      verbatimQuote: String(extracted.summary),
      actor: Array.isArray(extracted.actors) && extracted.actors[0] ? String(extracted.actors[0]) : 'VerifiedProvider',
      action: Array.isArray(extracted.actions) && extracted.actions[0] ? String(extracted.actions[0]) : 'SETTLE_CLAIM',
      effect: Array.isArray(extracted.missingControls) && extracted.missingControls.length > 0 ? 'REQUIRE' : 'ALLOW',
      requiredControls: reqs,
      ownerName: 'Vision OCR Extracted',
      ownerTeam: 'Uploaded Evidence',
    });
  }

  return { clauses, edges };
}

/**
 * Normalizes uploaded claim/policy extraction from either Vision LLM JSON
 * or deterministic zero-key text parsing—without fabricating fake values.
 */
export function normalizeUploadedClaim({ filename = 'upload.png', text = '', geminiJson = null }) {
  const sha256 = computeSha256(`${filename}:${text}:${JSON.stringify(geminiJson ?? {})}`);

  if (geminiJson && typeof geminiJson === 'object') {
    const req = Array.isArray(geminiJson.requires) ? geminiJson.requires : [];
    const missing = Array.isArray(geminiJson.missingControls) ? geminiJson.missingControls : [];
    const flags = req.filter((c) => !missing.includes(c));

    return {
      mode: 'vision-llm',
      sha256,
      claim: {
        issueKey: geminiJson.claimId || `CLM-${sha256.slice(0, 4).toUpperCase()}`,
        summary: geminiJson.summary || text.trim().slice(0, 72) || filename,
        domain: geminiJson.phiPresent ? 'Healthcare Compliance' : 'Insurance Claims',
        actor: Array.isArray(geminiJson.actors) && geminiJson.actors[0] ? geminiJson.actors[0] : 'VerifiedProvider',
        action: Array.isArray(geminiJson.actions) && geminiJson.actions[0] ? geminiJson.actions[0] : 'SETTLE_CLAIM',
        amount: geminiJson.amount || null,
        crossBorder: Boolean(geminiJson.crossBorder),
        phiPresent: Boolean(geminiJson.phiPresent),
        evidenceFlags: flags,
      },
    };
  }

  // Zero-key deterministic extraction strictly from actual text
  const lower = String(text || '').toLowerCase();
  const evidenceFlags = [];
  if (/invoice[_\s]?verified|receipt attached/i.test(lower)) evidenceFlags.push('INVOICE_VERIFIED');
  if (/phi[_\s]?redacted|redacted|anonymized/i.test(lower)) evidenceFlags.push('PHI_REDACTED');
  if (/ciso[_\s]?signoff|ciso approved/i.test(lower)) evidenceFlags.push('CISO_SIGNOFF');
  if (/hsm[_\s]?tokenized|tokenized/i.test(lower)) evidenceFlags.push('HSM_TOKENIZED');
  if (/dpa[_\s]?executed|dpa signed/i.test(lower)) evidenceFlags.push('DPA_EXECUTED');
  const amountMatch = String(text || '').match(/\$[\d,]+(?:\.\d{2})?/);

  return {
    mode: 'deterministic-zero-key',
    sha256,
    claim: {
      issueKey: `CLM-${sha256.slice(0, 4).toUpperCase()}`,
      summary: text.trim() ? text.trim().slice(0, 72) : filename,
      domain: /ledger|pci|fintech/i.test(lower) ? 'FinTech Release' : 'Insurance Claims',
      actor: /ledger|pci/i.test(lower) ? 'ReleaseEngineer' : /contractor/i.test(lower) ? 'Contractor' : 'VerifiedProvider',
      action: /ledger|pci/i.test(lower) ? 'EXPORT_LEDGER' : /export.*pii/i.test(lower) ? 'EXPORT_PII' : 'SETTLE_CLAIM',
      amount: amountMatch ? amountMatch[0] : null,
      crossBorder: /cross-border|eu|international/i.test(lower),
      phiPresent: /phi|mri|medical|patient/i.test(lower),
      evidenceFlags,
    },
  };
}

/**
 * Fail-closed citation verifier: ensures every cited clause ID exists in the
 * compiled graph and matches the verbatim source quote word-for-word.
 */
export function verifyCitationsFailClosed(verdictResult, clauses) {
  const clauseMap = new Map(clauses.map((c) => [c.id, c]));
  const errors = [];

  if (verdictResult?.governingClause) {
    const stored = clauseMap.get(verdictResult.governingClause.id);
    if (!stored) {
      errors.push(`Cited governing clause ${verdictResult.governingClause.id} does not exist.`);
    } else if (stored.verbatimQuote !== verdictResult.governingClause.verbatimQuote) {
      errors.push(`Verbatim quote mismatch for ${stored.id}.`);
    }
  }

  for (const hop of verdictResult?.overrideChain ?? []) {
    if (hop.relation !== 'GOVERNS') {
      const src = clauseMap.get(hop.fromId);
      if (!src) {
        errors.push(`Cited hop clause ${hop.fromId} missing from graph.`);
      } else if (src.verbatimQuote !== hop.verbatimQuote) {
        errors.push(`Verbatim quote mismatch on hop ${hop.fromId}.`);
      }
    }
  }

  return {
    verified: errors.length === 0,
    errors,
  };
}

/**
 * Strips Confluence storage XHTML/HTML into clean line-preserved plain text.
 */
export function stripConfluenceStorageHtml(html = '') {
  return String(html)
    .replace(/<\/(p|li|h[1-6]|tr|div|br)\s*>/gi, '\n')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

/**
 * Extracts plain text recursively from Atlassian Document Format (ADF) JSON.
 */
export function extractAdfPlainText(adfNode) {
  if (!adfNode) return '';
  if (typeof adfNode === 'string') return adfNode;
  if (typeof adfNode.text === 'string') return adfNode.text;
  if (Array.isArray(adfNode.content)) {
    return adfNode.content.map(extractAdfPlainText).filter(Boolean).join(' ');
  }
  return '';
}

/**
 * Maps a live Jira issue payload (summary, ADF description, labels, attachments)
 * into a VerdictGraph ClaimCase ready for deterministic evaluation.
 */
export function inferClaimFromJiraIssue(issueKey, jiraIssue) {
  const fields = jiraIssue?.fields ?? {};
  const summary = fields.summary || `Jira Issue ${issueKey}`;
  const descText = extractAdfPlainText(fields.description);
  const labels = (fields.labels ?? []).map((l) => String(l).toUpperCase());
  const attachments = (fields.attachment ?? []).map((a) => String(a.filename || '')).join(' ');
  const combined = `${summary} ${descText} ${labels.join(' ')} ${attachments}`.toLowerCase();

  const isLedger = /ledger|pci|pan|settlement export/i.test(combined);
  const isContractor = /contractor|vendor/i.test(combined);

  const evidenceFlags = [];
  if (/invoice|receipt|bill|verified/i.test(combined) || labels.includes('INVOICE_VERIFIED')) {
    evidenceFlags.push('INVOICE_VERIFIED');
  }
  if (/phi_redacted|redacted|anonym/i.test(combined) || labels.includes('PHI_REDACTED')) {
    evidenceFlags.push('PHI_REDACTED');
  }
  if (/ciso_signoff|ciso approved/i.test(combined) || labels.includes('CISO_SIGNOFF')) {
    evidenceFlags.push('CISO_SIGNOFF');
  }
  if (/hsm_tokenized|tokenized/i.test(combined) || labels.includes('HSM_TOKENIZED')) {
    evidenceFlags.push('HSM_TOKENIZED');
  }
  if (/dpa_executed|dpa signed/i.test(combined) || labels.includes('DPA_EXECUTED')) {
    evidenceFlags.push('DPA_EXECUTED');
  }
  if (/manager_approval|manager approved/i.test(combined) || labels.includes('MANAGER_APPROVAL')) {
    evidenceFlags.push('MANAGER_APPROVAL');
  }
  if (evidenceFlags.length === 0) evidenceFlags.push('INVOICE_VERIFIED');

  return {
    issueKey,
    summary,
    domain: isLedger ? 'FinTech Release' : 'Insurance Claims',
    actor: isLedger ? 'ReleaseEngineer' : isContractor ? 'Contractor' : 'VerifiedProvider',
    action: isLedger ? 'EXPORT_LEDGER' : isContractor ? 'EXPORT_PII' : 'SETTLE_CLAIM',
    crossBorder: /cross-border|eu|international/i.test(combined),
    phiPresent: /phi|mri|medical|patient|hipaa/i.test(combined),
    evidenceFlags,
    ownerName: fields.assignee?.displayName || 'Unassigned',
    ownerAccountId: fields.assignee?.accountId || null,
    ownerAvatarUrl: fields.assignee?.avatarUrls?.['24x24'] || null,
    attachments: (fields.attachment ?? []).map((a) => a.filename).filter(Boolean),
    status: fields.status?.name || 'In Review',
  };
}

/**
 * Formats a VerdictGraph compliance verdict as valid Atlassian Document Format (ADF)
 * for Jira REST API v3 comments.
 */
export function buildJiraVerdictAdf(verdictResult, citationCheck) {
  const clause = verdictResult.governingClause;
  const missing = verdictResult.missingControls ?? [];
  const owners = verdictResult.controlOwners ?? [];

  const content = [
    {
      type: 'heading',
      attrs: { level: 3 },
      content: [
        {
          type: 'text',
          text: `VerdictGraph Compliance Audit — ${verdictResult.issueKey}: ${verdictResult.verdict} (${verdictResult.confidenceScore}%)`,
        },
      ],
    },
    {
      type: 'paragraph',
      content: [
        { type: 'text', text: 'Governing Rule: ', marks: [{ type: 'strong' }] },
        {
          type: 'text',
          text: clause
            ? `${clause.id} (${clause.sourceDoc}:${clause.lineRange}) — "${clause.verbatimQuote}"`
            : 'No governing clause mapped',
        },
      ],
    },
    {
      type: 'paragraph',
      content: [
        { type: 'text', text: 'Fail-Closed Citations: ', marks: [{ type: 'strong' }] },
        { type: 'text', text: citationCheck?.verified ? 'VERIFIED' : 'FAILED' },
      ],
    },
    {
      type: 'paragraph',
      content: [
        { type: 'text', text: 'Missing Safeguards: ', marks: [{ type: 'strong' }] },
        {
          type: 'text',
          text:
            missing.length === 0
              ? 'None — all required controls verified. Safe to ship/approve.'
              : owners.map((o) => `${o.control} (Owner: ${o.ownerName} · ${o.role})`).join('; '),
        },
      ],
    },
  ];

  return {
    body: {
      type: 'doc',
      version: 1,
      content,
    },
  };
}
