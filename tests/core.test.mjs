import assert from 'node:assert/strict';
import test from 'node:test';
import {
  buildJiraVerdictAdf,
  extractClausesDeterministic,
  inferClaimFromJiraIssue,
  normalizeUploadedClaim,
  stripConfluenceStorageHtml,
  verifyCitationsFailClosed,
} from '../forge_src/core/document_parser.mjs';
import {
  extractStructuredWithLlm,
  resolveProviderFromKey,
  synthesizeGroundedAnswer,
} from '../forge_src/core/llm_bridge.mjs';
import {
  SEED_CLAIMS,
  SEED_CLAUSES,
  SEED_EDGES,
  auditPolicyConflicts,
  buildAuditMemo,
  compareActors,
  compareFlatRagVsGraph,
  evaluateClaim,
  runBenchmark24,
  solveMinimalSafeguardSet,
} from '../forge_src/core/graph_evaluator.mjs';

test('multi-hop OVERRIDES evaluation and minimal safeguard hitting-set', () => {
  const clm101 = SEED_CLAIMS[0];
  const res = evaluateClaim(clm101, SEED_CLAUSES, SEED_EDGES);

  assert.equal(res.verdict, 'DENIED');
  assert.equal(res.governingClause.id, 'PRIV-HIPAA-9.3');
  assert.deepEqual(res.minimalSafeguardSet, ['PHI_REDACTED', 'DPA_EXECUTED', 'CISO_SIGNOFF']);
  assert.equal(res.controlOwners.length, 3);
  assert.equal(res.controlOwners[0].ownerName, 'Dr. Arjun Mehta');

  // Simulate minimal hitting-set fix -> flips DENIED to ALLOWED
  const fixedClaim = {
    ...clm101,
    evidenceFlags: [...clm101.evidenceFlags, ...res.minimalSafeguardSet],
  };
  const fixedRes = evaluateClaim(fixedClaim, SEED_CLAUSES, SEED_EDGES);
  assert.equal(fixedRes.verdict, 'ALLOWED');
  assert.deepEqual(fixedRes.minimalSafeguardSet, []);
});

test('fail-closed citation verifier rejects hallucinated quotes and missing IDs', () => {
  const res = evaluateClaim(SEED_CLAIMS[1], SEED_CLAUSES, SEED_EDGES);
  assert.equal(res.verdict, 'ALLOWED');
  assert.equal(verifyCitationsFailClosed(res, SEED_CLAUSES).verified, true);

  const tampered = structuredClone(res);
  tampered.governingClause.verbatimQuote = 'Invented clause text';
  const check = verifyCitationsFailClosed(tampered, SEED_CLAUSES);
  assert.equal(check.verified, false);
  assert.equal(check.errors.length > 0, true);
});

test('zero-key deterministic document parser and upload fallback without Gemini key', () => {
  const samplePolicy = `
[SEC-9.9] Vendors shall not transfer PHI without CISO_SIGNOFF.
Overrides POL-INS-101.
`;
  const extracted = extractClausesDeterministic({
    filename: 'Addendum_9.md',
    text: samplePolicy,
  });
  assert.equal(extracted.clauses.length, 1);
  assert.equal(extracted.clauses[0].id, 'SEC-9.9');
  assert.equal(extracted.clauses[0].effect, 'DENY');
  assert.equal(extracted.clauses[0].lineRange, 'L2-L3');
  assert.equal(extracted.edges[0].type, 'OVERRIDES');

  // Zero-key upload without PHI_REDACTED should NOT inject fake flags
  const plainClaim = normalizeUploadedClaim({
    filename: 'medical_claim.png',
    text: 'cross-border MRI invoice $2,500',
    geminiJson: null,
  });
  assert.equal(plainClaim.mode, 'deterministic-zero-key');
  assert.equal(plainClaim.claim.phiPresent, true);
  assert.equal(plainClaim.claim.amount, '$2,500');
  assert.equal(plainClaim.claim.evidenceFlags.includes('PHI_REDACTED'), false);

  const fallbackClaim = normalizeUploadedClaim({
    filename: 'medical_claim.png',
    text: 'cross-border MRI invoice phi_redacted',
    geminiJson: null,
  });
  assert.equal(fallbackClaim.claim.evidenceFlags.includes('PHI_REDACTED'), true);
});

test('differential comparison, conflict cycles, benchmark, and Markdown Audit Memo', () => {
  const diff = compareFlatRagVsGraph(SEED_CLAIMS[0], SEED_CLAUSES, SEED_EDGES);
  assert.equal(diff.flatRag.verdict, 'ALLOWED');
  assert.equal(diff.flatRag.missedOverride, true);
  assert.equal(diff.verdictGraph.verdict, 'DENIED');

  const actorCmp = compareActors('Contractor', 'FullTimeEmployee', 'EXPORT_PII', ['PHI_REDACTED'], SEED_CLAUSES, SEED_EDGES);
  assert.equal(actorCmp.actorA.verdict, 'DENIED');
  assert.equal(actorCmp.actorB.verdict, 'ALLOWED');

  const cyclicEdges = [
    ...SEED_EDGES,
    { id: 'cyc-1', from: 'POL-INS-101', to: 'PRIV-HIPAA-9.3', type: 'OVERRIDES', label: 'Cycle' },
  ];
  const audit = auditPolicyConflicts(SEED_CLAUSES, cyclicEdges, 10);
  assert.equal(audit.circularOverrides.length, 1);

  const bench = runBenchmark24();
  assert.equal(bench.verdictGraphTotal, '24/24 (100.0%)');

  const res = evaluateClaim(SEED_CLAIMS[0], SEED_CLAUSES, SEED_EDGES);
  const memo = buildAuditMemo(res, verifyCitationsFailClosed(res, SEED_CLAUSES));
  assert.match(memo, /VerdictGraph Compliance Audit Dossier — CLM-101/);
  assert.match(memo, /24\/24 \(100\.0%\)/);

  assert.deepEqual(solveMinimalSafeguardSet(['A', 'B'], ['A']), ['B']);
});

test('Confluence storage parser, Jira issue auto-read, and ADF write-back formatting', () => {
  const html = '<p>[POL-CF-1] Cross-border claims shall require PHI_REDACTED and CISO_SIGNOFF.</p>';
  const text = stripConfluenceStorageHtml(html);
  const parsed = extractClausesDeterministic({ filename: 'Confluence.page', text });
  assert.equal(parsed.clauses[0].id, 'POL-CF-1');
  assert.equal(parsed.clauses[0].requiredControls.includes('PHI_REDACTED'), true);

  const mockJira = {
    fields: {
      summary: 'Cross-border MRI oncology claim',
      description: { type: 'doc', content: [{ type: 'paragraph', content: [{ type: 'text', text: 'Contains PHI, invoice attached.' }] }] },
      labels: ['INVOICE_VERIFIED'],
      assignee: { displayName: 'Elena Rostova', accountId: 'acc-123', avatarUrls: { '24x24': 'https://example.com/a.png' } },
      attachment: [{ filename: 'mri_invoice.pdf' }],
      status: { name: 'In Review' },
    },
  };
  const inferred = inferClaimFromJiraIssue('CLM-909', mockJira);
  assert.equal(inferred.issueKey, 'CLM-909');
  assert.equal(inferred.phiPresent, true);
  assert.equal(inferred.ownerName, 'Elena Rostova');

  const res = evaluateClaim(SEED_CLAIMS[0], SEED_CLAUSES, SEED_EDGES);
  const adf = buildJiraVerdictAdf(res, verifyCitationsFailClosed(res, SEED_CLAUSES));
  assert.equal(adf.body.type, 'doc');
  assert.equal(adf.body.content.length >= 4, true);
});

test('llm_bridge supports Covexcode deepseek-v4-flash and Gemini with mocked fetch', async () => {
  const cfg = resolveProviderFromKey('', {
    COVEXCODE_ENDPOINT: 'https://llm.covexcode.com/v1',
    COVEXCODE_MODEL: 'deepseek-v4-flash',
    COVEXCODE_API_KEY: 'bx-test-key',
  });
  assert.equal(cfg.provider, 'covexcode');
  assert.equal(cfg.model, 'deepseek-v4-flash');

  const mockFetch = async () => ({
    ok: true,
    json: async () => ({
      choices: [{ message: { content: '{"claimId":"CLM-777","summary":"Mock MRI","crossBorder":true}' } }],
    }),
  });
  const ext = await extractStructuredWithLlm({
    filename: 'mri.txt',
    textFallback: 'MRI claim',
    env: { COVEXCODE_API_KEY: 'bx-test-key', COVEXCODE_MODEL: 'deepseek-v4-flash' },
    fetchFn: mockFetch,
  });
  assert.equal(ext.provider, 'covexcode:deepseek-v4-flash');
  assert.equal(ext.extracted.claimId, 'CLM-777');

  const syn = await synthesizeGroundedAnswer({
    question: 'Why blocked?',
    verdict: evaluateClaim(SEED_CLAIMS[0], SEED_CLAUSES, SEED_EDGES),
    env: { COVEXCODE_API_KEY: 'bx-test-key', COVEXCODE_MODEL: 'deepseek-v4-flash' },
    fetchFn: async () => ({
      ok: true,
      json: async () => ({ choices: [{ message: { content: 'Blocked by PRIV-HIPAA-9.3.' } }] }),
    }),
  });
  assert.match(syn.answer, /PRIV-HIPAA-9\.3/);
});
