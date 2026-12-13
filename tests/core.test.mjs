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
  extractJsonObject,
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

test('structured Markdown bullets, JSON pack, noise cleaner, and NDA consent exception parsers', () => {
  const md = `# Corp Addendum
## Data Privacy
### [PRIV-EU-1] Block unconsented EU export
- **Effect:** DENY
- **Actors:** Contractor, Vendor
- **Actions:** EXPORT_PII
- **When:** RegionIsEU
- **Unless:** ObtainingConsent
- **Controls:** GDPR-Art44
Contractors shall not export EU PII unless ObtainingConsent is satisfied.`;

  const mdParsed = extractClausesDeterministic({ filename: 'EU_Addendum.md', text: md });
  assert.equal(mdParsed.clauses.length, 1);
  assert.equal(mdParsed.clauses[0].id, 'PRIV-EU-1');
  assert.equal(mdParsed.clauses[0].effect, 'DENY');
  assert.deepEqual(mdParsed.clauses[0].actors, ['Contractor', 'Vendor']);
  assert.deepEqual(mdParsed.clauses[0].whenControls, ['RegionIsEU']);
  assert.deepEqual(mdParsed.clauses[0].unlessControls, ['ObtainingConsent']);
  assert.deepEqual(mdParsed.clauses[0].controls, ['GDPR-Art44']);

  const jsonPack = JSON.stringify({
    id: 'PACK-1',
    clauses: [
      {
        id: 'JSN-1',
        title: 'AI Ban Override',
        effect: 'DENY',
        actors: ['Vendor'],
        actions: ['UseExternalLLM'],
        overrides: [{ target: 'BASE-1', reason: 'Strict LLM block' }],
        line_start: 4,
        line_end: 8,
      },
    ],
  });
  const jsonParsed = extractClausesDeterministic({ filename: 'pack.json', text: jsonPack });
  assert.equal(jsonParsed.clauses[0].id, 'JSN-1');
  assert.equal(jsonParsed.clauses[0].lineRange, 'L4-L8');
  assert.equal(jsonParsed.edges[0].type, 'OVERRIDES');
  assert.equal(jsonParsed.edges[0].to, 'BASE-1');

  const noisyNda = [
    'Acme Confidential Header v1',
    'Acme Confidential Header v1',
    'Acme Confidential Header v1',
    'Table of Contents ............ 4',
    'CONFIDENTIAL INFORMATION',
    'The Receiving Party shall not disclose Proprietary Specs without first obtaining written consent.',
  ].join('\n');
  const ndaParsed = extractClausesDeterministic({ filename: 'Mutual_NDA.txt', text: noisyNda });
  assert.equal(ndaParsed.clauses.length, 1);
  assert.equal(ndaParsed.clauses[0].effect, 'DENY');
  assert.equal(ndaParsed.clauses[0].actor, 'ReceivingParty');
  assert.equal(ndaParsed.clauses[0].unlessControls.includes('ObtainingConsent'), true);

  const bracketedNda = '[NDA-77] Receiving Party shall not disclose Confidential Information without obtaining consent.';
  const brParsed = extractClausesDeterministic({ filename: 'Mutual_NDA.pdf', text: bracketedNda });
  assert.equal(brParsed.clauses[0].id, 'NDA-77');
  assert.equal(brParsed.clauses[0].actor, 'ReceivingParty');
  assert.equal(brParsed.clauses[0].action, 'DiscloseConfidentialInformation');
  assert.equal(brParsed.clauses[0].unlessControls.includes('ObtainingConsent'), true);

  // Garbage / empty / mangled / watermark-only OCR input must return zero clauses (no fabricated fallback)
  const emptyRes = extractClausesDeterministic({ filename: 'noise.txt', text: '12345\n....\n' });
  assert.equal(emptyRes.clauses.length, 0);
  const ocrGarbage = extractClausesDeterministic({
    filename: 'images.jpg',
    text: 'lownrtyedoefdltrrcdrrxeih\ntinecegdgkmsonnlfcroedvoinopoomwrn',
  });
  assert.equal(ocrGarbage.clauses.length, 0);
  const watermarkHeader = extractClausesDeterministic({
    filename: 'images.jpg',
    text: "sEcURrry POLICY ROCKETLAWYER' Le...",
  });
  assert.equal(watermarkHeader.clauses.length, 0);

  // Non-healthcare UK GDPR / Security Policy must never hallucinate VerifiedProvider
  const gdprPolicy = extractClausesDeterministic({
    filename: 'Security_Policy.md',
    text: 'Staff shall not share personal data externally without CISO_SIGNOFF.',
  });
  assert.equal(gdprPolicy.clauses.length, 1);
  assert.equal(gdprPolicy.clauses[0].actor, 'Staff');
  assert.equal(gdprPolicy.clauses[0].action, 'ProcessPersonalData');
  assert.notEqual(gdprPolicy.clauses[0].actor, 'VerifiedProvider');
});

test('multi-hop evaluation: TRIGGERED_BY, UNLESS lifting, unconditional DENY, and conflict check', () => {
  const customClauses = [
    {
      id: 'NDA-1',
      title: 'Disclosure Prohibition',
      sourceDoc: 'NDA.pdf',
      section: '2.1',
      lineRange: 'L4-L6',
      verbatimQuote: 'ReceivingParty shall not disclose secrets without obtaining consent.',
      actor: 'ReceivingParty',
      actors: ['ReceivingParty'],
      action: 'DiscloseSecrets',
      actions: ['DiscloseSecrets'],
      effect: 'DENY',
      priority: 60,
      requiredControls: [],
      whenControls: ['ConfidentialMarked'],
      unlessControls: ['ObtainingConsent'],
      controls: ['NDA-S2'],
      ownerName: 'Legal',
      ownerTeam: 'Legal',
    },
    {
      id: 'BAN-1',
      title: 'Absolute Credential Storage Ban',
      sourceDoc: 'Sec.md',
      section: '1.1',
      lineRange: 'L1-L2',
      verbatimQuote: 'Vendors shall never store plaintext passwords.',
      actor: 'Vendor',
      actors: ['Vendor'],
      action: 'StorePasswords',
      actions: ['StorePasswords'],
      effect: 'DENY',
      priority: 90,
      requiredControls: [],
      whenControls: [],
      unlessControls: [],
      ownerName: 'Sec',
      ownerTeam: 'Sec',
    },
  ];

  // Unmet trigger -> NO_MATCH (does not prematurely block)
  const unmet = evaluateClaim(
    { issueKey: 'T-1', actor: 'ReceivingParty', action: 'DiscloseSecrets', evidenceFlags: [] },
    customClauses,
    [],
  );
  assert.equal(unmet.verdict, 'NO_MATCH');
  assert.equal(unmet.inactiveClauses.length, 1);

  // Trigger active without UNLESS -> DENIED with missing ObtainingConsent
  const blocked = evaluateClaim(
    { issueKey: 'T-2', actor: 'ReceivingParty', action: 'DiscloseSecrets', evidenceFlags: ['ConfidentialMarked'] },
    customClauses,
    [],
  );
  assert.equal(blocked.verdict, 'DENIED');
  assert.deepEqual(blocked.missingControls, ['ObtainingConsent']);

  // Trigger active + ObtainingConsent active -> DENY lifted -> ALLOWED
  const lifted = evaluateClaim(
    {
      issueKey: 'T-3',
      actor: 'ReceivingParty',
      action: 'DiscloseSecrets',
      evidenceFlags: ['ConfidentialMarked', 'ObtainingConsent'],
    },
    customClauses,
    [],
  );
  assert.equal(lifted.verdict, 'ALLOWED');
  assert.equal(lifted.liftedClauses.length, 1);
  assert.equal(lifted.liftedClauses[0].id, 'NDA-1');

  // Unconditional DENY (no requiredControls and no unlessControls) remains DENIED
  const hardBan = evaluateClaim(
    { issueKey: 'T-4', actor: 'Vendor', action: 'StorePasswords', evidenceFlags: ['CISO_SIGNOFF'] },
    customClauses,
    [],
  );
  assert.equal(hardBan.verdict, 'DENIED');
  assert.deepEqual(hardBan.missingControls, []);
});

test('extractJsonObject parses markdown-fenced and prose-wrapped Vision LLM outputs', async () => {
  const fenced = 'Here is the extracted JSON:\n```json\n{"claimId":"CLM-888","clauses":[{"id":"V-1","effect":"DENY","actors":["Vendor"],"actions":["ExportPII"],"requires":["CISO_SIGNOFF"],"verbatim_quote":"Vendors shall not export PII."}]}\n```';
  const parsed = extractJsonObject(fenced);
  assert.equal(parsed.claimId, 'CLM-888');
  assert.equal(parsed.clauses[0].id, 'V-1');

  const visExt = await extractStructuredWithLlm({
    filename: 'scan.png',
    base64Image: 'AAAA',
    env: { COVEXCODE_API_KEY: 'bx-test', COVEXCODE_MODEL: 'deepseek-v4-flash' },
    fetchFn: async () => ({
      ok: true,
      json: async () => ({ choices: [{ message: { content: fenced } }] }),
    }),
  });
  assert.equal(visExt.extracted.clauses.length, 1);
  assert.equal(visExt.extracted.clauses[0].requires[0], 'CISO_SIGNOFF');

  const gemAqCfg = resolveProviderFromKey('AQ.TestKey123', { GEMINI_MODEL: 'gemini-3.5-flash-lite' });
  assert.equal(gemAqCfg.provider, 'gemini');
  assert.equal(gemAqCfg.model, 'gemini-3.5-flash-lite');
  assert.match(gemAqCfg.endpoint, /gemini-3\.5-flash-lite:generateContent$/);
});
