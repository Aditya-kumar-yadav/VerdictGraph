import assert from 'node:assert/strict';
import test from 'node:test';
import {
  buildJiraVerdictAdf,
  clausesFromLlmExtraction,
  computeSha256,
  extractClausesDeterministic,
  groupSubClauses,
  inferClaimFromJiraIssue,
  normalizeOcrSpacing,
  normalizeUploadedClaim,
  passesOcrQualityGate,
  stripConfluenceStorageHtml,
  verifyCitationsFailClosed,
  verifyLlmClausesAgainstSource,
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
  selectRichestScenarioFocus,
  solveMinimalSafeguardSet,
  toCanonicalKey,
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

test('Pillar 1 & 2 edge cases: OCR spacing/IDs, inactive DENY trigger, POL-4.4 overrides POL-4.3, and conflict/citation gates', () => {
  // 1. Restore OCR spacing around parens & preserve explicit POL-4.3 ID without hallucinating VerifiedProvider
  const spaced = normalizeOcrSpacing('ClausePOL-4.3(EUDATAEXPORT): Contractors shall not export GDPR data without DPA_EXECUTED.');
  assert.match(spaced, /^Clause POL-4\.3 \(EUDATAEXPORT\):/);
  const parsedPol = extractClausesDeterministic({ filename: 'EU_Policy.pdf', text: spaced });
  assert.equal(parsedPol.clauses[0].id, 'POL-4.3');
  assert.equal(parsedPol.clauses[0].actor, 'Contractor');
  assert.equal(parsedPol.clauses[0].whenControls.includes('RegionIsEU'), true);
  assert.equal(parsedPol.clauses[0].requiredControls.includes('DPA_EXECUTED'), true);
  assert.equal(passesOcrQualityGate(spaced), true);
  assert.equal(passesOcrQualityGate("sEcURrry POLICY ROCKETLAWYER' Le..."), false);

  // Neutral document with no known actor/control sets Unspecified & [] (zero fake defaults)
  const neutralClaim = normalizeUploadedClaim({
    filename: 'notes.txt',
    text: 'Quarterly workspace planning memo for internal review.',
    geminiJson: null,
  });
  assert.equal(neutralClaim.claim.actor, 'Unspecified');
  assert.equal(neutralClaim.claim.action, 'Unspecified');
  assert.deepEqual(neutralClaim.claim.evidenceFlags, []);

  // 2. Inactive DENY rule when RegionIsEU trigger is OFF; multi-hop override POL-4.4 -> POL-4.3 flips DENIED <-> ALLOWED
  const gdprClauses = [
    {
      id: 'POL-4.1',
      title: 'Baseline Export Permission',
      sourceDoc: 'Global.md',
      lineRange: 'L1-L4',
      verbatimQuote: 'Contractors may export analytics metrics.',
      actor: 'Contractor',
      actors: ['Contractor'],
      action: 'EXPORT_PII',
      actions: ['EXPORT_PII'],
      effect: 'ALLOW',
      priority: 40,
      requiredControls: [],
      whenControls: [],
      unlessControls: [],
    },
    {
      id: 'POL-4.3',
      title: 'EU Data Export Prohibition',
      sourceDoc: 'EU_GDPR.md',
      lineRange: 'L10-L14',
      verbatimQuote: 'When RegionIsEU, Contractors shall not export EU PII.',
      actor: 'Contractor',
      actors: ['Contractor'],
      action: 'EXPORT_PII',
      actions: ['EXPORT_PII'],
      effect: 'DENY',
      priority: 80,
      requiredControls: [],
      whenControls: ['RegionIsEU'],
      unlessControls: [],
    },
    {
      id: 'POL-4.4',
      title: 'CISO & DPA Override',
      sourceDoc: 'EU_Exception.md',
      lineRange: 'L2-L8',
      verbatimQuote: 'Contractors may export EU PII with WrittenCISOApproval and DPA_EXECUTED, overriding POL-4.3.',
      actor: 'Contractor',
      actors: ['Contractor'],
      action: 'EXPORT_PII',
      actions: ['EXPORT_PII'],
      effect: 'ALLOW',
      priority: 115,
      requiredControls: ['WrittenCISOApproval', 'DPA_EXECUTED'],
      whenControls: ['RegionIsEU'],
      unlessControls: [],
    },
  ];
  const gdprEdges = [
    { id: 'e-ov-43', from: 'POL-4.3', to: 'POL-4.1', type: 'OVERRIDES', label: 'EU GDPR overrides baseline' },
    { id: 'e-ov-44', from: 'POL-4.4', to: 'POL-4.3', type: 'OVERRIDES', label: 'Safeguard override' },
  ];

  // RegionIsEU OFF -> POL-4.3 & POL-4.4 are inactive -> POL-4.1 ALLOW wins, ZERO DENIED wires
  const euOff = evaluateClaim(
    { issueKey: 'EU-0', actor: 'Contractor', action: 'EXPORT_PII', evidenceFlags: [] },
    gdprClauses,
    gdprEdges,
  );
  assert.equal(euOff.verdict, 'ALLOWED');
  assert.equal(euOff.inactiveClauses.some((c) => c.id === 'POL-4.3'), true);
  assert.equal(euOff.winningClauses.some((c) => c.id === 'POL-4.3'), false);

  // RegionIsEU ON, safeguards OFF -> POL-4.3 overrides check -> DENIED (missing WrittenCISOApproval, DPA_EXECUTED)
  const euBlocked = evaluateClaim(
    { issueKey: 'EU-1', actor: 'Contractor', action: 'EXPORT_PII', evidenceFlags: ['RegionIsEU'] },
    gdprClauses,
    gdprEdges,
  );
  assert.equal(euBlocked.verdict, 'DENIED');
  assert.deepEqual(euBlocked.missingControls, ['WrittenCISOApproval', 'DPA_EXECUTED']);
  assert.equal(euBlocked.overriddenClauseIds.includes('POL-4.3'), false);

  // RegionIsEU ON + WrittenCISOApproval + DPA_EXECUTED ON -> POL-4.4 overrides & strikes through POL-4.3 -> ALLOWED
  const euAllowed = evaluateClaim(
    {
      issueKey: 'EU-2',
      actor: 'Contractor',
      action: 'EXPORT_PII',
      evidenceFlags: ['RegionIsEU', 'WrittenCISOApproval', 'DPA_EXECUTED'],
    },
    gdprClauses,
    gdprEdges,
  );
  assert.equal(euAllowed.verdict, 'ALLOWED');
  assert.equal(euAllowed.overriddenClauseIds.includes('POL-4.3'), true);

  // 3. True AMBIGUOUS_CONFLICT when equal ALLOW vs DENY fire with NO OVERRIDES edge
  const conflictingClauses = [
    { ...gdprClauses[0], id: 'C-ALLOW', priority: 50 },
    { ...gdprClauses[1], id: 'C-DENY', priority: 50, whenControls: [] },
  ];
  const conflictRes = evaluateClaim(
    { issueKey: 'CONF-1', actor: 'Contractor', action: 'EXPORT_PII', evidenceFlags: [] },
    conflictingClauses,
    [],
  );
  assert.equal(conflictRes.verdict, 'AMBIGUOUS_CONFLICT');

  // 4. Fail-closed citation verifier rejects non-existent cited clause ID
  const ghostVerdict = structuredClone(euAllowed);
  ghostVerdict.governingClause = { ...gdprClauses[2], id: 'POL-GHOST-999' };
  const ghostCheck = verifyCitationsFailClosed(ghostVerdict, gdprClauses);
  assert.equal(ghostCheck.verified, false);
  assert.match(ghostCheck.errors[0], /does not exist/);
});

test('UUID filename replacement (ACME-POL-4.0-REV3) and ExternalContractor + ExportCustomerPII scenario', () => {
  const uuidDoc = `# ACME Partner Governance\nDocument ID: ACME-POL-4.0-REV3\n[POL-4.3] ExternalContractor shall not export customer PII under GDPR.`;
  const parsedUuid = extractClausesDeterministic({
    filename: '9f8d0702-fb88-4b4f-b3b0-a1b2c3d4e5f6.pdf',
    text: uuidDoc,
  });
  assert.equal(parsedUuid.clauses[0].sourceDoc, 'ACME-POL-4.0-REV3');
  assert.equal(parsedUuid.clauses[0].id, 'POL-4.3');
  assert.equal(parsedUuid.clauses[0].actor, 'ExternalContractor');

  // Scenario evaluation on SEED_CLAUSES for ExternalContractor + ExportCustomerPII:
  // 1) RegionIsEU OFF -> baseline POL-4.1 ALLOW
  const baseline = evaluateClaim(
    { issueKey: 'EXT-0', actor: 'ExternalContractor', action: 'ExportCustomerPII', evidenceFlags: [] },
    SEED_CLAUSES,
    SEED_EDGES,
  );
  assert.equal(baseline.verdict, 'ALLOWED');
  assert.equal(baseline.governingClause.id, 'POL-4.1');

  // 2) RegionIsEU ON without WrittenCISOApproval / DPA_EXECUTED -> DENIED by missing safeguards on POL-4.4
  const euDenied = evaluateClaim(
    { issueKey: 'EXT-1', actor: 'ExternalContractor', action: 'ExportCustomerPII', evidenceFlags: ['RegionIsEU'] },
    SEED_CLAUSES,
    SEED_EDGES,
  );
  assert.equal(euDenied.verdict, 'DENIED');
  assert.deepEqual(euDenied.missingControls, ['WrittenCISOApproval', 'DPA_EXECUTED']);
  assert.equal(euDenied.overriddenClauseIds.includes('POL-4.3'), false);

  // 3) Toggle WrittenCISOApproval + DPA_EXECUTED ON -> POL-4.4 overrides POL-4.3 -> ALLOWED!
  const euAllowed = evaluateClaim(
    {
      issueKey: 'EXT-2',
      actor: 'ExternalContractor',
      action: 'ExportCustomerPII',
      evidenceFlags: ['RegionIsEU', 'WrittenCISOApproval', 'DPA_EXECUTED'],
    },
    SEED_CLAUSES,
    SEED_EDGES,
  );
  assert.equal(euAllowed.verdict, 'ALLOWED');
  assert.equal(euAllowed.governingClause.id, 'POL-4.4');
  assert.equal(euAllowed.overriddenClauseIds.includes('POL-4.3'), true);
});

test('2-layer accuracy upgrades: groupSubClauses, legal override patterns, and post-LLM substring audit', () => {
  // 1. Sub-clauses (4.a, 4.b) merge into parent clause without becoming orphans
  const nestedDoc = [
    'POL-4.1: Contractors shall not access production billing.',
    '',
    'POL-4.2: Notwithstanding POL-4.1, Contractors may access billing only with:',
    '  4.a WrittenCISOApproval',
    '  4.b DPA_EXECUTED',
    '',
    'POL-4.3: Contractors shall not export data. Subject to POL-4.2 and NONEXISTENT-99.',
  ].join('\n');
  const grouped = groupSubClauses(nestedDoc);
  assert.match(grouped, /POL-4\.2:.*4\.a WrittenCISOApproval.*4\.b DPA_EXECUTED/);

  const parsed = extractClausesDeterministic({ filename: 'Nested_Policy.md', text: nestedDoc });
  assert.equal(parsed.clauses.length, 3);
  const p42 = parsed.clauses.find((c) => c.id === 'POL-4.2');
  assert.equal(p42.requiredControls.includes('CISO_SIGNOFF'), true);
  assert.equal(p42.requiredControls.includes('DPA_EXECUTED'), true);

  // 2. Legal override edges verified against existing clause IDs (NONEXISTENT-99 filtered out)
  const ovEdges = parsed.edges.filter((e) => e.type === 'OVERRIDES');
  assert.equal(ovEdges.some((e) => e.from === 'POL-4.2' && e.to === 'POL-4.1'), true);
  assert.equal(ovEdges.some((e) => e.from === 'POL-4.2' && e.to === 'POL-4.3'), true);
  assert.equal(ovEdges.some((e) => e.from === 'NONEXISTENT-99' || e.to === 'NONEXISTENT-99'), false);

  // 3. Post-LLM substring audit rejects hallucinated clauses
  const audit = verifyLlmClausesAgainstSource(
    [
      { id: 'POL-4.1', verbatimQuote: 'Contractors shall not access production billing.' },
      { id: 'FAKE-99', verbatimQuote: 'All interns may wire $50,000 without approval.' },
    ],
    nestedDoc,
  );
  assert.equal(audit.clauses.length, 1);
  assert.equal(audit.clauses[0].id, 'POL-4.1');
  assert.equal(audit.clauses[0].quoteVerified, true);
  assert.equal(audit.rejectedCount, 1);
});

test('universal clause ID extraction (MHS-9.1 vs CLAUSE-1) and 3-hop OVERRIDES chain across actions', () => {
  // 1. Section prefix never causes fallback CLAUSE-1
  const mhsDoc = [
    'Section 1: Clause MHS-9.1 (BASELINE PROHIBITION): ExternalContractor shall not access unmasked PHI.',
    'Section 1: Clause MHS-9.2 (CROSS-BORDER EXCEPTION): Notwithstanding MHS-9.1, ExternalContractor may export EU records with PHI_REDACTED and DPA_EXECUTED, unless LegalHoldActive.',
    'Section 1: Clause MHS-9.3 (EXECUTIVE GATE): Supersedes MHS-9.2; requires CISO_SIGNOFF and HSM_TOKENIZED.',
  ].join('\n\n');
  const parsed = extractClausesDeterministic({ filename: 'MHS-POL-9.0.png', text: mhsDoc });
  assert.deepEqual(parsed.clauses.map((c) => c.id), ['MHS-9.1', 'MHS-9.2', 'MHS-9.3']);

  // 2. Even if Vision LLM returns fallback id "CLAUSE-1", clausesFromLlmExtraction recovers "MHS-9.1"
  const vis = clausesFromLlmExtraction('MHS-POL-9.0.png', {
    clauses: [
      { id: 'CLAUSE-1', title: 'Clause MHS-9.1 (BASELINE PROHIBITION)', effect: 'DENY', actors: ['ExternalContractor'], actions: ['AccessUnmaskedPhi'], verbatim_quote: 'Clause MHS-9.1: ExternalContractor shall not access unmasked PHI.' },
      { id: 'MHS-9.2', title: 'Clause MHS-9.2 (EXCEPTION)', effect: 'ALLOW', actors: ['ExternalContractor'], actions: ['AccessUnmaskedPhi:Export'], requires: ['PHI_REDACTED', 'DPA_EXECUTED'], overrides: ['MHS-9.1'], verbatim_quote: 'Notwithstanding MHS-9.1, ExternalContractor may export.' },
      { id: 'MHS-9.3', title: 'Clause MHS-9.3 (EXECUTIVE GATE)', effect: 'REQUIRE', actors: ['ExternalContractor'], actions: ['AccessUnmaskedPhi:Release'], requires: ['CISO_SIGNOFF', 'HSM_TOKENIZED'], overrides: ['MHS-9.2'], verbatim_quote: 'Supersedes MHS-9.2; requires CISO_SIGNOFF and HSM_TOKENIZED.' },
    ],
  });
  assert.equal(vis.clauses[0].id, 'MHS-9.1');

  // 3. Evaluating on MHS-9.1's action (AccessUnmaskedPhi) pulls the full 3-hop OVERRIDES chain
  const ev = evaluateClaim({ issueKey: 'MHS-1', actor: 'ExternalContractor', action: 'AccessUnmaskedPhi', evidenceFlags: [] }, vis.clauses, vis.edges);
  assert.deepEqual(ev.activeClauses.map((c) => c.id).sort(), ['MHS-9.1', 'MHS-9.2', 'MHS-9.3']);
  assert.equal(ev.overrideChain.length >= 2, true);
});


test('scoped overrides, hierarchical action matching, unreachable guard pruning, and valid edge endpoints', () => {
  const vngClauses = [
    {
      id: 'VNG-1.1',
      title: 'Baseline External LLM Ban',
      sourceDoc: 'Vanguard_AI.pdf',
      lineRange: 'L1-L5',
      verbatimQuote: 'ExternalContractor shall not UseExternalLLM without CISO_SIGNOFF.',
      actor: 'ExternalContractor',
      actors: ['ExternalContractor'],
      action: 'UseExternalLLM',
      actions: ['UseExternalLLM'],
      effect: 'DENY',
      priority: 60,
      requiredControls: ['CISO_SIGNOFF'],
      whenControls: [],
      unlessControls: [],
      controls: [],
    },
    {
      id: 'VNG-1.2',
      title: 'Production Model Deployment Override',
      sourceDoc: 'Vanguard_AI.pdf',
      lineRange: 'L6-L12',
      verbatimQuote: 'Notwithstanding VNG-1.1, ExternalContractor may DeployModel with HSM_TOKENIZED.',
      actor: 'ExternalContractor',
      actors: ['ExternalContractor'],
      action: 'DeployModel',
      actions: ['DeployModel'],
      effect: 'ALLOW',
      priority: 115,
      requiredControls: ['HSM_TOKENIZED'],
      whenControls: [],
      unlessControls: [],
      controls: [],
    },
    {
      id: 'VNG-1.3',
      title: 'Unrelated Legacy Rule',
      sourceDoc: 'Legacy_Doc.pdf',
      lineRange: 'L1-L3',
      verbatimQuote: 'Vendors require LEGACY_AUDIT_TOKEN for ExportPII.',
      actor: 'Vendor',
      actors: ['Vendor'],
      action: 'ExportPII',
      actions: ['ExportPII'],
      effect: 'DENY',
      priority: 60,
      requiredControls: ['LEGACY_AUDIT_TOKEN'],
      whenControls: [],
      unlessControls: [],
      controls: [],
    },
  ];
  const vngEdges = [
    { id: 'e-ov', from: 'VNG-1.2', to: 'VNG-1.1', type: 'OVERRIDES' },
    { id: 'e-self', from: 'VNG-1.1', to: 'VNG-1.1', type: 'OVERRIDES' },
  ];

  // (a) Out-of-scope VNG-1.2 (DeployModel) must NOT override VNG-1.1 (UseExternalLLM)
  const evScoped = evaluateClaim(
    { issueKey: 'VNG-CHK-1', actor: 'ExternalContractor', action: 'UseExternalLLM', evidenceFlags: [] },
    vngClauses,
    vngEdges,
  );
  assert.equal(evScoped.verdict, 'DENIED');
  assert.equal(evScoped.overriddenClauseIds.includes('VNG-1.1'), false);
  assert.deepEqual(evScoped.activeClauses.map((c) => c.id), ['VNG-1.1']);

  // (b) Hierarchical/prefix action match works and prunes unrelated guards (LEGACY_AUDIT_TOKEN / HSM_TOKENIZED)
  const evPrefix = evaluateClaim(
    { issueKey: 'VNG-CHK-2', actor: 'ExternalContractor', action: 'UseExternalLLM:GPT4', evidenceFlags: [] },
    vngClauses,
    vngEdges,
  );
  assert.equal(evPrefix.verdict, 'DENIED');
  assert.deepEqual(evPrefix.requiredControls, ['CISO_SIGNOFF']);
  assert.equal(evPrefix.requiredControls.includes('LEGACY_AUDIT_TOKEN'), false);
  assert.equal(evPrefix.requiredControls.includes('HSM_TOKENIZED'), false);

  // (c) Every emitted overrideChain edge has both endpoints present in active/claim node set and no self-loops
  const validNodeIds = new Set(['VNG-CHK-2', ...evPrefix.activeClauses.map((c) => c.id)]);
  for (const hop of evPrefix.overrideChain) {
    assert.notEqual(hop.fromId, hop.toId);
    assert.equal(validNodeIds.has(hop.fromId), true);
    assert.equal(validNodeIds.has(hop.toId), true);
  }
});


test('zero matched rules yields NO_MATCH (never AMBIGUOUS_CONFLICT) and canonical PascalCase dropdown tokens match clauses', () => {
  const telemetryClauses = [
    {
      id: 'TEL-1',
      title: 'Telemetry Log Baseline',
      sourceDoc: 'Telemetry_Policy.pdf',
      lineRange: 'L1-L4',
      verbatimQuote: 'Verified providers shall not share telemetry logs without DPA_EXECUTED.',
      actor: 'verified_providers',
      actors: ['verified_providers'],
      action: 'share-telemetry-log',
      actions: ['share-telemetry-log'],
      effect: 'DENY',
      priority: 60,
      requiredControls: ['DPA_EXECUTED'],
      whenControls: [],
      unlessControls: [],
      controls: [],
    },
    {
      id: 'TEL-2',
      title: 'Telemetry Log Exception',
      sourceDoc: 'Telemetry_Policy.pdf',
      lineRange: 'L5-L9',
      verbatimQuote: 'Notwithstanding TEL-1, VerifiedProvider may ShareTelemetryLogs with CISO_SIGNOFF.',
      actor: 'VerifiedProvider',
      actors: ['VerifiedProvider'],
      action: 'ShareTelemetryLogs',
      actions: ['ShareTelemetryLogs'],
      effect: 'ALLOW',
      priority: 115,
      requiredControls: ['CISO_SIGNOFF'],
      whenControls: [],
      unlessControls: [],
      controls: [],
    },
  ];
  const telemetryEdges = [{ id: 'e-tel', from: 'TEL-2', to: 'TEL-1', type: 'OVERRIDES' }];

  const noMatch = evaluateClaim(
    { issueKey: 'TEL-0', actor: 'UnknownGuest', action: 'DeleteDatabase', evidenceFlags: [] },
    telemetryClauses,
    telemetryEdges,
  );
  assert.equal(noMatch.verdict, 'NO_MATCH');
  assert.deepEqual(noMatch.conflicts, []);
  assert.deepEqual(noMatch.missingControls, []);

  assert.equal(toCanonicalKey('VerifiedProvider'), toCanonicalKey('verified_providers'));
  assert.equal(toCanonicalKey('ShareTelemetryLogs'), toCanonicalKey('share-telemetry-log'));

  const matched = evaluateClaim(
    { issueKey: 'TEL-CHK', actor: 'VerifiedProvider', action: 'ShareTelemetryLogs', evidenceFlags: [] },
    telemetryClauses,
    telemetryEdges,
  );
  assert.equal(matched.verdict, 'DENIED');
  assert.deepEqual(matched.activeClauses.map((c) => c.id).sort(), ['TEL-1', 'TEL-2']);

  const best = selectRichestScenarioFocus(telemetryClauses, telemetryEdges);
  assert.equal(toCanonicalKey(best.actor), 'verifiedprovider');
  assert.equal(toCanonicalKey(best.action), 'sharetelemetrylog');
});


test('REQUIRE clause with empty requires synthesizes attestation guard and Gemini retries transient 429', async () => {
  const reqClauses = [
    {
      id: 'POLICY-1',
      title: 'Mandatory Vendor Attestation',
      sourceDoc: 'Vendor_Policy.pdf',
      lineRange: 'L1-L3',
      verbatimQuote: 'ExternalContractor shall comply with Vendor_Policy attestation.',
      actor: 'ExternalContractor',
      actors: ['ExternalContractor'],
      action: 'UseExternalLLM',
      actions: ['UseExternalLLM'],
      effect: 'REQUIRE',
      priority: 60,
      requiredControls: [],
      whenControls: [],
      unlessControls: [],
      controls: [],
    },
  ];
  const blocked = evaluateClaim(
    { issueKey: 'REQ-1', actor: 'ExternalContractor', action: 'UseExternalLLM', evidenceFlags: [] },
    reqClauses,
    [],
  );
  assert.equal(blocked.verdict, 'DENIED');
  assert.deepEqual(blocked.missingControls, ['POLICY_1_ATTESTED']);

  const permitted = evaluateClaim(
    { issueKey: 'REQ-2', actor: 'ExternalContractor', action: 'UseExternalLLM', evidenceFlags: ['POLICY_1_ATTESTED'] },
    reqClauses,
    [],
  );
  assert.equal(permitted.verdict, 'ALLOWED');
  assert.deepEqual(permitted.missingControls, []);

  let calls = 0;
  const retryOut = await extractStructuredWithLlm({
    filename: 'retry.pdf',
    textFallback: 'Policy text',
    env: { GEMINI_API_KEY: 'AIzaTestKey', GEMINI_MODEL: 'gemini-3.5-flash-lite' },
    fetchFn: async () => {
      calls += 1;
      if (calls === 1) return { ok: false, status: 429, json: async () => ({}) };
      return {
        ok: true,
        status: 200,
        json: async () => ({
          candidates: [{ content: { parts: [{ text: '{"clauses":[{"id":"R-1","effect":"DENY","actors":["Vendor"],"actions":["Export"],"requires":["CISO_SIGNOFF"],"verbatim_quote":"Policy text"}]}' }] } }],
        }),
      };
    },
  });
  assert.equal(calls, 2);
  assert.equal(retryOut.extracted.clauses[0].id, 'R-1');
});


test('identical buffers share SHA-256 key and numbered prose groups cleanly with unless/written guards', () => {
  const buf = Buffer.from('%PDF-1.4\n1. ExternalContractor must agree formally in writing before access.', 'utf8');
  const first = extractClausesDeterministic({ filename: 'policy.pdf', text: buf.toString('utf8') });
  const duplicate = extractClausesDeterministic({ filename: 'policy (1).pdf', text: buf.toString('utf8') });
  assert.equal(computeSha256(buf), first.sha256);
  assert.equal(first.sha256, duplicate.sha256);

  const numberedProse = [
    '1. ExternalContractor shall not export customer records. All transfers remain logged unless a formal agreement has been made.',
    '2. Vendors must agree formally in writing before accessing telemetry.',
  ].join(' ');
  const parsed = extractClausesDeterministic({ filename: 'prose.pdf', text: numberedProse });
  assert.equal(parsed.clauses.length, 2);
  assert.equal(/^\d+\./.test(parsed.clauses[0].title), false);
  assert.equal(/^\d+\./.test(parsed.clauses[1].title), false);
  assert.equal(parsed.clauses[0].unlessControls.includes('FormalAgreementApproved'), true);
  assert.equal(parsed.clauses[1].requiredControls.includes('WrittenAgreement'), true);
});
