import api, { route } from '@forge/api';
import { kvs } from '@forge/kvs';
import Resolver from '@forge/resolver';
import {
  extractStructuredWithLlm,
  synthesizeGroundedAnswer,
} from './core/llm_bridge.mjs';
import {
  buildJiraVerdictAdf,
  clausesFromLlmExtraction,
  computeSha256,
  extractClausesDeterministic,
  inferClaimFromJiraIssue,
  normalizeUploadedClaim,
  stripConfluenceStorageHtml,
  verifyCitationsFailClosed,
} from './core/document_parser.mjs';
import {
  SEED_CLAIMS,
  SEED_CLAUSES,
  SEED_EDGES,
  TEAMWORK_OWNER_MAP,
  WHATIF_CONTROLS,
  auditPolicyConflicts,
  buildAuditMemo,
  compareActors,
  compareFlatRagVsGraph,
  evaluateClaim,
  runBenchmark24,
  traceOverrides,
} from './core/graph_evaluator.mjs';

const KVS_CLAIMS = 'vg:claims:v2';
const KVS_CLAUSES = 'vg:clauses:v2';
const KVS_EDGES = 'vg:edges:v2';

async function loadState() {
  try {
    const [claims, clauses, edges] = await Promise.all([
      kvs.get(KVS_CLAIMS),
      kvs.get(KVS_CLAUSES),
      kvs.get(KVS_EDGES),
    ]);
    return {
      claims: claims?.length ? claims : structuredClone(SEED_CLAIMS),
      clauses: clauses?.length ? clauses : structuredClone(SEED_CLAUSES),
      edges: edges?.length ? edges : structuredClone(SEED_EDGES),
    };
  } catch {
    return {
      claims: structuredClone(SEED_CLAIMS),
      clauses: structuredClone(SEED_CLAUSES),
      edges: structuredClone(SEED_EDGES),
    };
  }
}

async function persistState({ claims, clauses, edges }) {
  try {
    await Promise.all([
      claims ? kvs.set(KVS_CLAIMS, claims) : Promise.resolve(),
      clauses ? kvs.set(KVS_CLAUSES, clauses) : Promise.resolve(),
      edges ? kvs.set(KVS_EDGES, edges) : Promise.resolve(),
    ]);
  } catch {
    // Safe outside Forge runtime
  }
}

/**
 * Fetches live Confluence pages via api.asUser() and compiles policy clauses/edges.
 */
async function syncLiveConfluencePolicies(state) {
  let syncedPages = 0;
  let newClauses = 0;
  const existingIds = new Set(state.clauses.map((c) => c.id));
  const existingEdgeKeys = new Set(state.edges.map((e) => `${e.from}->${e.to}:${e.type}`));

  try {
    const res = await api
      .asUser()
      .requestConfluence(route`/wiki/api/v2/pages?limit=15&body-format=storage`);
    if (res.ok) {
      const payload = await res.json();
      const pages = payload?.results ?? [];
      for (const page of pages) {
        const html = page?.body?.storage?.value ?? '';
        const text = stripConfluenceStorageHtml(html);
        if (!text) continue;
        syncedPages += 1;
        const parsed = extractClausesDeterministic({
          filename: `${page.title || `Confluence-${page.id}`}.confluence`,
          text,
          ownerName: page.ownerId || 'Confluence Policy Owner',
          ownerTeam: 'Confluence Space Governance',
        });
        for (const cl of parsed.clauses) {
          if (!existingIds.has(cl.id)) {
            existingIds.add(cl.id);
            state.clauses.push({ ...cl, confluencePageId: String(page.id) });
            newClauses += 1;
          }
        }
        for (const ed of parsed.edges) {
          const k = `${ed.from}->${ed.to}:${ed.type}`;
          if (!existingEdgeKeys.has(k)) {
            existingEdgeKeys.add(k);
            state.edges.push(ed);
          }
        }
      }
      if (newClauses > 0) {
        await persistState({ clauses: state.clauses, edges: state.edges });
      }
    }
  } catch {
    // Outside Confluence permission scope or local preview
  }

  return { syncedPages, newClauses };
}

/**
 * Queries Jira REST API + Teamwork Graph strictly via api.asUser() to pull
 * live issue metadata, attachments, and real Jira user avatars/accountIds.
 */
async function resolveTeamworkContext(issueKey) {
  let jiraIssue = null;
  let inferredClaim = null;
  let teamworkGraphActive = false;
  let currentUser = null;
  const extraOwners = {};

  try {
    const meRes = await api.asUser().requestJira(route`/rest/api/3/myself`);
    if (meRes.ok) {
      currentUser = await meRes.json();
      extraOwners.PHI_REDACTED = {
        ownerName: currentUser.displayName,
        accountId: currentUser.accountId,
        avatarUrl: currentUser.avatarUrls?.['24x24'] ?? null,
      };
    }
  } catch {
    // Outside Atlassian runtime
  }

  try {
    const issueRes = await api
      .asUser()
      .requestJira(
        route`/rest/api/3/issue/${issueKey}?fields=summary,description,status,labels,assignee,creator,attachment,project`,
      );
    if (issueRes.ok) {
      jiraIssue = await issueRes.json();
      inferredClaim = inferClaimFromJiraIssue(issueKey, jiraIssue);
      const assignee = jiraIssue?.fields?.assignee;
      if (assignee?.displayName) {
        extraOwners.CISO_SIGNOFF = {
          ownerName: assignee.displayName,
          accountId: assignee.accountId,
          avatarUrl: assignee.avatarUrls?.['24x24'] ?? null,
        };
      }
      const creator = jiraIssue?.fields?.creator;
      if (creator?.displayName) {
        extraOwners.DPA_EXECUTED = {
          ownerName: creator.displayName,
          accountId: creator.accountId,
          avatarUrl: creator.avatarUrls?.['24x24'] ?? null,
        };
      }
    }
  } catch {
    // Seeded demo issue key not yet created in Jira
  }

  try {
    const gqlRes = await api.asUser().requestGraph(
      `query VerdictTeamworkOwners($key: String!) {
        jira {
          issueByKey(key: $key) {
            key
            summary
          }
        }
      }`,
      { key: issueKey },
    );
    teamworkGraphActive = gqlRes.ok;
  } catch {
    // Teamwork Graph EAP fallback
  }

  return {
    jiraIssue,
    inferredClaim,
    currentUser: currentUser?.displayName ?? null,
    currentUserAvatar: currentUser?.avatarUrls?.['24x24'] ?? null,
    teamworkGraphActive,
    ownerDirectory: { ...TEAMWORK_OWNER_MAP, ...extraOwners },
    extraOwners,
  };
}

async function postCommentToJiraIssue(issueKey, verdictResult, citationCheck) {
  const adfPayload = buildJiraVerdictAdf(verdictResult, citationCheck);
  try {
    const res = await api.asUser().requestJira(route`/rest/api/3/issue/${issueKey}/comment`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(adfPayload),
    });
    if (res.ok) {
      const created = await res.json();
      return { posted: true, commentId: created.id, issueKey };
    }
    return { posted: false, status: res.status, issueKey };
  } catch (err) {
    return { posted: false, error: err?.message ?? 'Jira write-back unavailable locally', issueKey };
  }
}

async function createJiraRemediationSubtask(issueKey, verdictResult, teamwork, controlOverride) {
  const targetControl =
    controlOverride || verdictResult.missingControls?.[0] || 'CISO_SIGNOFF';
  const ownerMeta =
    verdictResult.controlOwners?.find((o) => o.control === targetControl) ??
    teamwork.ownerDirectory?.[targetControl] ??
    { ownerName: 'Security Lead', role: 'Compliance Owner' };

  const projectKey =
    teamwork.jiraIssue?.fields?.project?.key || issueKey.split('-')[0] || 'CLM';
  const summary = `Obtain ${targetControl} for ${issueKey} (${ownerMeta.ownerName})`;

  try {
    const fields = {
      project: { key: projectKey },
      summary,
      issuetype: { name: teamwork.jiraIssue ? 'Sub-task' : 'Task' },
      description: {
        type: 'doc',
        version: 1,
        content: [
          {
            type: 'paragraph',
            content: [
              {
                type: 'text',
                text: `VerdictGraph flagged ${issueKey} as ${verdictResult.verdict} (${verdictResult.confidenceScore}%). Missing control: ${targetControl}. Governing clause: ${verdictResult.governingClause?.id ?? 'N/A'}.`,
              },
            ],
          },
        ],
      },
    };
    if (teamwork.jiraIssue?.key) {
      fields.parent = { key: teamwork.jiraIssue.key };
    }
    if (ownerMeta.accountId) {
      fields.assignee = { accountId: ownerMeta.accountId };
    }

    let res = await api.asUser().requestJira(route`/rest/api/3/issue`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ fields }),
    });
    // Fallback to standard Task if Sub-task issue type isn't configured in project
    if (!res.ok && fields.issuetype.name === 'Sub-task') {
      delete fields.parent;
      fields.issuetype = { name: 'Task' };
      res = await api.asUser().requestJira(route`/rest/api/3/issue`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ fields }),
      });
    }
    if (res.ok) {
      const created = await res.json();
      return { created: true, subtaskKey: created.key, summary, assignee: ownerMeta.ownerName };
    }
    return { created: false, status: res.status, summary };
  } catch (err) {
    return { created: false, error: err?.message ?? 'Jira sub-task API unavailable locally', summary };
  }
}

const resolver = new Resolver();

resolver.define('getWorkspaceData', async (req) => {
  const state = await loadState();
  const confluenceSync = await syncLiveConfluencePolicies(state);
  const issueKey = req.payload?.issueKey ?? req.context?.extension?.issue?.key ?? state.claims[0].issueKey;
  const teamwork = await resolveTeamworkContext(issueKey);

  // If opened inside a real Jira issue, prefer the live inferred Jira issue payload!
  const storedClaim = state.claims.find((c) => c.issueKey === issueKey);
  const activeClaim = teamwork.inferredClaim
    ? {
        ...teamwork.inferredClaim,
        evidenceFlags: Array.from(
          new Set([...(storedClaim?.evidenceFlags ?? []), ...teamwork.inferredClaim.evidenceFlags]),
        ),
      }
    : storedClaim ?? state.claims[0];

  const verdict = evaluateClaim(activeClaim, state.clauses, state.edges, teamwork.extraOwners);
  const citationCheck = verifyCitationsFailClosed(verdict, state.clauses);
  const differential = compareFlatRagVsGraph(activeClaim, state.clauses, state.edges);
  const conflicts = auditPolicyConflicts(state.clauses, state.edges, 10);
  const benchmark = runBenchmark24();

  return {
    claims: state.claims,
    clauses: state.clauses,
    edges: state.edges,
    activeClaim,
    verdict,
    citationCheck,
    differential,
    conflicts,
    benchmark,
    confluenceSync,
    whatIfControls: WHATIF_CONTROLS,
    teamwork,
    extensionType: req.context?.extension?.type ?? 'jira:globalPage',
  };
});

resolver.define('syncConfluencePolicies', async () => {
  const state = await loadState();
  const sync = await syncLiveConfluencePolicies(state);
  return { ...sync, totalClauses: state.clauses.length };
});

resolver.define('toggleControl', async (req) => {
  const { issueKey, control } = req.payload ?? {};
  const state = await loadState();
  let idx = state.claims.findIndex((c) => c.issueKey === issueKey);
  const teamwork = await resolveTeamworkContext(issueKey);
  if (idx < 0) {
    state.claims.unshift(teamwork.inferredClaim ?? { ...SEED_CLAIMS[0], issueKey });
    idx = 0;
  }

  const target = state.claims[idx];
  const current = new Set(target.evidenceFlags ?? []);
  if (current.has(control)) {
    current.delete(control);
  } else {
    current.add(control);
  }

  state.claims[idx] = { ...target, evidenceFlags: Array.from(current) };
  await persistState({ claims: state.claims });

  const verdict = evaluateClaim(state.claims[idx], state.clauses, state.edges, teamwork.extraOwners);
  const citationCheck = verifyCitationsFailClosed(verdict, state.clauses);
  const differential = compareFlatRagVsGraph(state.claims[idx], state.clauses, state.edges);

  return { activeClaim: state.claims[idx], verdict, citationCheck, differential };
});

resolver.define('simulateMinimalFix', async (req) => {
  const { issueKey } = req.payload ?? {};
  const state = await loadState();
  const idx = state.claims.findIndex((c) => c.issueKey === issueKey);
  if (idx < 0) throw new Error(`Claim ${issueKey} not found`);

  const initial = evaluateClaim(state.claims[idx], state.clauses, state.edges);
  const merged = Array.from(new Set([...(state.claims[idx].evidenceFlags ?? []), ...initial.minimalSafeguardSet]));
  state.claims[idx] = { ...state.claims[idx], evidenceFlags: merged };
  await persistState({ claims: state.claims });

  const verdict = evaluateClaim(state.claims[idx], state.clauses, state.edges);
  const citationCheck = verifyCitationsFailClosed(verdict, state.clauses);
  return { activeClaim: state.claims[idx], verdict, citationCheck, appliedSafeguards: initial.minimalSafeguardSet };
});

resolver.define('postVerdictToJira', async (req) => {
  const issueKey = String(req.payload?.issueKey ?? req.context?.extension?.issue?.key ?? 'CLM-101');
  const state = await loadState();
  const teamwork = await resolveTeamworkContext(issueKey);
  const claim = teamwork.inferredClaim ?? state.claims.find((c) => c.issueKey === issueKey) ?? state.claims[0];
  const verdict = evaluateClaim(claim, state.clauses, state.edges, teamwork.extraOwners);
  const citationCheck = verifyCitationsFailClosed(verdict, state.clauses);
  return postCommentToJiraIssue(issueKey, verdict, citationCheck);
});

resolver.define('createRemediationSubtask', async (req) => {
  const issueKey = String(req.payload?.issueKey ?? req.context?.extension?.issue?.key ?? 'CLM-101');
  const control = req.payload?.control;
  const state = await loadState();
  const teamwork = await resolveTeamworkContext(issueKey);
  const claim = teamwork.inferredClaim ?? state.claims.find((c) => c.issueKey === issueKey) ?? state.claims[0];
  const verdict = evaluateClaim(claim, state.clauses, state.edges, teamwork.extraOwners);
  return createJiraRemediationSubtask(issueKey, verdict, teamwork, control);
});

resolver.define('seedDemoData', async (req) => {
  const claims = structuredClone(SEED_CLAIMS);
  const clauses = structuredClone(SEED_CLAUSES);
  const edges = structuredClone(SEED_EDGES);
  await persistState({ claims, clauses, edges });

  let createdJiraKey = null;
  let createdConfluenceId = null;

  try {
    let projectKey = req.payload?.projectKey;
    if (!projectKey) {
      const projRes = await api.asUser().requestJira(route`/rest/api/3/project/search?maxResults=1`);
      if (projRes.ok) {
        const projData = await projRes.json();
        projectKey = projData?.values?.[0]?.key;
      }
    }

    if (projectKey) {
      const issueRes = await api.asUser().requestJira(route`/rest/api/3/issue`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          fields: {
            project: { key: projectKey },
            summary: 'CLM-101: Cross-border MRI & Oncology Claim ($4,200) — VerdictGraph Demo',
            issuetype: { name: 'Task' },
          },
        }),
      });
      if (issueRes.ok) {
        const issueData = await issueRes.json();
        createdJiraKey = issueData.key;
      }
    }

    const spaceRes = await api.asUser().requestConfluence(route`/wiki/api/v2/spaces?limit=1`);
    if (spaceRes.ok) {
      const spaceData = await spaceRes.json();
      const spaceId = spaceData?.results?.[0]?.id;
      if (spaceId) {
        const pageRes = await api.asUser().requestConfluence(route`/wiki/api/v2/pages`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            spaceId,
            status: 'current',
            title: `VerdictGraph Policy: HIPAA Privacy Addendum §9.3 (${Date.now()})`,
            body: {
              representation: 'storage',
              value: '<p>[PRIV-HIPAA-9.3] Any claim involving cross-border diagnostics overrides POL-INS-101 and shall require PHI_REDACTED, DPA_EXECUTED, and CISO_SIGNOFF.</p>',
            },
          }),
        });
        if (pageRes.ok) {
          const pageData = await pageRes.json();
          createdConfluenceId = pageData.id;
        }
      }
    }
  } catch {
    // KVS seed still succeeds cleanly even if site permissions limit creation
  }

  return { seeded: true, createdJiraKey, createdConfluenceId, count: claims.length };
});

resolver.define('extractClaimWithGemini', async (req) => {
  const {
    filename = 'upload.png',
    base64Image,
    mimeType = 'image/png',
    textFallback = '',
    geminiApiKey,
    apiKey,
  } = req.payload ?? {};
  const activeKey = apiKey || geminiApiKey || '';
  const sha = computeSha256(`${filename}:${textFallback}:${base64Image ? base64Image.slice(0, 64) : ''}`);

  try {
    const cached = await kvs.get(`vg:sha:${sha}`);
    if (cached) {
      return { ...cached, cacheHit: true };
    }
  } catch {
    // Ignore cache miss outside Forge
  }

  let llmOut = null;
  let parsedPolicy = { clauses: [], edges: [] };
  const isImage = Boolean(base64Image) || /\.(png|jpe?g|webp)$/i.test(filename);

  if (isImage && base64Image) {
    llmOut = await extractStructuredWithLlm({
      filename,
      textFallback,
      base64Image,
      mimeType,
      apiKey: activeKey,
      env: process.env,
      fetchFn: api.fetch,
    });
    parsedPolicy = clausesFromLlmExtraction(filename, llmOut?.extracted);
  }

  if (parsedPolicy.clauses.length === 0 && String(textFallback || '').trim()) {
    parsedPolicy = extractClausesDeterministic({ filename, text: textFallback });
  }

  if (parsedPolicy.clauses.length === 0 && !isImage && String(textFallback || '').trim()) {
    llmOut = await extractStructuredWithLlm({
      filename,
      textFallback,
      base64Image: null,
      mimeType: 'text/plain',
      apiKey: activeKey,
      env: process.env,
      fetchFn: api.fetch,
    });
    parsedPolicy = clausesFromLlmExtraction(filename, llmOut?.extracted);
  }

  const normalized = normalizeUploadedClaim({
    filename,
    text: textFallback || String(llmOut?.extracted?.verbatim_text || ''),
    geminiJson: llmOut?.extracted ?? null,
  });
  if (llmOut?.provider) normalized.mode = llmOut.provider;

  if (parsedPolicy.clauses.length === 0) {
    return {
      ok: false,
      detail: `Could not extract readable clauses from '${filename}'. Configure a working Vision API key or upload readable text.`,
    };
  }

  const state = await loadState();
  state.claims.unshift(normalized.claim);
  const existingIds = new Set(state.clauses.map((c) => c.id));
  parsedPolicy.clauses.forEach((c) => {
    if (!existingIds.has(c.id)) {
      existingIds.add(c.id);
      state.clauses.push(c);
    }
  });
  const existingEdgeKeys = new Set(state.edges.map((e) => `${e.from}->${e.to}:${e.type}`));
  parsedPolicy.edges.forEach((e) => {
    const k = `${e.from}->${e.to}:${e.type}`;
    if (!existingEdgeKeys.has(k)) {
      existingEdgeKeys.add(k);
      state.edges.push(e);
    }
  });
  await persistState({ claims: state.claims, clauses: state.clauses, edges: state.edges });

  const result = {
    ok: true,
    ...normalized,
    clauses: parsedPolicy.clauses,
    parsedClausesCount: parsedPolicy.clauses.length,
    cacheHit: false,
  };
  try {
    await kvs.set(`vg:sha:${sha}`, result);
  } catch {
    // Ignore outside Forge
  }
  return result;
});

resolver.define('solveQuery', async (req) => {
  const question = String(req.payload?.question ?? '');
  const issueKey = String(req.payload?.issueKey ?? 'CLM-101');
  const activeKey = String(req.payload?.apiKey || req.payload?.geminiApiKey || '');
  const { claims, clauses, edges } = await loadState();

  const compareMatch = question.match(/compare\s+([A-Za-z0-9_]+)\s+vs\.?\s+([A-Za-z0-9_]+)/i);
  if (compareMatch) {
    const cmp = compareActors(compareMatch[1], compareMatch[2], 'EXPORT_PII', ['PHI_REDACTED'], clauses, edges);
    return {
      mode: 'differential-comparison',
      question,
      comparison: cmp,
      answer: `${compareMatch[1]} -> ${cmp.actorA.verdict} (missing: ${cmp.actorA.missingControls.join(', ') || 'None'}) vs ${compareMatch[2]} -> ${cmp.actorB.verdict}.`,
    };
  }

  const claim = claims.find((c) => c.issueKey === issueKey) ?? claims[0];
  const verdict = evaluateClaim(claim, clauses, edges);
  const citationCheck = verifyCitationsFailClosed(verdict, clauses);
  const llm = await synthesizeGroundedAnswer({
    question,
    verdict,
    apiKey: activeKey,
    env: process.env,
    fetchFn: api.fetch,
  });

  return {
    mode: llm?.provider || 'deterministic-solver',
    question,
    verdict,
    citationCheck,
    answer:
      llm?.answer ||
      (verdict.verdict === 'ALLOWED'
        ? `${claim.issueKey} is ALLOWED (${verdict.confidenceScore}%) under ${verdict.governingClause?.id}.`
        : `${claim.issueKey} is ${verdict.verdict} (${verdict.confidenceScore}%) by ${verdict.governingClause?.id} (${verdict.governingClause?.sourceDoc}:${verdict.governingClause?.lineRange}). Missing minimal safeguards: ${verdict.minimalSafeguardSet.join(', ')}.`),
  };
});

resolver.define('exportAuditMemo', async (req) => {
  const issueKey = String(req.payload?.issueKey ?? 'CLM-101');
  const { claims, clauses, edges } = await loadState();
  const claim = claims.find((c) => c.issueKey === issueKey) ?? claims[0];
  const verdict = evaluateClaim(claim, clauses, edges);
  const citationCheck = verifyCitationsFailClosed(verdict, clauses);
  return { issueKey, markdown: buildAuditMemo(verdict, citationCheck), citationCheck };
});

export const handler = resolver.getDefinitions();

export async function actionHandler(event) {
  const actionKey = event.actionKey ?? event.action ?? 'evaluate-claim';
  const inputs = event.inputs ?? event.payload ?? {};
  const state = await loadState();

  if (actionKey === 'audit-policy-conflicts') {
    return auditPolicyConflicts(state.clauses, state.edges, inputs.limit ?? 10);
  }

  if (actionKey === 'trace-overrides') {
    return traceOverrides(String(inputs.clauseId ?? 'PRIV-HIPAA-9.3'), state.clauses, state.edges);
  }

  const issueKey = String(inputs.issueKey ?? 'CLM-101').toUpperCase();
  const teamwork = await resolveTeamworkContext(issueKey);
  const claim = teamwork.inferredClaim ?? state.claims.find((c) => c.issueKey === issueKey) ?? { ...state.claims[0], issueKey };
  const result = evaluateClaim(claim, state.clauses, state.edges, teamwork.extraOwners);
  const citationCheck = verifyCitationsFailClosed(result, state.clauses);

  if (actionKey === 'check-teamwork-owners') {
    return {
      issueKey,
      controlOwners: result.controlOwners,
      teamworkGraphActive: teamwork.teamworkGraphActive,
    };
  }

  if (actionKey === 'post-verdict-comment') {
    return postCommentToJiraIssue(issueKey, result, citationCheck);
  }

  if (actionKey === 'create-remediation-subtask') {
    return createJiraRemediationSubtask(issueKey, result, teamwork, inputs.control);
  }

  if (actionKey === 'export-audit-memo') {
    return { issueKey, markdown: buildAuditMemo(result, citationCheck), citationCheck };
  }

  return { ...result, citationCheck };
}
