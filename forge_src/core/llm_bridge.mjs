/**
 * Provider-agnostic LLM extraction & grounded synthesis bridge (zero @forge/* imports).
 * Supports Covexcode (OpenAI-compatible /chat/completions) and Google Gemini 2.5 Flash,
 * with clean fallback when no API key is present.
 */

export function resolveProviderFromKey(apiKey, env = {}) {
  const key = String(apiKey || '').trim();
  const covexKey = key.startsWith('bx-') ? key : !key ? String(env.COVEXCODE_API_KEY || '').trim() : '';
  const geminiKey = key.startsWith('AIza') ? key : !key ? String(env.GEMINI_API_KEY || '').trim() : '';

  if (covexKey) {
    return {
      provider: 'covexcode',
      apiKey: covexKey,
      endpoint: String(env.COVEXCODE_ENDPOINT || 'https://llm.covexcode.com/v1').replace(/\/+$/, ''),
      model: String(env.COVEXCODE_MODEL || 'deepseek-v4-flash'),
    };
  }
  if (geminiKey) {
    return {
      provider: 'gemini',
      apiKey: geminiKey,
      endpoint: 'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent',
      model: String(env.GEMINI_MODEL || 'gemini-2.5-flash'),
    };
  }
  return null;
}

export async function extractStructuredWithLlm({
  filename = 'upload.txt',
  textFallback = '',
  base64Image = null,
  mimeType = 'image/png',
  apiKey = '',
  env = {},
  fetchFn = globalThis.fetch,
}) {
  const cfg = resolveProviderFromKey(apiKey, env);
  if (!cfg || !fetchFn) return null;

  const prompt =
    'You are extracting legal/policy/claim clauses from a document or image.\n' +
    'Return ONLY valid JSON matching this schema:\n' +
    '{"verbatim_text": "full clean text preserving headings and paragraphs", ' +
    '"claimId": "string or null", "summary": "string", "amount": "string or null", ' +
    '"crossBorder": false, "phiPresent": false, "missingControls": ["ControlTag"], ' +
    '"clauses": [{"id": "CLAUSE-1", "title": "immediate section heading", ' +
    '"effect": "ALLOW|DENY|REQUIRE", "actors": ["PascalCaseActor"], ' +
    '"actions": ["PascalCaseAction"], "requires": ["ConditionTag"], ' +
    '"unless": ["ExceptionTag"], "overrides": ["TargetClauseId"], ' +
    '"verbatim_quote": "exact quote of the clause", "section": "immediate heading directly above this clause", ' +
    '"line_start": 1, "line_end": 1}]}\n' +
    'Rules: Do NOT turn standalone section titles into clauses. ' +
    'If a prohibition says "without obtaining consent", add "ObtainingConsent" to "unless". ' +
    'Never invent rules not present in the document.';

  try {
    if (cfg.provider === 'covexcode') {
      const userContent = base64Image
        ? [
            { type: 'text', text: `${prompt}\nFilename: ${filename}\nText:\n${textFallback.slice(0, 8000)}` },
            { type: 'image_url', image_url: { url: `data:${mimeType};base64,${base64Image}` } },
          ]
        : `${prompt}\nFilename: ${filename}\nText:\n${textFallback.slice(0, 8000)}`;

      const res = await fetchFn(`${cfg.endpoint}/chat/completions`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${cfg.apiKey}`,
        },
        body: JSON.stringify({
          model: cfg.model,
          messages: [
            { role: 'system', content: 'Return valid JSON only.' },
            { role: 'user', content: userContent },
          ],
          response_format: { type: 'json_object' },
          temperature: 0.1,
        }),
        signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(4500) : undefined,
      });
      if (!res.ok) return null;
      const data = await res.json();
      const rawText = data?.choices?.[0]?.message?.content ?? '{}';
      return {
        provider: `${cfg.provider}:${cfg.model}`,
        extracted: JSON.parse(rawText),
      };
    }

    if (cfg.provider === 'gemini') {
      const parts = [{ text: `${prompt}\nFilename: ${filename}` }];
      if (textFallback) parts.push({ text: `Document text:\n${textFallback.slice(0, 8000)}` });
      if (base64Image) parts.push({ inline_data: { mime_type: mimeType, data: base64Image } });

      const res = await fetchFn(`${cfg.endpoint}?key=${encodeURIComponent(cfg.apiKey)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          contents: [{ parts }],
          generationConfig: { responseMimeType: 'application/json' },
        }),
        signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(4500) : undefined,
      });
      if (!res.ok) return null;
      const data = await res.json();
      const rawText = data?.candidates?.[0]?.content?.parts?.[0]?.text ?? '{}';
      return {
        provider: `${cfg.provider}:${cfg.model}`,
        extracted: JSON.parse(rawText),
      };
    }
  } catch {
    return null;
  }
  return null;
}

export async function synthesizeGroundedAnswer({
  question,
  verdict,
  apiKey = '',
  env = {},
  fetchFn = globalThis.fetch,
}) {
  const cfg = resolveProviderFromKey(apiKey, env);
  if (!cfg || !fetchFn) return null;

  const contextJson = JSON.stringify({
    issueKey: verdict.issueKey,
    verdict: verdict.verdict,
    confidenceScore: verdict.confidenceScore,
    governingClause: verdict.governingClause,
    missingControls: verdict.missingControls,
    controlOwners: verdict.controlOwners,
    overrideChain: verdict.overrideChain,
  });

  try {
    if (cfg.provider === 'covexcode') {
      const res = await fetchFn(`${cfg.endpoint}/chat/completions`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${cfg.apiKey}`,
        },
        body: JSON.stringify({
          model: cfg.model,
          messages: [
            {
              role: 'system',
              content:
                'You are VerdictGraph Compliance Officer. Answer concisely in 2-3 sentences using ONLY the provided grounded JSON. Cite exact clause IDs, source lines, and missing controls.',
            },
            {
              role: 'user',
              content: `Question: ${question}\nGrounded Verdict JSON:\n${contextJson}`,
            },
          ],
          temperature: 0.1,
        }),
        signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(4500) : undefined,
      });
      if (!res.ok) return null;
      const data = await res.json();
      const text = data?.choices?.[0]?.message?.content?.trim();
      return text ? { provider: `${cfg.provider}:${cfg.model}`, answer: text } : null;
    }

    if (cfg.provider === 'gemini') {
      const res = await fetchFn(`${cfg.endpoint}?key=${encodeURIComponent(cfg.apiKey)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          contents: [
            {
              parts: [
                {
                  text: `Answer concisely using ONLY this grounded VerdictGraph JSON and cite exact clause IDs:\nQuestion: ${question}\nJSON:\n${contextJson}`,
                },
              ],
            },
          ],
        }),
        signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(4500) : undefined,
      });
      if (!res.ok) return null;
      const data = await res.json();
      const text = data?.candidates?.[0]?.content?.parts?.[0]?.text?.trim();
      return text ? { provider: `${cfg.provider}:${cfg.model}`, answer: text } : null;
    }
  } catch {
    return null;
  }
  return null;
}
