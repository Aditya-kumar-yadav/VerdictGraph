/**
 * Provider-agnostic LLM extraction & grounded synthesis bridge (zero @forge/* imports).
 * Supports Covexcode (OpenAI-compatible /chat/completions) and Google Gemini 2.5 Flash,
 * with clean fallback when no API key is present.
 */

export function extractJsonObject(rawText = '') {
  const text = String(rawText || '').trim();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    // Strip ```json ... ``` fences or locate balanced JSON object
  }
  const fenced = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fenced) {
    try {
      return JSON.parse(fenced[1].trim());
    } catch {
      // Continue to balanced scan
    }
  }
  const start = text.indexOf('{');
  if (start === -1) return null;
  let depth = 0;
  let inStr = false;
  let escape = false;
  for (let i = start; i < text.length; i++) {
    const ch = text[i];
    if (escape) {
      escape = false;
      continue;
    }
    if (ch === '\\') {
      escape = true;
      continue;
    }
    if (ch === '"') {
      inStr = !inStr;
      continue;
    }
    if (!inStr) {
      if (ch === '{') depth += 1;
      else if (ch === '}') {
        depth -= 1;
        if (depth === 0) {
          try {
            return JSON.parse(text.slice(start, i + 1));
          } catch {
            return null;
          }
        }
      }
    }
  }
  return null;
}

export function resolveProviderFromKey(apiKey, env = {}) {
  const key = String(apiKey || '').trim();
  const isCovex = (k) => k.startsWith('bx-');
  const isGemini = (k) => k.startsWith('AIza') || k.startsWith('AQ.');
  const preferred = String(env.VERDICTGRAPH_LLM_PROVIDER || env.LLM_PROVIDER || '').trim().toLowerCase();

  const covexKey = isCovex(key) ? key : !key ? String(env.COVEXCODE_API_KEY || '').trim() : '';
  const geminiKey = isGemini(key) ? key : !key ? String(env.GEMINI_API_KEY || '').trim() : '';

  const buildCovex = () => ({
    provider: 'covexcode',
    apiKey: covexKey,
    endpoint: String(env.COVEXCODE_ENDPOINT || 'https://llm.covexcode.com/v1').replace(/\/+$/, ''),
    model: String(env.COVEXCODE_MODEL || 'deepseek-v4-flash'),
  });
  const buildGemini = () => {
    const model = String(env.GEMINI_MODEL || 'gemini-3.5-flash-lite').trim();
    return {
      provider: 'gemini',
      apiKey: geminiKey,
      endpoint: `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`,
      model,
    };
  };

  if (isGemini(key)) return buildGemini();
  if (isCovex(key)) return buildCovex();
  if (preferred === 'gemini' && geminiKey) return buildGemini();
  if (preferred === 'covexcode' && covexKey) return buildCovex();
  if (geminiKey && !covexKey) return buildGemini();
  if (covexKey) return buildCovex();
  if (geminiKey) return buildGemini();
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
  timeoutMs = null,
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
      const hasRasterImage = Boolean(base64Image && mimeType !== 'application/pdf');
      const userContent = hasRasterImage
        ? [
            { type: 'text', text: `${prompt}\nFilename: ${filename}\nText:\n${textFallback.slice(0, 8000)}` },
            { type: 'image_url', image_url: { url: `data:${mimeType};base64,${base64Image}` } },
          ]
        : `${prompt}\nFilename: ${filename}\nText:\n${textFallback.slice(0, 8000)}`;

      const timeoutMs = hasRasterImage ? 10000 : 5000;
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
        signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(timeoutMs) : undefined,
      });
      if (!res.ok) return null;
      const data = await res.json();
      const rawText = data?.choices?.[0]?.message?.content ?? '{}';
      const extracted = extractJsonObject(rawText);
      if (!extracted) return null;
      return {
        provider: `${cfg.provider}:${cfg.model}`,
        extracted,
      };
    }

    if (cfg.provider === 'gemini') {
      const parts = [{ text: `${prompt}\nFilename: ${filename}` }];
      if (textFallback) parts.push({ text: `Document text:\n${textFallback.slice(0, 8000)}` });
      if (base64Image) parts.push({ inline_data: { mime_type: mimeType, data: base64Image } });

      const effectiveTimeoutMs = Math.max(15000, Number(timeoutMs) || (base64Image ? 16000 : 15000));
      let res = null;
      for (let attempt = 0; attempt < 2; attempt += 1) {
        try {
          res = await fetchFn(`${cfg.endpoint}?key=${encodeURIComponent(cfg.apiKey)}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              contents: [{ parts }],
              generationConfig: { responseMimeType: 'application/json' },
            }),
            signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(effectiveTimeoutMs) : undefined,
          });
          if (res.ok || (res.status !== 429 && res.status < 500)) break;
        } catch (err) {
          if (attempt === 1) throw err;
        }
        await new Promise((r) => setTimeout(r, 450));
      }
      if (!res || !res.ok) return null;
      const data = await res.json();
      const rawText = data?.candidates?.[0]?.content?.parts?.[0]?.text ?? '{}';
      const extracted = extractJsonObject(rawText);
      if (!extracted) return null;
      return {
        provider: `${cfg.provider}:${cfg.model}`,
        extracted,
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
  timeoutMs = null,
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
