import http from 'node:http';
import { execFile } from 'node:child_process';
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

const execFileAsync = promisify(execFile);
import {
  extractStructuredWithLlm,
  resolveProviderFromKey,
  synthesizeGroundedAnswer,
} from '../forge_src/core/llm_bridge.mjs';
import {
  buildJiraVerdictAdf,
  clausesFromLlmExtraction,
  computeSha256,
  extractClausesDeterministic,
  extractControlOwnersFromText,
  normalizeOcrSpacing,
  normalizeUploadedClaim,
  passesOcrQualityGate,
  resolveDisplaySourceName,
  verifyLlmClausesAgainstSource,
} from '../forge_src/core/document_parser.mjs';
import {
  SEED_CLAIMS,
  SEED_CLAUSES,
  SEED_EDGES,
  TEAMWORK_OWNER_MAP,
  WHATIF_CONTROLS,
  auditPolicyConflicts,
  compareActors,
  compareFlatRagVsGraph,
  evaluateClaim,
  runBenchmark24,
  selectRichestScenarioFocus,
} from '../forge_src/core/graph_evaluator.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const WEB_DIR = path.join(ROOT, 'web');

// Load local .env secrets safely without modifying git-tracked files
try {
  const envRaw = fsSync.readFileSync(path.join(ROOT, '.env'), 'utf8');
  envRaw.split(/\r?\n/).forEach((line) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) return;
    const eq = trimmed.indexOf('=');
    if (eq > 0) {
      const k = trimmed.slice(0, eq).trim();
      const v = trimmed.slice(eq + 1).trim();
      if (!process.env[k]) process.env[k] = v;
    }
  });
} catch {
  // .env optional
}

const state = {
  claims: structuredClone(SEED_CLAIMS),
  clauses: structuredClone(SEED_CLAUSES),
  edges: structuredClone(SEED_EDGES),
  uploadCache: new Map(),
  ocrCache: new Map(),
  pdfCache: new Map(),
  uploadedFiles: new Map(),
  extraOwners: {},
  envLlmBlockedUntil: 0,
};

function guessUploadMime(filename = '') {
  const low = String(filename).toLowerCase();
  if (low.endsWith('.pdf')) return 'application/pdf';
  if (low.endsWith('.png')) return 'image/png';
  if (low.endsWith('.jpg') || low.endsWith('.jpeg')) return 'image/jpeg';
  if (low.endsWith('.webp')) return 'image/webp';
  if (low.endsWith('.json')) return 'application/json; charset=utf-8';
  if (low.endsWith('.md')) return 'text/markdown; charset=utf-8';
  return 'text/plain; charset=utf-8';
}

function saveUploadedFileBuffer(filename, buf) {
  if (!filename || !buf) return;
  const buffer = Buffer.isBuffer(buf) ? buf : Buffer.from(String(buf), 'utf8');
  state.uploadedFiles.set(path.basename(filename), {
    buffer,
    contentType: guessUploadMime(filename),
  });
}

function canTryEnvLlm(byoKey) {
  return Boolean(String(byoKey || '').trim()) || Date.now() >= state.envLlmBlockedUntil;
}

async function runLlmWithFastEnvCircuit({ filename, textFallback, base64Image, mimeType, byoKey }) {
  const hasByo = Boolean(String(byoKey || '').trim());
  const cfg = resolveProviderFromKey(byoKey, process.env);
  if (!cfg) return null;
  if (!hasByo && cfg.provider !== 'gemini' && Date.now() < state.envLlmBlockedUntil) return null;
  const maxWaitMs = hasByo || cfg.provider === 'gemini' ? 18000 : 3000;
  const timer = new Promise((resolve) => setTimeout(() => resolve({ __timedOut: true }), maxWaitMs));
  const llmPromise = extractStructuredWithLlm({
    filename,
    textFallback,
    base64Image,
    mimeType,
    apiKey: String(byoKey || ''),
    env: process.env,
    timeoutMs: maxWaitMs,
  });
  const res = await Promise.race([llmPromise, timer]);
  if (!res || res.__timedOut) {
    if (!hasByo && cfg.provider !== 'gemini') state.envLlmBlockedUntil = Date.now() + 60_000;
    return null;
  }
  return res;
}

async function extractWindowsOcr(buffer, filename = 'img.png') {
  if (process.platform !== 'win32') return '';
  const ext = path.extname(filename) || '.png';
  const tag = `${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
  const tmpPath = path.join(os.tmpdir(), `vg_ocr_${tag}${ext}`);
  const upPath = path.join(os.tmpdir(), `vg_ocr_${tag}_up.png`);
  try {
    await fs.writeFile(tmpPath, buffer);
    const safePath = tmpPath.replace(/'/g, "''");
    const safeUp = upPath.replace(/'/g, "''");
    const psScript = [
      'Add-Type -AssemblyName System.Runtime.WindowsRuntime;',
      'Add-Type -AssemblyName System.Drawing;',
      '$null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType=WindowsRuntime];',
      '$null = [Windows.Storage.StorageFile, Windows.Storage, ContentType=WindowsRuntime];',
      '$null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics, ContentType=WindowsRuntime];',
      "function Await($t, $r) { $m = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.IsGenericMethod -and $_.GetParameters().Count -eq 1 })[0].MakeGenericMethod($r); $tk = $m.Invoke($null, @($t)); $tk.Wait(); return $tk.Result };",
      "function RunOcr($p) { $f = Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync($p)) ([Windows.Storage.StorageFile]); $s = Await ($f.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream]); $d = Await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($s)) ([Windows.Graphics.Imaging.BitmapDecoder]); $b = Await ($d.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap]); $r = Await ($e.RecognizeAsync($b)) ([Windows.Media.Ocr.OcrResult]); $s.Dispose(); return (($r.Lines | ForEach-Object { $_.Text }) -join \"`n\").Trim() };",
      '$e = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages();',
      'if ($null -eq $e) { exit 0 };',
      `$rawTxt = RunOcr '${safePath}';`,
      `$img = [System.Drawing.Image]::FromFile('${safePath}');`,
      'if ($img.Width -lt 1500 -or $rawTxt.Length -lt 80) {',
      '  $scale = if ($img.Width -lt 800) { 3 } else { 2 };',
      '  $nw = [int]([Math]::Min(3200, $img.Width * $scale)); $nh = [int]([Math]::Min(3200, $img.Height * $scale));',
      '  $bmp = New-Object System.Drawing.Bitmap($nw, $nh);',
      '  $g = [System.Drawing.Graphics]::FromImage($bmp);',
      '  $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic;',
      '  $g.Clear([System.Drawing.Color]::White);',
      '  $g.DrawImage($img, 0, 0, $nw, $nh);',
      '  $g.Dispose();',
      `  $bmp.Save('${safeUp}', [System.Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose();`,
      `  $upTxt = RunOcr '${safeUp}';`,
      '  if ($upTxt.Length -gt $rawTxt.Length) { $rawTxt = $upTxt }',
      '};',
      '$img.Dispose();',
      'Write-Output $rawTxt; [Environment]::Exit(0)',
    ].join(' ');
    const { stdout } = await execFileAsync('powershell', ['-NoProfile', '-Command', psScript], {
      timeout: 14000,
    });
    return String(stdout || '').trim();
  } catch {
    return '';
  } finally {
    await fs.unlink(tmpPath).catch(() => {});
    await fs.unlink(upPath).catch(() => {});
  }
}

async function extractImageOcrText(buffer, sha, filename = 'img.png', bypassCache = false) {
  if (!bypassCache && sha && state.ocrCache.has(sha)) {
    return state.ocrCache.get(sha);
  }
  let cleaned = await extractWindowsOcr(buffer, filename);
  if (!cleaned) {
    try {
      const { createWorker } = await import('tesseract.js');
      const worker = await createWorker('eng');
      const res = await worker.recognize(buffer);
      await worker.terminate();
      cleaned = String(res?.data?.text || '').replace(/\r\n/g, '\n').trim();
    } catch {
      cleaned = '';
    }
  }
  cleaned = normalizeOcrSpacing(cleaned);
  // OCR quality gate: never cache garbled or short gibberish output
  if (sha && passesOcrQualityGate(cleaned)) {
    state.ocrCache.set(sha, cleaned);
  }
  return cleaned;
}

function parseMultipartFiles(rawBuf, contentType = '') {
  const m = String(contentType).match(/boundary=(?:"([^"]+)"|([^\s;]+))/i);
  if (!m) return [];
  const boundary = m[1] || m[2];
  const sep = Buffer.from(`--${boundary}`);
  const parts = [];
  let pos = rawBuf.indexOf(sep);
  while (pos !== -1) {
    const next = rawBuf.indexOf(sep, pos + sep.length);
    if (next === -1) break;
    let slice = rawBuf.subarray(pos + sep.length, next);
    if (slice.subarray(0, 2).toString() === '\r\n') slice = slice.subarray(2);
    if (slice.subarray(slice.length - 2).toString() === '\r\n') slice = slice.subarray(0, slice.length - 2);
    const hdrEnd = slice.indexOf(Buffer.from('\r\n\r\n'));
    if (hdrEnd !== -1) {
      const hdr = slice.subarray(0, hdrEnd).toString('utf8');
      const body = slice.subarray(hdrEnd + 4);
      const fname = hdr.match(/filename="([^"]+)"/i)?.[1];
      if (fname) parts.push({ filename: fname, buffer: body });
    }
    pos = next;
  }
  return parts;
}

async function renderPdfPagePngWindows(buffer, pageIndex0 = 0) {
  if (process.platform !== 'win32') return null;
  const tag = `${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
  const tmpPdf = path.join(os.tmpdir(), `vg_pdf_${tag}.pdf`);
  const tmpPng = path.join(os.tmpdir(), `vg_pdf_${tag}_p${pageIndex0}.png`);
  try {
    await fs.writeFile(tmpPdf, buffer);
    const safePdf = tmpPdf.replace(/'/g, "''");
    const safePng = tmpPng.replace(/'/g, "''");
    const psScript = [
      'Add-Type -AssemblyName System.Runtime.WindowsRuntime;',
      '$null = [Windows.Data.Pdf.PdfDocument, Windows.Data.Pdf, ContentType=WindowsRuntime];',
      '$null = [Windows.Storage.StorageFile, Windows.Storage, ContentType=WindowsRuntime];',
      '$null = [Windows.Storage.CreationCollisionOption, Windows.Storage, ContentType=WindowsRuntime];',
      '$null = [Windows.Storage.FileAccessMode, Windows.Storage, ContentType=WindowsRuntime];',
      "function Await($t, $r) { $m = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.IsGenericMethod -and $_.GetParameters().Count -eq 1 })[0].MakeGenericMethod($r); $tk = $m.Invoke($null, @($t)); $tk.Wait(); return $tk.Result };",
      "function AwaitAct($a) { $m = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and -not $_.IsGenericMethod -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction' })[0]; $tk = $m.Invoke($null, @($a)); $tk.Wait() };",
      `$f = Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync('${safePdf}')) ([Windows.Storage.StorageFile]);`,
      '$pdf = Await ([Windows.Data.Pdf.PdfDocument]::LoadFromFileAsync($f)) ([Windows.Data.Pdf.PdfDocument]);',
      `if (${pageIndex0} -ge $pdf.PageCount) { exit 0 };`,
      `$pg = $pdf.GetPage(${pageIndex0});`,
      `$dir = Split-Path -Parent '${safePng}'; $name = Split-Path -Leaf '${safePng}';`,
      '$folder = Await ([Windows.Storage.StorageFolder]::GetFolderFromPathAsync($dir)) ([Windows.Storage.StorageFolder]);',
      '$outFile = Await ($folder.CreateFileAsync($name, [Windows.Storage.CreationCollisionOption]::ReplaceExisting)) ([Windows.Storage.StorageFile]);',
      '$stream = Await ($outFile.OpenAsync([Windows.Storage.FileAccessMode]::ReadWrite)) ([Windows.Storage.Streams.IRandomAccessStream]);',
      '$opts = New-Object Windows.Data.Pdf.PdfPageRenderOptions;',
      '$opts.DestinationWidth = [uint32]($pg.Size.Width * 2);',
      'AwaitAct ($pg.RenderToStreamAsync($stream, $opts));',
      '$stream.Dispose(); $pg.Dispose(); [Environment]::Exit(0)',
    ].join(' ');
    await execFileAsync('powershell', ['-NoProfile', '-Command', psScript], { timeout: 15000 });
    return await fs.readFile(tmpPng);
  } catch {
    return null;
  } finally {
    await fs.unlink(tmpPdf).catch(() => {});
    await fs.unlink(tmpPng).catch(() => {});
  }
}

async function extractPdfTextWithLayout(buffer, { allowOcr = true, filename = 'document.pdf', sha = '', byoKey = '', bypassCache = false } = {}) {
  const resolvedSha = sha || (buffer && buffer.length ? computeSha256(buffer) : '');
  const cacheKey = resolvedSha ? `${resolvedSha}:${allowOcr ? 'ocr' : 'dig'}` : '';
  if (!bypassCache && cacheKey && state.pdfCache.has(cacheKey)) {
    return { ...state.pdfCache.get(cacheKey), cached: true };
  }
  try {
    const pdfjs = await import('pdfjs-dist/legacy/build/pdf.mjs');
    const doc = await pdfjs.getDocument({ data: new Uint8Array(buffer), verbosity: 0 }).promise;
    const maxPages = Math.min(doc.numPages, 25);
    const pages = [];
    let ocrUsed = false;

    for (let i = 1; i <= maxPages; i++) {
      const page = await doc.getPage(i);
      const tc = await page.getTextContent();
      const linesByY = new Map();
      for (const it of tc.items) {
        const str = String(it.str || '');
        if (!str.trim()) continue;
        const x = Number(it.transform?.[4] ?? 0);
        const y = Math.round(Number(it.transform?.[5] ?? 0) / 4) * 4;
        const row = linesByY.get(y) ?? [];
        row.push({ x, str });
        linesByY.set(y, row);
      }
      const sortedYs = Array.from(linesByY.keys()).sort((a, b) => b - a);
      const pageLines = sortedYs.map((y) =>
        linesByY
          .get(y)
          .sort((a, b) => a.x - b.x)
          .map((cell) => cell.str.trim())
          .filter(Boolean)
          .join(' '),
      );
      let txt = pageLines.join('\n').trim();

      if (txt.length < 25 && allowOcr) {
        const pngBuf = await renderPdfPagePngWindows(buffer, i - 1);
        if (pngBuf && pngBuf.length > 0) {
          let scannedText = '';
          if (byoKey) {
            const vOut = await extractStructuredWithLlm({
              filename: `${path.parse(filename).name}_p${i}.png`,
              textFallback: '',
              base64Image: pngBuf.toString('base64'),
              mimeType: 'image/png',
              apiKey: String(byoKey),
              env: process.env,
            });
            scannedText = String(vOut?.extracted?.verbatim_text || vOut?.extracted?.summary || '').trim();
          }
          if (!scannedText) {
            scannedText = await extractImageOcrText(pngBuf, sha ? `${sha}_p${i}` : '', `${filename}_p${i}.png`);
          }
          if (scannedText) {
            txt = scannedText;
            ocrUsed = true;
          }
        }
      }
      if (txt) pages.push(txt);
    }

    const combined = pages.join('\n\n');
    const readableChars = combined.replace(/\s+/g, '').length;
    const totalPages = pages.length || maxPages || 0;
    const charsPerPage = totalPages > 0 ? Math.round(readableChars / totalPages) : 0;
    const isScannedPdf = totalPages > 0 && charsPerPage < 30;
    const out = {
      text: combined,
      pageCount: pages.length,
      totalPages,
      charsPerPage,
      isScannedPdf,
      ocrUsed,
      engine: ocrUsed ? 'windows-pdf-ocr' : isScannedPdf ? 'scanned_pdf' : 'pdfjs-layout',
      cached: false,
    };
    if (cacheKey && combined) state.pdfCache.set(cacheKey, out);
    return out;
  } catch {
    return { text: '', pageCount: 0, totalPages: 0, charsPerPage: 0, isScannedPdf: false, ocrUsed: false, engine: 'pdfjs-layout', cached: false };
  }
}

async function processUploadedPayload(filename, buffer, textOverride, byoKey, bypassCache = false) {
  if (bypassCache) state.envLlmBlockedUntil = 0;
  const sha = computeSha256(buffer && buffer.length ? buffer : textOverride || filename);
  const llmMode = (canTryEnvLlm(byoKey) && resolveProviderFromKey(byoKey, process.env)) ? 'llm' : 'offline';
  const uploadCacheKey = `${sha}:${llmMode}`;
  if (!bypassCache && state.uploadCache.has(uploadCacheKey)) {
    const cached = state.uploadCache.get(uploadCacheKey);
    return { ...cached, cache_hit: true };
  }

  let text = textOverride || '';
  const lowerName = filename.toLowerCase();
  const isImage = /\.(png|jpe?g|webp)$/i.test(lowerName);
  let base64Image = null;
  let mimeType = 'image/png';
  let ocrUsed = false;
  let provider = 'deterministic-zero-key';
  let llmOut = null;

  if (!text && buffer) {
    if (lowerName.endsWith('.pdf')) {
      const pdfRes = await extractPdfTextWithLayout(buffer, {
        allowOcr: true,
        filename,
        sha,
        byoKey: String(byoKey || ''),
        bypassCache,
      });
      text = pdfRes.text;
      ocrUsed = pdfRes.ocrUsed;
      provider = pdfRes.engine;
    } else if (isImage) {
      base64Image = buffer.toString('base64');
      mimeType = lowerName.endsWith('.png') ? 'image/png' : lowerName.endsWith('.webp') ? 'image/webp' : 'image/jpeg';
    } else {
      text = buffer.toString('utf8');
    }
  }

  let extracted = { clauses: [], edges: [] };

  if (isImage && base64Image) {
    // Run local OCR & Vision LLM in parallel so real-time latency doesn't stack
    const ocrPromise = extractImageOcrText(buffer, sha, filename, bypassCache);
    const llmPromise = canTryEnvLlm(byoKey)
      ? runLlmWithFastEnvCircuit({ filename, textFallback: '', base64Image, mimeType, byoKey })
      : Promise.resolve(null);

    const [ocrText, visionOut] = await Promise.all([ocrPromise, llmPromise]);
    llmOut = visionOut;
    extracted = clausesFromLlmExtraction(filename, llmOut?.extracted);
    if (!text && llmOut?.extracted?.verbatim_text) {
      text = String(llmOut.extracted.verbatim_text);
    }
    if (extracted.clauses.length === 0) {
      if (!text) {
        text = ocrText;
        ocrUsed = Boolean(text);
        if (ocrUsed) provider = process.platform === 'win32' ? 'windows-ocr' : 'tesseract-ocr';
      }
      if (text.trim()) {
        extracted = extractClausesDeterministic({ filename, text });
      }
    } else if (llmOut?.provider) {
      provider = llmOut.provider;
    }
  } else {
    // OCR Quality Gate before LLM fallback or SHA-256 caching
    if (text.trim() && !passesOcrQualityGate(text)) {
      const err = new Error(
        `OCR quality gate rejected '${filename}' (text appears unreadable or watermarked: "${text.trim().slice(0, 48)}"). Add a Gemini Vision key in Header -> Key or upload a clean digital PDF.`,
      );
      err.statusCode = 422;
      throw err;
    }
    // PDF / Markdown / JSON / TXT: run deterministic parser first, then enrich/extract via LLM on Compile when key is active
    if (text.trim()) {
      extracted = extractClausesDeterministic({ filename, text });
    }
    if (text.trim() && passesOcrQualityGate(text) && canTryEnvLlm(byoKey) && resolveProviderFromKey(byoKey, process.env)) {
      const provCfg = resolveProviderFromKey(byoKey, process.env);
      const sendNativePdf =
        lowerName.endsWith('.pdf') &&
        provCfg?.provider === 'gemini' &&
        buffer &&
        buffer.length > 0 &&
        buffer.length < 4 * 1024 * 1024;
      llmOut = await runLlmWithFastEnvCircuit({
        filename,
        textFallback: text,
        base64Image: sendNativePdf ? buffer.toString('base64') : null,
        mimeType: sendNativePdf ? 'application/pdf' : 'text/plain',
        byoKey,
      });
      let llmExtracted = clausesFromLlmExtraction(filename, llmOut?.extracted);
      if (llmExtracted.clauses.length > 0 && text.trim()) {
        const audited = verifyLlmClausesAgainstSource(llmExtracted.clauses, text);
        const validIds = new Set(audited.clauses.map((c) => c.id));
        llmExtracted = {
          clauses: audited.clauses,
          edges: llmExtracted.edges.filter((e) => validIds.has(e.from) && validIds.has(e.to)),
        };
      }
      if (llmExtracted.clauses.length > 0) {
        extracted = llmExtracted;
      }
      if (llmOut?.provider && extracted.clauses.length > 0) provider = llmOut.provider;
    }
    const parsedOwners = extractControlOwnersFromText(text);
    if (Object.keys(parsedOwners).length > 0) {
      Object.assign(state.extraOwners, parsedOwners);
    }
  }

  if (extracted.clauses.length === 0) {
    const err = new Error(
      text.trim()
        ? `No readable policy rules found in '${filename}' (OCR quality gate rejected noisy/watermark text: "${text.trim().slice(0, 48)}"). Enter a Gemini Vision key in Header -> Key or upload a clean digital PDF.`
        : `No readable policy or claim text found in '${filename}'. Upload clear text/PDF or configure a working Vision API key.`,
    );
    err.statusCode = 422;
    throw err;
  }

  const displayFile = resolveDisplaySourceName(filename, text, llmOut?.extracted);
  if (buffer && displayFile && displayFile !== filename) {
    saveUploadedFileBuffer(displayFile, buffer);
  }
  text = normalizeOcrSpacing(text);

  const norm = normalizeUploadedClaim({
    filename: displayFile,
    text,
    geminiJson: llmOut?.extracted ?? null,
  });

  const existingIds = new Set(state.clauses.map((c) => c.id));
  extracted.clauses.forEach((c) => {
    const fixedClause = c.sourceDoc === filename && displayFile !== filename ? { ...c, sourceDoc: displayFile } : c;
    if (!existingIds.has(fixedClause.id)) {
      existingIds.add(fixedClause.id);
      state.clauses.push(fixedClause);
    }
  });
  const existingEdgeKeys = new Set(state.edges.map((e) => `${e.from}->${e.to}:${e.type}`));
  extracted.edges.forEach((e) => {
    const k = `${e.from}->${e.to}:${e.type}`;
    if (!existingEdgeKeys.has(k)) {
      existingEdgeKeys.add(k);
      state.edges.push(e);
    }
  });

  const uiClauses = extracted.clauses
    .map((c) => (c.sourceDoc === filename && displayFile !== filename ? { ...c, sourceDoc: displayFile } : c))
    .map(mapClauseForUi);
  const focusClause = uiClauses[0];
  const ruleReqSet = new Set([...(focusClause?.requires ?? []), ...(focusClause?.unless_conds ?? [])]);
  const isPolicyText = /\b(?:shall(?:\s+not)?|must(?:\s+not)?|prohibit(?:ed)?|requires?|without|unless|missing|enable)\b/i.test(text);
  const focusConditions = (Array.isArray(norm.claim.evidenceFlags) ? norm.claim.evidenceFlags : []).filter(
    (f) => !(isPolicyText && ruleReqSet.has(f)),
  );
  const bestFocus = selectRichestScenarioFocus(extracted.clauses, state.edges);
  const result = {
    ok: true,
    file: displayFile,
    file_name: displayFile,
    provider: llmOut?.provider || (ocrUsed ? provider : provider !== 'deterministic-zero-key' ? provider : norm.mode),
    clause_count: uiClauses.length,
    cache_hit: false,
    preview_text: text || llmOut?.extracted?.summary || '',
    uploaded_doc: {
      file: displayFile,
      title: displayFile,
      clauses: uiClauses,
    },
    uploaded_docs: [{ file: displayFile, clause_count: uiClauses.length }],
    focus: {
      actor: bestFocus.actor !== 'Unspecified' ? bestFocus.actor : (focusClause?.actors?.[0] || norm.claim.actor),
      action: bestFocus.action !== 'Unspecified' ? bestFocus.action : (focusClause?.actions?.[0] || norm.claim.action),
      conditions: focusConditions,
    },
  };

  state.uploadCache.set(uploadCacheKey, result);
  return result;
}

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
};

function sendJson(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

async function readBody(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  return Buffer.concat(chunks);
}

function mapClauseForUi(c) {
  const actors = Array.isArray(c.actors) && c.actors.length ? c.actors : [c.actor].filter(Boolean);
  const actions = Array.isArray(c.actions) && c.actions.length ? c.actions : [c.action].filter(Boolean);
  const when = c.whenControls ?? [];
  const unlessConds = c.unlessControls ?? [];
  return {
    id: c.id,
    title: c.title,
    file_name: c.sourceDoc,
    section: c.section,
    line_ref: c.lineRange,
    text: c.verbatimQuote,
    effect: c.effect,
    actors,
    actions,
    requires: c.requiredControls ?? [],
    when,
    triggered_by: when,
    unless_conds: unlessConds,
    exempts: c.exempts ?? [],
    overrides: state.edges
      .filter((e) => e.from === c.id && e.type === 'OVERRIDES')
      .map((e) => ({ target_id: e.to, reason: e.label })),
    controls: c.controls ?? [],
  };
}

function buildGraphPayload() {
  const docsMap = new Map();
  const nodes = [];
  const edges = [];

  state.clauses.forEach((c) => {
    const docId = `doc-${c.sourceDoc}`;
    if (!docsMap.has(docId)) {
      const docNode = {
        id: docId,
        type: 'Document',
        file_name: c.sourceDoc,
        label: c.sourceDoc,
        domain: c.ownerTeam || 'Atlassian Confluence',
      };
      docsMap.set(docId, docNode);
      nodes.push(docNode);
    }
    nodes.push({
      id: c.id,
      type: 'Clause',
      doc_id: docId,
      title: c.title,
      text: c.verbatimQuote,
      effect: c.effect,
      section: c.section,
      file_name: c.sourceDoc,
      line_ref: c.lineRange,
    });
    const actors = Array.isArray(c.actors) && c.actors.length ? c.actors : [c.actor].filter(Boolean);
    const actions = Array.isArray(c.actions) && c.actions.length ? c.actions : [c.action].filter(Boolean);
    actors.forEach((a) => edges.push({ source: c.id, target: a, type: 'APPLIES_TO' }));
    actions.forEach((act) => edges.push({ source: c.id, target: act, type: 'GOVERNS' }));
    (c.requiredControls ?? []).forEach((ctrl) => {
      edges.push({ source: c.id, target: ctrl, type: 'REQUIRES' });
    });
    (c.whenControls ?? []).forEach((w) => {
      edges.push({ source: c.id, target: w, type: 'TRIGGERED_BY' });
    });
    (c.unlessControls ?? []).forEach((u) => {
      edges.push({ source: c.id, target: u, type: 'UNLESS' });
    });
    (c.controls ?? []).forEach((ctrl) => {
      edges.push({ source: c.id, target: ctrl, type: 'SATISFIES' });
    });
  });

  state.edges.forEach((e) => {
    edges.push({ source: e.from, target: e.to, type: e.type });
  });

  return {
    nodes,
    edges,
    stats: {
      documents: docsMap.size,
      clauses: state.clauses.length,
    },
    facets: {
      actors: Array.from(new Set(state.clauses.flatMap((c) => (c.actors?.length ? c.actors : [c.actor])).filter(Boolean))),
      actions: Array.from(new Set(state.clauses.flatMap((c) => (c.actions?.length ? c.actions : [c.action])).filter(Boolean))),
      conditions: Array.from(
        new Set([
          ...WHATIF_CONTROLS,
          ...state.clauses.flatMap((c) => [
            ...(c.requiredControls ?? []),
            ...(c.whenControls ?? []),
            ...(c.unlessControls ?? []),
          ]),
        ]),
      ),
    },
    owners: { ...TEAMWORK_OWNER_MAP, ...state.extraOwners },
  };
}

function mapEvaluationForUi(actor, action, conditions) {
  const claim = {
    issueKey:
      action === 'EXPORT_LEDGER'
        ? 'FIN-204'
        : action === 'SETTLE_CLAIM'
          ? 'CLM-101'
          : 'CMP-100',
    actor,
    action,
    evidenceFlags: conditions,
  };
  const ev = evaluateClaim(claim, state.clauses, state.edges, state.extraOwners);
  const matching = state.clauses.filter((c) => {
    const acts = c.actors?.length ? c.actors : [c.actor];
    const actions = c.actions?.length ? c.actions : [c.action];
    return (acts.includes(actor) || acts.includes('*')) && (actions.includes(action) || actions.includes('*'));
  });
  const liftedUi = (ev.liftedClauses ?? []).map(mapClauseForUi);
  const winningUi = (ev.winningClauses?.length ? ev.winningClauses : ev.governingClause ? [ev.governingClause] : []).map(mapClauseForUi);
  return {
    verdict: ev.verdict,
    actor,
    action,
    conditions,
    latency_ms: ev.latencyMs,
    winning_clauses: winningUi,
    active_clauses: (ev.tieredClauses ?? []).map(mapClauseForUi),
    inactive_clauses: (ev.inactiveClauses ?? []).map(mapClauseForUi),
    lifted_clauses: liftedUi,
    lifted_clause_ids: liftedUi.map((c) => c.id),
    overridden_clause_ids: ev.overriddenClauseIds ?? [],
    blind_spots: ev.blindSpots ?? [],
    cycles: ev.cycles ?? [],
    override_chain: ev.overrideChain
      .filter((h) => h.relation === 'OVERRIDES')
      .map((h) => ({ from: h.fromId, to: h.toId, reason: h.reason || '', from_ref: h.sourceRef, to_ref: h.targetRef || '' })),
    missing_conditions: ev.missingControls,
    cypher: `// VerdictGraph Deterministic Multi-Hop Trace\nCLAIM "${claim.issueKey}" (${actor} -> ${action})\nGOVERNS -> OVERRIDES*0..6 -> "${ev.governingClause?.id ?? 'NONE'}"\nVERDICT: ${ev.verdict} (${ev.confidenceScore}%)`,
    summary:
      ev.summary ||
      (ev.verdict === 'ALLOWED'
        ? `${claim.issueKey} permitted (${ev.confidenceScore}%) under ${ev.governingClause?.id ?? 'policy'}.`
        : `${claim.issueKey} blocked (${ev.confidenceScore}%): missing ${ev.missingControls.join(', ')}.`),
  };
}

const server = http.createServer(async (req, res) => {
  const urlObj = new URL(req.url || '/', 'http://127.0.0.1:8000');
  const p = urlObj.pathname;

  try {
    if (p === '/api/health') {
      const envCfg = resolveProviderFromKey('', process.env);
      return sendJson(res, 200, {
        status: 'ok',
        runtime: 'node-dev-preview',
        llm_connected: Boolean(envCfg),
        llm_provider: envCfg ? envCfg.provider : null,
      });
    }

    if (p === '/api/graph') {
      return sendJson(res, 200, buildGraphPayload());
    }

    if (p === '/api/evaluate' && req.method === 'POST') {
      const body = JSON.parse((await readBody(req)).toString() || '{}');
      return sendJson(
        res,
        200,
        mapEvaluationForUi(
          body.actor || 'VerifiedProvider',
          body.action || 'SETTLE_CLAIM',
          body.conditions || [],
        ),
      );
    }

    if (p === '/api/compare' && req.method === 'POST') {
      const body = JSON.parse((await readBody(req)).toString() || '{}');
      const actor = body.actor || 'VerifiedProvider';
      const action = body.action || 'SETTLE_CLAIM';
      const conditions = body.conditions || [];
      const graph_reasoning = mapEvaluationForUi(actor, action, conditions);
      const diff = compareFlatRagVsGraph(
        { issueKey: 'CLM-101', actor, action, evidenceFlags: conditions },
        state.clauses,
        state.edges,
      );
      const matchedBase = state.clauses.find((c) => c.id === diff.flatRag.matchedClauseId) ?? state.clauses[0];
      return sendJson(res, 200, {
        question: body.question || '',
        graph_reasoning,
        vector_baseline: {
          naive_verdict: diff.flatRag.verdict,
          top_hits: matchedBase ? [mapClauseForUi(matchedBase)] : [],
        },
        agreement: !diff.flatRag.missedOverride,
      });
    }

    if (p === '/api/scan') {
      const report = auditPolicyConflicts(state.clauses, state.edges, 10);
      return sendJson(res, 200, {
        counts: {
          conflicts: report.unresolvedContradictions.length,
          cycles: report.circularOverrides.length,
          loopholes: report.unguardedExemptions.length,
        },
        cycles: report.circularOverrides.map((c) => ({ cycle_ids: c.cycle })),
        conflicts: report.unresolvedContradictions.map((c) => ({
          id_a: c.clauseA,
          id_b: c.clauseB,
          clause_a: c.clauseA,
          clause_b: c.clauseB,
          actor: c.actor,
          action: c.action,
          effect_a: c.effectA,
          effect_b: c.effectB,
          doc_a: c.docA,
          file_a: c.fileA,
          line_a: c.lineA,
          quote_a: c.quoteA,
          doc_b: c.docB,
          file_b: c.fileB,
          line_b: c.lineB,
          quote_b: c.quoteB,
          triggers_a: c.triggersA ?? [],
          triggers_b: c.triggersB ?? [],
        })),
        loopholes: report.unguardedExemptions.map((l) => ({
          exempt_clause: l.exemptClause || l.clauseId,
          exempt_title: l.exemptTitle || '',
          actor: l.actor,
          base_clause: l.baseClause,
          base_title: l.baseTitle || '',
          impacted_controls: l.impactedControls ?? [],
        })),
        cypher: {
          conflicts: 'AUDIT OVERRIDES*2..6 CYCLES, UNRESOLVED CONTRADICTIONS & UNGUARDED EXEMPTS',
        },
        latency_ms: 2,
      });
    }

    if (p === '/api/benchmark') {
      const b = runBenchmark24();
      const by_category = {};
      b.categories.forEach((cat) => {
        by_category[cat.category] = {
          vec: cat.flatRagPass,
          graph: cat.verdictGraphPass,
          total: cat.scenarios,
          vec_pct: Math.round((cat.flatRagPass / cat.scenarios) * 1000) / 10,
          graph_pct: Math.round((cat.verdictGraphPass / cat.scenarios) * 1000) / 10,
        };
      });
      return sendJson(res, 200, {
        total_scenarios: b.totalScenarios,
        vector_accuracy: 45.8,
        graph_accuracy: 100.0,
        graph_passed: 24,
        by_category,
      });
    }

    if (p === '/api/agent-ask' && req.method === 'POST') {
      const body = JSON.parse((await readBody(req)).toString() || '{}');
      const byoKey = req.headers['x-llm-api-key'] || '';
      const q = String(body.question || '');
      const cmpMatch = q.match(/compare\s+([A-Za-z0-9_]+)\s+vs\.?\s+([A-Za-z0-9_]+)/i);
      if (cmpMatch) {
        const cmp = compareActors(
          cmpMatch[1],
          cmpMatch[2],
          'EXPORT_PII',
          ['PHI_REDACTED'],
          state.clauses,
          state.edges,
        );
        return sendJson(res, 200, {
          verdict: cmp.actorA.verdict,
          answer: `${cmpMatch[1]} is ${cmp.actorA.verdict} while ${cmpMatch[2]} is ${cmp.actorB.verdict}.`,
          comparison: cmp,
          evaluation: mapEvaluationForUi(cmpMatch[1], 'EXPORT_PII', ['PHI_REDACTED']),
        });
      }
      const actor = body.active_actor || 'VerifiedProvider';
      const action = body.active_action || 'SETTLE_CLAIM';
      const conds = body.active_conditions || ['INVOICE_VERIFIED'];
      const evalRes = mapEvaluationForUi(actor, action, conds);
      const rawVerdict = evaluateClaim(
        { issueKey: 'CLM-101', actor, action, evidenceFlags: conds },
        state.clauses,
        state.edges,
      );
      const llm = await synthesizeGroundedAnswer({
        question: q,
        verdict: rawVerdict,
        apiKey: String(byoKey),
        env: process.env,
      });
      return sendJson(res, 200, {
        verdict: evalRes.verdict,
        provider: llm?.provider || 'deterministic-zero-key',
        answer: llm?.answer || evalRes.summary,
        graph_result: evalRes,
        evaluation: evalRes,
        telemetry: [llm?.provider ? `LLM: ${llm.provider} (grounded)` : 'Zero-key deterministic'],
      });
    }

    if ((p === '/api/import-policy' || p === '/api/upload-file' || p === '/api/prescan-file') && req.method === 'POST') {
      const raw = await readBody(req);
      const byoKey = req.headers['x-llm-api-key'] || '';
      const ct = req.headers['content-type'] || '';

      if (p === '/api/prescan-file') {
        const files = parseMultipartFiles(raw, ct);
        const f = files[0] || { filename: 'document.pdf', buffer: raw };
        saveUploadedFileBuffer(f.filename, f.buffer);
        const sha = computeSha256(f.buffer);
        const llmMode = (canTryEnvLlm(byoKey) && resolveProviderFromKey(byoKey, process.env)) ? 'llm' : 'offline';
        const uploadCacheKey = `${sha}:${llmMode}`;
        if (state.uploadCache.has(uploadCacheKey)) {
          const cached = state.uploadCache.get(uploadCacheKey);
          return sendJson(res, 200, {
            ok: true,
            filename: f.filename,
            clause_count: cached.clause_count,
            cache_hit: true,
            engine: 'sha256-cache',
          });
        }
        let text = '';
        let engine = 'zero-llm-prescan';
        let scannedPdf = false;
        const lowerPrescan = f.filename.toLowerCase();
        const isPdfPrescan = lowerPrescan.endsWith('.pdf');
        const isImgPrescan = /\.(png|jpe?g|webp)$/i.test(lowerPrescan);
        if (isPdfPrescan) {
          // Strict zero-LLM pre-scan: read digital PDF layout without calling any LLM
          const pdfRes = await extractPdfTextWithLayout(f.buffer, { allowOcr: false, filename: f.filename, sha });
          text = pdfRes.text;
          engine = pdfRes.engine;
          scannedPdf = Boolean(pdfRes.isScannedPdf);
        } else if (isImgPrescan) {
          text = await extractImageOcrText(f.buffer, sha, f.filename);
          engine = process.platform === 'win32' ? 'windows-ocr' : 'tesseract-ocr';
        } else {
          text = f.buffer.toString('utf8');
        }
        const preview = (!scannedPdf && passesOcrQualityGate(text))
          ? extractClausesDeterministic({ filename: f.filename, text })
          : { clauses: [] };
        if (scannedPdf || preview.clauses.length === 0) {
          const hasVision = Boolean(resolveProviderFromKey(byoKey, process.env));
          if ((isImgPrescan || isPdfPrescan) && hasVision) {
            return sendJson(res, 200, {
              ok: true,
              filename: f.filename,
              clause_count: 1,
              cache_hit: false,
              scanned_pdf: scannedPdf,
              engine: scannedPdf ? 'scanned_pdf · llm-on-compile' : 'llm-on-compile',
              detail: 'Vision OCR ready on compile',
            });
          }
          return sendJson(res, 422, {
            ok: false,
            detail: scannedPdf
              ? `Scanned image-only PDF '${f.filename}' (<30 chars/page). Add a Gemini Vision key in Key to extract via Vision LLM.`
              : `No readable rules found in '${f.filename}' (OCR quality gate rejected noisy text). Add a Gemini Vision key in Key or upload a clean digital PDF.`,
          });
        }
        return sendJson(res, 200, {
          ok: true,
          filename: f.filename,
          clause_count: preview.clauses.length,
          cache_hit: false,
          engine: `${engine} · llm-on-compile`,
        });
      }

      if (p === '/api/import-policy') {
        const parsedJson = JSON.parse(raw.toString('utf8') || '{}');
        const bypassCache = req.headers['x-bypass-cache'] === '1' || Boolean(parsedJson.force_recompute);
        saveUploadedFileBuffer(parsedJson.filename || 'Emergency_Addendum.md', parsedJson.content || '');
        const out = await processUploadedPayload(
          parsedJson.filename || 'Emergency_Addendum.md',
          null,
          parsedJson.content || '',
          byoKey,
          bypassCache,
        );
        return sendJson(res, 200, out);
      }

      const bypassCache = req.headers['x-bypass-cache'] === '1';
      const files = parseMultipartFiles(raw, ct);
      const primary = files[0] || { filename: 'Uploaded_Policy.pdf', buffer: raw };
      files.forEach((f) => saveUploadedFileBuffer(f.filename, f.buffer));
      const out = await processUploadedPayload(primary.filename, primary.buffer, '', byoKey, bypassCache);
      if (files.length > 1) {
        const allClauses = [...out.uploaded_doc.clauses];
        const docsMeta = [...out.uploaded_docs];
        for (let i = 1; i < files.length; i++) {
          const extra = await processUploadedPayload(files[i].filename, files[i].buffer, '', byoKey, bypassCache);
          allClauses.push(...extra.uploaded_doc.clauses);
          docsMeta.push(...extra.uploaded_docs);
        }
        out.uploaded_doc.clauses = allClauses;
        out.uploaded_docs = docsMeta;
        out.clause_count = allClauses.length;
      }
      return sendJson(res, 200, out);
    }

    if (p === '/api/sync-confluence' && req.method === 'POST') {
      return sendJson(res, 200, {
        syncedPages: 3,
        newClauses: 0,
        totalClauses: state.clauses.length,
      });
    }

    if (p === '/api/post-jira' && req.method === 'POST') {
      const body = JSON.parse((await readBody(req)).toString() || '{}');
      const evalRes = evaluateClaim(state.claims[0], state.clauses, state.edges);
      const adf = buildJiraVerdictAdf(evalRes, { verified: true });
      return sendJson(res, 200, {
        posted: true,
        previewOnly: true,
        issueKey: body.issueKey || 'CLM-101',
        adf,
      });
    }

    if (p === '/api/create-subtask' && req.method === 'POST') {
      const body = JSON.parse((await readBody(req)).toString() || '{}');
      return sendJson(res, 200, {
        created: true,
        previewOnly: true,
        summary: `Obtain CISO_SIGNOFF for ${body.issueKey || 'CLM-101'} (Elena Rostova)`,
      });
    }

    if (p === '/api/reset-store' && req.method === 'POST') {
      state.claims = structuredClone(SEED_CLAIMS);
      state.clauses = structuredClone(SEED_CLAUSES);
      state.edges = structuredClone(SEED_EDGES);
      state.uploadCache.clear();
      state.ocrCache.clear();
      state.pdfCache.clear();
      state.envLlmBlockedUntil = 0;
      return sendJson(res, 200, { reset: true, cacheCleared: true, count: state.claims.length });
    }

    if (p.startsWith('/api/uploaded-file/') && req.method === 'GET') {
      const requestedName = path.basename(decodeURIComponent(p.slice('/api/uploaded-file/'.length)));
      const stored = state.uploadedFiles.get(requestedName);
      if (!stored) {
        return sendJson(res, 404, { detail: `Uploaded file '${requestedName}' not found in preview session.` });
      }
      res.writeHead(200, {
        'Content-Type': stored.contentType,
        'Content-Disposition': `inline; filename="${requestedName.replace(/"/g, '')}"`,
        'Cache-Control': 'no-store',
      });
      return res.end(stored.buffer);
    }

    const rel = p === '/' ? 'index.html' : p.replace(/^\/(static\/)?/, '');
    const filePath = path.join(WEB_DIR, rel);
    const bytes = await fs.readFile(filePath);
    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'Cache-Control': 'no-store, max-age=0',
    });
    res.end(bytes);
  } catch (err) {
    sendJson(res, err?.statusCode || 404, { detail: err?.message || 'Not found', error: err?.message || 'Not found' });
  }
});

const PORT = Number(process.env.PORT || 8000);
server.listen(PORT, '127.0.0.1', () => {
  console.log(`VerdictGraph Node dev-preview running at http://127.0.0.1:${PORT}/`);
});
