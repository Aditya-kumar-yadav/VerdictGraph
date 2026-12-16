import { createHash } from 'node:crypto';
import path from 'node:path';

export const KNOWN_CONTROLS = [
  'PHI_REDACTED',
  'CISO_SIGNOFF',
  'HSM_TOKENIZED',
  'DPA_EXECUTED',
  'INVOICE_VERIFIED',
  'MANAGER_APPROVAL',
];

const DOC_HEADER_RE = /^#\s+(.+?)\s*$/;
const META_LINE_RE = /^-\s+\*\*(.+?):\*\*\s+(.+?)\s*$/;
const SECTION_RE = /^##\s+(?!Clause\b)(.+?)\s*$/i;
const CLAUSE_HEADING_RE =
  /^#{2,3}\s+(?:\[([A-Za-z0-9_.-]+)\]\s+(.+?)|Clause\s+([A-Za-z0-9_.-]+)\s*[:\-—]\s*(.+?)|([A-Z]{2,10}-[A-Za-z0-9_.-]+)\s*[:\-—]\s*(.+?))\s*$/i;
const INLINE_BRACKET_ID_RE = /\[([A-Z]{2,10}-(?:Art\d+(?:\.\d+)?|[A-Z0-9.-]{1,16}))\]/i;
const INLINE_EXPLICIT_ID_RE = /^(?:Clause\s+|Section\s+)?([A-Z]{2,10}-(?:Art\d+(?:\.\d+)?|[A-Z0-9.-]+))(?=\s*(?:[:\-—(]|\s|$))/i;
const OVERRIDE_ITEM_RE = /^([A-Za-z0-9_.-]+)(?:\s*\((.+)\))?$/;
const INLINE_OVERRIDE_RE = /\b(?:overrides?|supersedes?|notwithstanding(?:\s+anything\s+in)?|except\s+as\s+(?:provided|set\s+forth)\s+in)\b[:\s]+(?:clause\s+|section\s+)?([^\n;]+)/gi;
const REVERSE_OVERRIDE_RE = /\bsubject\s+to\b[:\s]+(?:clause\s+|section\s+)?([^\n;]+)/gi;
const CLAUSE_ID_TOKEN_RE = /^(?:[A-Z]{2,10}-[A-Za-z0-9.-]+|\d+(?:\.\d+)+)$/i;
const EXPLICIT_HEADER_ID_RE = /(?:^|\b)(?:Section\s+\d+(?:\.\d+)?[:.\s-]+)?(?:Clause|Rule|Policy|Article)\s+([A-Z]{2,10}-[A-Za-z0-9.-]*\d[A-Za-z0-9.-]*)|\b([A-Z]{2,10}-(?:Art\d+(?:\.\d+)?|\d+(?:\.\d+)+|[A-Z]{2,6}-\d+(?:\.\d+)?))\b/i;

function extractExplicitClauseId(text = '') {
  const m = EXPLICIT_HEADER_ID_RE.exec(String(text || ''));
  return m ? (m[1] || m[2] || '').replace(/[.,;:]+$/, '') : '';
}
const FRAMEWORK_CONTROL_RE = /\b(?:HIPAA-[A-Za-z0-9.-]+|GDPR-Art\d+(?:\.\d+)?|SOC2-[A-Za-z0-9.-]+|PCI-DSS(?:-[A-Za-z0-9.-]+)?|ISO-?\d{4,5}(?:-[A-Za-z0-9.-]+)?)\b/gi;

function extractFrameworkControls(text = '', reqs = [], whens = [], unlesses = []) {
  const guardSet = new Set([...(reqs || []), ...(whens || []), ...(unlesses || [])].map((x) => String(x).toUpperCase()));
  const found = [];
  FRAMEWORK_CONTROL_RE.lastIndex = 0;
  let m;
  while ((m = FRAMEWORK_CONTROL_RE.exec(String(text || ''))) !== null) {
    const tok = m[0].replace(/\.$/, '');
    if (tok && !guardSet.has(tok.toUpperCase()) && !found.includes(tok)) {
      found.push(tok);
    }
  }
  return found;
}

function propagateOverrideScope(clauses = [], edges = []) {
  const byId = new Map(clauses.map((c) => [c.id, c]));
  const GENERIC_ACTORS = new Set(['Unspecified', 'Organization', 'All Staff', '']);
  const GENERIC_ACTIONS = new Set(['Unspecified', 'ComplyWithPolicy', 'GENERAL_ACTION', '']);
  for (let pass = 0; pass < 3; pass += 1) {
    for (const e of edges) {
      if (e.type !== 'OVERRIDES') continue;
      const child = byId.get(e.from);
      const parent = byId.get(e.to);
      if (!child || !parent) continue;
      if (GENERIC_ACTORS.has(child.actor || '') && parent.actors && parent.actors.length > 0 && !GENERIC_ACTORS.has(parent.actor || '')) {
        child.actors = [...parent.actors];
        child.actor = parent.actors[0];
      }
      if (GENERIC_ACTIONS.has(child.action || '') && parent.actions && parent.actions.length > 0 && !GENERIC_ACTIONS.has(parent.action || '')) {
        child.actions = [...parent.actions];
        child.action = parent.actions[0];
      }
    }
  }
}
const INLINE_APPLIES_RE = /\bapplies\s+to\s+([A-Za-z0-9_,\s-]+?)(?:\.|;|\n|$)/gi;
const INLINE_REQUIRES_RE = /\brequires?\s+([A-Za-z0-9_,\s-]+?)(?:\.|;|\n|$)/gi;
const INLINE_WHEN_RE = /\bwhen\s+([A-Za-z0-9_,\s-]+?)(?:\.|;|\n|$)/gi;
const INLINE_UNLESS_RE = /\bunless\s+([A-Za-z0-9_,\s-]+?)(?:\.|;|\n|$)/gi;

const CODE_BULLET_RE =
  /^\s*(?:[o•\-*]\s+)?([A-Z]{2,6}\.[A-Z]{2,6}-\d{2}|[A-Z]{2,10}-\d+(?:\.\d+)?)\s*[:\-—]\s*(.+)$/;
const NOISE_LINE_RE =
  /^(?:(?:fig(?:ure)?\.?\s*\d+|table\s+\d+|appendix\s+[a-z0-9]+|this publication is available|national institute of standards|acknowledgments?|references?|table of contents)\b|https?:\/\/|(?:[ivxlcdm]+|\d{1,3})$)/i;
const TOC_DOTS_RE = /\.{4,}\s*\d*\s*$/;

const MODAL_VERB_RE =
  /\b(?:shall(?:\s+not)?|must(?:\s+not)?|will\s+not|won't|should(?:\s+not)?|may(?:\s+not)?|cannot|can't|grants?|prohibit(?:ed)?|forbid(?:den)?|ban(?:ned)?|allow(?:ed)?|deny|denied|unauthorized|disallowed|require[sd]?|enforce[sd]?|protect(?:ed)?|encrypt(?:ed)?|restrict(?:ed)?|audit(?:ed)?|monitor(?:ed)?|authorized|established|integrated|performed)\b/i;

const DOMAIN_EVIDENCE_HINT_RE =
  /\$\d|cross-border|\b(?:mri|phi_redacted|ciso_signoff|dpa_executed|hsm_tokenized|invoice_verified|manager_approval|invoice|patient|hipaa|uk gdpr|gdpr|soc ?2)\b/i;

const ERRATIC_OCR_CASE_RE = /\b[A-Za-z]*(?:[a-z][A-Z][a-z]{1,2}[A-Z]|[A-Z]{2,}[a-z]{1,2}[A-Z])[A-Za-z]*\b/;

export function normalizeOcrSpacing(text = '') {
  return String(text || '')
    .replace(/\b([A-Z]{2,10}-)\s+([A-Z0-9.-]+)/g, '$1$2')
    .replace(/\bClause([A-Z]{2,10}-(?:Art\d+(?:\.\d+)?|[A-Z0-9.-]+))/gi, 'Clause $1')
    .replace(/([A-Za-z0-9])\(/g, '$1 (')
    .replace(/\)([A-Za-z0-9])/g, ') $1')
    .replace(/([A-Za-z]):([A-Za-z])/g, '$1: $2')
    .replace(/([a-z])\.([A-Z][a-z]{2,})/g, '$1. $2')
    .replace(/[ \t]{2,}/g, ' ');
}

export function isGarbledOcrText(flat = '') {
  const s = String(flat || '').trim();
  if (!s || !/\s/.test(s)) return true;
  const tokens = s.split(/\s+/);
  const mushCount = tokens.filter((tok) => {
    const cleaned = tok.replace(/[^a-zA-Z-]/g, '');
    return cleaned.split('-').some((part) => /^[a-z]{24,}$/.test(part));
  }).length;
  if (mushCount > 0 && (tokens.length < 12 || mushCount / tokens.length > 0.15)) {
    return true;
  }
  const realWords = tokens.filter((tok) =>
    /^[A-Za-z][a-zA-Z'-]{1,}$/.test(tok.replace(/[.,;:!?()[\]'"]+$/g, '')),
  );
  if (realWords.length < 3) return true;
  // Reject heavy mixed-case OCR corruption like sEcURrry when no modal rule is present
  const erraticCount = realWords.filter((tok) => ERRATIC_OCR_CASE_RE.test(tok)).length;
  if (erraticCount > 0 && !MODAL_VERB_RE.test(s) && (erraticCount >= 2 || erraticCount / realWords.length >= 0.25)) return true;
  if (erraticCount / realWords.length >= 0.3) return true;

  const nonWsChars = s.replace(/\s/g, '');
  const alnumCount = (nonWsChars.match(/[A-Za-z0-9]/g) || []).length;
  if (nonWsChars.length > 0 && alnumCount / nonWsChars.length < 0.5) return true;
  return false;
}

export function passesOcrQualityGate(text = '') {
  const flat = normalizeOcrSpacing(text).replace(/\s+/g, ' ').trim();
  if (flat.length < 24) return false;
  return !isGarbledOcrText(flat);
}

const EXPLICIT_DENY_RE =
  /\b(?:deny|denied|prohibit(?:ed)?|forbid(?:den)?|ban(?:ned)?|unauthorized|not\s+authorized|disallowed|barred\s+from|shall\s+not|will\s+not|must\s+not|may\s+not|should\s+not|cannot|can't|won't|shan't|not\s+permitted|not\s+allowed|agrees?\s+not\s+to|no\s+right\s+to|restricted\s+from|no\s+(?:user|contractor|party|employee|person)\s+(?:may|shall|can)|under\s+no\s+circumstances|never)\b/i;

const EXPLICIT_ALLOW_RE =
  /\b(?:allow(?:ed)?|permit(?:ted)?|eligible|entitled|hereby\s+grants?|grants?|authorized\s+to|may\s+(?:access|export|use|share|transfer|engage|run|send|process|store|maintain|retain|connect|install|copy|deploy|execute|modify|qualify|settle))\b/i;

const STRUCTURED_DIRECTIVE_RE = /\b(?:ALLOW|DENY|REQUIRE)\s+([A-Z][A-Za-z0-9_]+)\s+([A-Z][A-Za-z0-9_]+)\b/g;

const ALL_CAPS_HEADING_RE = /^[A-Z0-9][A-Z0-9\s,&/\-.:()§]{2,72}$/;
const NUMBERED_HEADING_RE =
  /^(?:Section|Article|Part|§)?\s*\d+(?:\.\d+)*[.:)]?\s+[A-Z][A-Za-z0-9\s,&/\-()]{2,60}$/;
const INLINE_SECTION_PREFIX_RE =
  /^\s*((?:Section|Article|Part|§)?\s*\d+(?:\.\d+)*\.?\s+[A-Z][A-Za-z0-9,&/\-\s]{1,42}?)(?::\s+|\.\s+|\s+[-—]\s+)(.+)$/;
const INLINE_ALLCAPS_SEC_RE =
  /^\s*([A-Z][A-Z0-9\s,&/\-]{3,40}?)(?::\s+|\.\s+|\s+[-—]\s+)(.+)$/;
const NOSPACE_BANNER_RE = /^[A-Z0-9_-]{14,}$/;

const KNOWN_MERGED_HEADERS = {
  CONFIDENTIALINFORMATION: 'CONFIDENTIAL INFORMATION',
  RETURNOFMATERIAL: 'RETURN OF MATERIAL',
  GRANTEDRIGHTS: 'GRANTED RIGHTS',
  GRANTOFLICENSE: 'GRANT OF LICENSE',
  DATAPRIVACY: 'DATA PRIVACY',
  ACCESSCONTROL: 'ACCESS CONTROL',
};

const STOP_ENTITY_WORDS = new Set([
  'the', 'a', 'an', 'any', 'all', 'such', 'each', 'every', 'this', 'that', 'other',
  'to', 'of', 'for', 'with', 'without', 'or', 'and', 'in', 'on', 'by', 'from', 'into',
]);

const MODAL_ACTOR_ACTION_RE =
  /(?:^|[.;:\n]\s*)(?:(?:upon|during|before|after)\s+[^,]{3,40},\s*)?((?:the\s+)?[A-Za-z][A-Za-z0-9_-]{1,30}(?:\s+(?!shall\b|will\b|must\b|may\b|should\b|agrees?\b|is\b|are\b)[A-Za-z0-9_-]{2,24}){0,2})\s+(?:shall\s+not|will\s+not|must\s+not|may\s+not|should\s+not|cannot|can't|won't|agrees?\s+not\s+to|is\s+prohibited\s+from|are\s+prohibited\s+from|shall|must|may|should|agrees?\s+to|hereby\s+grants?|grants?)\s+(?!not\b)([a-zA-Z][a-zA-Z0-9_-]{2,20}(?:\s+[a-zA-Z0-9_-]{2,24}){0,4})/i;

const GENERIC_FILE_PREFIX_RE =
  /^(?:IMAGES?|IMG|SCAN|PHOTO|PIC|DOC|DOCUMENT|FILE|UPLOAD|PAGE|SCREENSHOT|UNTITLED|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{14,})(?:[-_\s]*\d+)?$/i;

const UUID_OR_HEX_FILENAME_RE =
  /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,})(?:[-_\s]*\d+)?$/i;

export function extractDocumentMetaLabel(rawText = '') {
  const txt = String(rawText || '');
  const idMatch = txt.match(/(?:Document\s*ID|Policy\s*ID|Doc\s*ID|Document\s*Code)\s*[:\-—]\s*`?([A-Z]{2,12}[A-Z0-9._-]{2,32})`?/i);
  if (idMatch) return idMatch[1].trim();
  const tokenMatch = txt.match(/\b([A-Z]{2,8}-POL-[0-9]+(?:\.[0-9]+)*(?:-REV\d+)?)\b/);
  if (tokenMatch) return tokenMatch[1].trim();
  const h1Match = txt.match(/^#\s+([^\n]{3,48})$/m);
  if (h1Match) return h1Match[1].trim();
  return '';
}

export function resolveDisplaySourceName(filename = 'Uploaded_Policy.md', rawText = '', extracted = null) {
  const cleanName = path.basename(String(filename || 'Uploaded_Policy.md'));
  const parsed = path.parse(cleanName);
  const ext = parsed.ext || '.md';
  const metaLabel = extractDocumentMetaLabel(rawText)
    || (extracted && typeof extracted === 'object' && extracted.documentId ? String(extracted.documentId).trim() : '');
  if (UUID_OR_HEX_FILENAME_RE.test(parsed.name)) {
    if (metaLabel) return metaLabel.replace(/[^\w.-]+/g, '-');
    return `Uploaded_Policy${ext}`;
  }
  return cleanName;
}

const WITHOUT_CONSENT_RE =
  /\b(?:without|absent|unless)\s+(?:first\s+)?(?:obtaining\s+)?(?:the\s+)?(?:prior\s+)?(?:express\s+)?(?:written\s+)?(?:consent|permission|authorization)\b/i;

const ACTOR_KEYWORDS = {
  Staff: [/\bstaff\b/i, /\bteam members?\b/i],
  Employer: [/\bemployers?\b/i],
  DataController: [/\bdata controllers?\b/i, /\bcontrollers?\b/i],
  DataProcessor: [/\bdata processors?\b/i, /\bprocessors?\b/i],
  VerifiedProvider: [/\bverifiedproviders?\b/i, /\bverified providers?\b/i, /\boutpatient\b/i, /\bmedical providers?\b/i, /\bhealthcare providers?\b/i],
  ReleaseEngineer: [/\breleaseengineers?\b/i, /\brelease engineers?\b/i],
  ExternalContractor: [/\bexternalcontractor\b/i, /\bexternal contractors?\b/i],
  Contractor: [/\bcontractors?\b/i, /\bfreelancers?\b/i, /\bexternal (?:party|staff|developer|personnel)\b/i],
  Vendor: [/\bvendors?\b/i, /\bsuppliers?\b/i, /\bthird[- ]part(?:y|ies)\b/i, /\bservice providers?\b/i],
  FullTimeEmployee: [/\bemployees?\b/i, /\bpersonnel\b/i, /\bworkforce\b/i, /\bfulltimeemployee\b/i],
  Subprocessor: [/\bsubprocessors?\b/i, /\bsub-processors?\b/i, /\bdownstream\b/i],
  EngineeringLead: [/\bengineeringlead\b/i, /\bengineering leads?\b/i],
  SecurityAuditor: [/\bsecurityauditor\b/i, /\bauditors?\b/i],
  Customer: [/\bcustomers?\b/i, /\bclients?\b/i, /\bindividuals?\b/i],
  User: [/\busers?\b/i],
  Organization: [/\borganizations?\b/i, /\borganizational\b/i, /\benterprise\b/i],
};

const ACTION_KEYWORDS = {
  SETTLE_CLAIM: [/\bsettle_claim\b/i, /\bfast-track settlement\b/i, /\boutpatient medical claims\b/i, /\bsettle(?:ment)? claims?\b/i],
  EXPORT_LEDGER: [/\bexport_ledger\b/i, /\bsettlement ledgers?\b/i, /\bcardholder records?\b/i, /\bexport .*ledger\b/i],
  EXPORT_PII: [/\bexport_pii\b/i, /\bexportcustomerpii\b/i, /\bexport(?:ing)?\s+(?:(?:eu|uk|customer|gdpr)\s+)*(?:pii|personal data)\b/i, /\bprivacy risks?\b/i],
  ProcessPersonalData: [/\bpersonal data\b/i, /\bdata protection\b/i, /\buk gdpr\b/i, /\bgdpr\b/i],
  HandleCredentials: [/\bpasswords?\b/i, /\bpassphrases?\b/i, /\bcredentials?\b/i, /\bauthentication\b/i],
  ProtectSystems: [/\binformation security\b/i, /\bit systems?\b/i, /\bworkstations?\b/i, /\blaptops?\b/i],
  AccessProdDB: [/\baccessproddb\b/i, /\bdatabases?\b/i, /\bprod(?:uction)? db\b/i],
  ShareTelemetryLogs: [/\bsharetelemetrylogs\b/i, /\btelemetry\b/i, /\bshare\s+logs?\b/i],
  SubcontractProcessing: [/\bsubcontractprocessing\b/i, /\bsubcontract(?:ing)?\b/i, /\bsupply chains?\b/i],
  UseExternalLLM: [/\buseexternalllm\b/i, /\bexternal llm\b/i, /\bgenerative ai\b/i, /\bllm\b/i],
  DeployUnencrypted: [/\bdeployunencrypted\b/i, /\bunencrypted\b/i, /\bencrypt(?:ion|ed)?\b/i],
  BypassMFA: [/\bbypassmfa\b/i, /\bbypass mfa\b/i, /\bmfa\b/i, /\bmulti-factor\b/i],
  RespondToIncidents: [/\bincident planning\b/i, /\bincident response\b/i, /\brecovery activities\b/i],
  ManageCyberRisk: [/\bcybersecurity risks?\b/i, /\brisk management\b/i, /\bassessment\b/i],
};

const CONDITION_KEYWORDS = {
  PHI_REDACTED: [/\bphi_redacted\b/i, /\banonymiz\w*\b/i, /\bredact\w*\b/i, /\bmasked\b/i, /\bphi\b/i],
  CISO_SIGNOFF: [/\bciso_signoff\b/i, /\bwrittencisoapproval\b/i, /\bciso\b/i, /\bwritten approval\b/i, /\bwritten consent\b/i, /\bsecurity sign-?off\b/i],
  HSM_TOKENIZED: [/\bhsm_tokenized\b/i, /\btokeniz\w*\b/i, /\bhsm\b/i],
  DPA_EXECUTED: [/\bdpa_executed\b/i, /\bdpaexecuted\b/i, /\bdpa\b/i, /\bdata processing agreement\b/i],
  INVOICE_VERIFIED: [/\binvoice_verified\b/i, /\binvoice verified\b/i],
  MANAGER_APPROVAL: [/\bmanager_approval\b/i, /\bmanagerapproval\b/i, /\bmanager approval\b/i],
  SOC2TypeIIValid: [/\bsoc2typeiivalid\b/i, /\bsoc ?2\b/i, /\bdue diligence\b/i],
  ZeroTrustVPN: [/\bzerotrustvpn\b/i, /\bvpn\b/i],
};

const TRIGGER_KEYWORDS = {
  RegionIsEU: [/\bregioniseu\b/i, /\beuropean\b/i, /\bgdpr\b/i, /\beea\b/i],
  EmergencyIncidentDeclared: [/\bemergencyincidentdeclared\b/i, /\bemergency\b/i, /\boutage\b/i],
};

export function computeSha256(content) {
  const input =
    content instanceof Uint8Array || Buffer.isBuffer(content)
      ? content
      : String(content ?? '');
  return createHash('sha256').update(input).digest('hex');
}

function splitCsv(value = '') {
  return String(value)
    .split(',')
    .map((item) => item.trim().replace(/^`|`$/g, ''))
    .filter(Boolean);
}

function parseOverrideSpecs(value = '') {
  const specs = [];
  const trimmed = String(value).trim();
  const singleMatch = OVERRIDE_ITEM_RE.exec(trimmed);
  if (singleMatch && trimmed.includes('(')) {
    specs.push({ targetId: singleMatch[1], reason: (singleMatch[2] || '').trim() });
    return specs;
  }
  for (const item of splitCsv(trimmed)) {
    const m = OVERRIDE_ITEM_RE.exec(item);
    if (m) specs.push({ targetId: m[1], reason: (m[2] || '').trim() });
  }
  return specs;
}

function toPascalIdentifier(phrase = '', maxWords = 3) {
  const words = String(phrase)
    .split(/\s+/)
    .map((w) => w.replace(/[^A-Za-z0-9]/g, ''))
    .filter((w) => w && !STOP_ENTITY_WORDS.has(w.toLowerCase()))
    .slice(0, maxWords);
  if (words.length === 0) return '';
  return words.map((w) => w[0].toUpperCase() + w.slice(1)).join('');
}

function normalizeActorIdentifier(actor = '') {
  const s = String(actor);
  if (s.length > 4 && s.endsWith('s') && !/(?:ss|us|is|as)$/i.test(s)) {
    return s.slice(0, -1);
  }
  return s;
}

function inferModalActorAction(text = '') {
  const normalizedText = String(text).replace(/^\[[A-Za-z0-9_.-]+\]\s*(?:[:\-—]\s*)?/, '');
  const m = MODAL_ACTOR_ACTION_RE.exec(normalizedText);
  if (!m) return { actor: null, action: null };
  const rawActor = m[1].trim();
  const rawAction = m[2]
    .trim()
    .split(/\b(?:unless|except|without|within|before|after|under|subject|provided)\b/i)[0]
    .trim();
  const actor = normalizeActorIdentifier(toPascalIdentifier(rawActor, 3));
  const action = toPascalIdentifier(rawAction, 3);
  if (actor.length < 3 || action.length < 4) return { actor: null, action: null };
  return { actor, action };
}

function isSectionHeading(line = '') {
  const s = line.trim();
  if (!s || s.length > 85) return false;
  if (/^#{1,4}\s+\S+/.test(s)) return true;
  if (STRUCTURED_DIRECTIVE_RE.test(s) || CODE_BULLET_RE.test(s)) return false;
  STRUCTURED_DIRECTIVE_RE.lastIndex = 0;
  if (NUMBERED_HEADING_RE.test(s) && !/[.;]$/.test(s) && !/\b(?:shall|will|must|may|cannot|prohibited|forbidden)\b/i.test(s)) {
    return true;
  }
  if (MODAL_VERB_RE.test(s)) return false;
  if (/[.;]$/.test(s)) return false;
  if (KNOWN_CONTROLS.some((ctrl) => s.toUpperCase().includes(ctrl))) return false;
  const alpha = s.match(/[A-Za-z]/g) || [];
  if (alpha.length >= 3 && ALL_CAPS_HEADING_RE.test(s) && !Object.values(CONDITION_KEYWORDS).some((pats) => pats.some((p) => p.test(s)))) {
    const uppers = alpha.filter((ch) => ch >= 'A' && ch <= 'Z').length;
    if (uppers / alpha.length >= 0.85) return true;
  }
  return false;
}

function cleanSectionLabel(rawSec = '', defaultSection = 'Imported Text') {
  const sec = rawSec.replace(/^#+/, '').replace(/^[\s:-]+|[\s:-]+$/g, '');
  if (!sec || NOSPACE_BANNER_RE.test(sec)) return defaultSection;
  if (sec.split(/\s+/).some((tok) => tok.length >= 20)) return defaultSection;
  return sec.slice(0, 48).trimEnd();
}

export function cleanDocumentNoise(rawText = '') {
  const rawLines = String(rawText).split(/\r?\n/);
  const freq = new Map();
  for (const ln of rawLines) {
    const norm = ln.trim().replace(/\s+/g, ' ');
    if (norm.length >= 4 && norm.length <= 120) {
      freq.set(norm, (freq.get(norm) || 0) + 1);
    }
  }
  const cleaned = [];
  for (const ln of rawLines) {
    const s = ln.trim();
    if (!s) {
      cleaned.push('');
      continue;
    }
    const norm = s.replace(/\s+/g, ' ');
    if ((freq.get(norm) || 0) >= 3) continue;
    if (TOC_DOTS_RE.test(s) || NOISE_LINE_RE.test(s)) continue;
    cleaned.push(s);
  }
  return cleaned.join('\n');
}

export function extractStructuredCodeBlocks(cleanedText = '') {
  const entries = [];
  let currentCode = null;
  let buf = [];
  const flush = () => {
    if (currentCode && buf.length > 0) {
      entries.push([currentCode, buf.join(' ').trim()]);
    }
    currentCode = null;
    buf = [];
  };
  for (const ln of String(cleanedText).split(/\r?\n/)) {
    const s = ln.trim();
    if (!s) {
      flush();
      continue;
    }
    const m = CODE_BULLET_RE.exec(s);
    if (m) {
      flush();
      currentCode = m[1].trim();
      buf = [m[2].trim()];
    } else if (currentCode) {
      if (/^(?:[o•\-*]\s+[A-Z]|#{1,3}\s+|\d+\.\s+[A-Z])/.test(s)) {
        flush();
      } else {
        buf.push(s);
      }
    }
  }
  flush();
  return entries;
}

export function segmentSectionsAndParagraphs(cleanedText = '', defaultSection = 'Imported Text') {
  const rawLines = String(cleanedText).split(/\r?\n/);
  let activeSection = defaultSection;
  const segments = [];
  let buf = [];
  let bufStart = null;
  let bufEnd = null;

  const flush = () => {
    if (buf.length > 0 && bufStart !== null && bufEnd !== null) {
      segments.push([activeSection, buf.join(' ').trim(), bufStart, bufEnd]);
    }
    buf = [];
    bufStart = null;
    bufEnd = null;
  };

  rawLines.forEach((rawLn, idx) => {
    const lineNo = idx + 1;
    const s = rawLn.trim();
    if (!s) {
      flush();
      return;
    }
    const mergedKey = s.toUpperCase().replace(/[^A-Z0-9]/g, '');
    if (KNOWN_MERGED_HEADERS[mergedKey]) {
      flush();
      activeSection = KNOWN_MERGED_HEADERS[mergedKey];
      return;
    }
    if (NOSPACE_BANNER_RE.test(s)) {
      flush();
      return;
    }
    if (isSectionHeading(s)) {
      flush();
      activeSection = cleanSectionLabel(s, defaultSection);
      return;
    }
    const inlineM = INLINE_SECTION_PREFIX_RE.exec(s) || INLINE_ALLCAPS_SEC_RE.exec(s);
    if (inlineM && inlineM[2].trim().length >= 15 && !MODAL_VERB_RE.test(inlineM[1])) {
      flush();
      activeSection = cleanSectionLabel(inlineM[1], activeSection);
      bufStart = lineNo;
      bufEnd = lineNo;
      buf.push(inlineM[2].trim());
      return;
    }
    if (bufStart === null) bufStart = lineNo;
    bufEnd = lineNo;
    buf.push(s);
  });
  flush();
  return segments;
}

function attachConsentException(text = '', effect = 'REQUIRE', unless = [], requires = []) {
  if (effect !== 'DENY' || unless.length > 0) return;
  if (WITHOUT_CONSENT_RE.test(text)) {
    const hasCiso = requires.includes('CISO_SIGNOFF') || requires.includes('WrittenCISOApproval');
    if (!hasCiso && !unless.includes('ObtainingConsent')) {
      unless.push('ObtainingConsent');
    } else if (/obtaining/i.test(text) && !unless.includes('ObtainingConsent')) {
      unless.push('ObtainingConsent');
    }
  }
}

function deriveClausePrefix(stem = '', secName = '', bodyText = '') {
  const cleanStem = stem.replace(/[^A-Za-z0-9]/g, '').toUpperCase();
  if (cleanStem && !GENERIC_FILE_PREFIX_RE.test(stem)) {
    return cleanStem.slice(0, 6);
  }
  const combined = `${secName} ${bodyText.slice(0, 120)}`.toLowerCase();
  if (/(privacy|personal data|pii|gdpr|data protection)/.test(combined)) return 'PRIV';
  if (/(access control|unauthorized|password|mfa|security|encrypt)/.test(combined)) return 'SEC';
  if (/(license|sublicense|software|licensor|grant)/.test(combined)) return 'LIC';
  if (/(confidential|non-disclosure|nda|proprietary)/.test(combined)) return 'NDA';
  if (/(liability|indemnif|warranty|sla|vendor)/.test(combined)) return 'SLA';
  if (secName && !secName.startsWith('Page ') && secName !== 'Imported Text' && secName !== 'Framework Control') {
    const words = secName
      .split(/\s+/)
      .map((w) => w.replace(/[^A-Za-z]/g, '').toUpperCase())
      .filter(Boolean);
    if (words.length >= 2) return words.slice(0, 4).map((w) => w[0]).join('').slice(0, 4) || 'POL';
    if (words.length === 1) return words[0].slice(0, 4);
  }
  return 'POL';
}

export function parsePolicyMarkdown(rawText = '', filename = 'Uploaded_Policy.md', ownerName = 'Compliance Owner', ownerTeam = 'Risk & Governance') {
  const displaySource = resolveDisplaySourceName(filename, rawText);
  const lines = String(rawText).split(/\r?\n/);
  const stem = path.parse(displaySource).name || 'POLICY';
  let currentSection = 'General';
  const clauses = [];
  const edges = [];

  let current = null;
  let proseLines = [];

  const finalize = (endLine) => {
    if (!current) return;
    current.verbatimQuote = proseLines.filter(Boolean).join(' ').trim() || current.title;
    current.lineRange = `L${current.startLine}-L${Math.max(current.startLine, endLine)}`;
    delete current.startLine;
    clauses.push(current);
    current = null;
    proseLines = [];
  };

  lines.forEach((rawLine, idx0) => {
    const lineNo = idx0 + 1;
    const line = rawLine.trim();
    if ((idx0 === 0 || !line) && DOC_HEADER_RE.test(line)) {
      return;
    }
    const secM = SECTION_RE.exec(line);
    if (secM) {
      finalize(lineNo - 1);
      currentSection = secM[1].trim();
      return;
    }
    const clM = CLAUSE_HEADING_RE.exec(line);
    if (clM) {
      finalize(lineNo - 1);
      const id = (clM[1] || clM[3] || clM[5] || `MD-${clauses.length + 1}`).trim();
      const title = (clM[2] || clM[4] || clM[6] || id).trim();
      current = {
        id,
        title,
        sourceDoc: displaySource,
        section: currentSection,
        startLine: lineNo,
        lineRange: `L${lineNo}-L${lineNo}`,
        verbatimQuote: '',
        actor: 'Organization',
        actors: ['Organization'],
        action: 'ComplyWithPolicy',
        actions: ['ComplyWithPolicy'],
        effect: 'REQUIRE',
        priority: 50,
        requiredControls: [],
        whenControls: [],
        unlessControls: [],
        exempts: [],
        controls: [],
        ownerName,
        ownerTeam,
      };
      proseLines = [];
      return;
    }
    const metaM = META_LINE_RE.exec(line);
    if (metaM && current) {
      const key = metaM[1].trim().toLowerCase();
      const val = metaM[2].trim().replace(/^`|`$/g, '');
      if (key === 'effect') current.effect = val.toUpperCase();
      else if (key === 'priority') current.priority = Number.parseInt(val, 10) || 50;
      else if (key === 'actors') {
        current.actors = splitCsv(val);
        if (current.actors[0]) current.actor = current.actors[0];
      } else if (key === 'actions') {
        current.actions = splitCsv(val);
        if (current.actions[0]) current.action = current.actions[0];
      } else if (key === 'requires') current.requiredControls = splitCsv(val);
      else if (key === 'when') current.whenControls = splitCsv(val);
      else if (key === 'unless') current.unlessControls = splitCsv(val);
      else if (key === 'exempts') current.exempts = splitCsv(val);
      else if (key === 'controls') current.controls = splitCsv(val);
      else if (key === 'overrides') {
        parseOverrideSpecs(val).forEach((ov) => {
          edges.push({
            id: `edge-md-${edges.length + 1}`,
            from: current.id,
            to: ov.targetId,
            type: 'OVERRIDES',
            label: ov.reason || `${current.id} overrides ${ov.targetId}`,
          });
        });
      }
      return;
    }
    if (current && line) proseLines.push(line);
  });
  finalize(lines.length);

  if (clauses.length === 0) {
    return parseFreeformDocument({ filename, text: rawText, ownerName, ownerTeam });
  }
  return {
    sha256: computeSha256(rawText),
    filename: displaySource,
    docId: `DOC-${stem.toUpperCase().slice(0, 16)}`,
    clauses,
    edges,
  };
}

export function parsePolicyJson(rawText = '', filename = 'policy.json', ownerName = 'Compliance Owner', ownerTeam = 'Risk & Governance') {
  const payload = JSON.parse(rawText);
  const displaySource = payload?.id ? String(payload.id) : resolveDisplaySourceName(filename, rawText);
  const rawClauses = Array.isArray(payload?.clauses) ? payload.clauses : [];
  const clauses = [];
  const edges = [];

  rawClauses.forEach((item, idx) => {
    if (!item || typeof item !== 'object' || !item.id) return;
    const id = String(item.id);
    const actors = Array.isArray(item.actors) && item.actors.length ? item.actors.map(String) : ['Organization'];
    const actions = Array.isArray(item.actions) && item.actions.length ? item.actions.map(String) : ['ComplyWithPolicy'];
    const effRaw = String(item.effect || 'REQUIRE').toUpperCase();
    const effect = effRaw === 'ALLOW' || effRaw === 'DENY' ? effRaw : 'REQUIRE';
    const ls = Number(item.line_start || item.startLine || idx + 1);
    const le = Number(item.line_end || item.endLine || ls);

    clauses.push({
      id,
      title: String(item.title || id),
      sourceDoc: displaySource,
      section: String(item.section || 'General'),
      lineRange: String(item.lineRange || `L${ls}-L${le}`),
      verbatimQuote: String(item.text || item.verbatimQuote || item.title || id),
      actor: actors[0],
      actors,
      action: actions[0],
      actions,
      effect,
      priority: Number(item.priority || (effect === 'DENY' ? 60 : 50)),
      requiredControls: Array.isArray(item.requires) ? item.requires.map(String) : [],
      whenControls: Array.isArray(item.when) ? item.when.map(String) : [],
      unlessControls: Array.isArray(item.unless) ? item.unless.map(String) : [],
      exempts: Array.isArray(item.exempts) ? item.exempts.map(String) : [],
      controls: Array.isArray(item.controls) ? item.controls.map(String) : [],
      ownerName,
      ownerTeam,
    });

    (Array.isArray(item.overrides) ? item.overrides : []).forEach((ov) => {
      const targetId = typeof ov === 'object' ? String(ov.target || ov.target_id || '') : String(ov || '');
      const reason = typeof ov === 'object' ? String(ov.reason || '') : `${id} overrides ${targetId}`;
      if (targetId) {
        edges.push({
          id: `edge-json-${edges.length + 1}`,
          from: id,
          to: targetId,
          type: 'OVERRIDES',
          label: reason || `${id} overrides ${targetId}`,
        });
      }
    });
  });

  return {
    sha256: computeSha256(rawText),
    filename,
    clauses,
    edges,
  };
}

export function parseFreeformDocument({
  filename = 'Uploaded_Policy.md',
  text = '',
  defaultActor = null,
  defaultAction = null,
  ownerName = 'Compliance Owner',
  ownerTeam = 'Risk & Governance',
  pageNum = null,
}) {
  const rawText = normalizeOcrSpacing(String(text || ''));
  const displaySource = resolveDisplaySourceName(filename, rawText);
  const stem = path.parse(displaySource).name.replace(/[^A-Za-z0-9]+/g, '-').replace(/^-|-$/g, '').toUpperCase() || 'DOC';
  const cleanedText = cleanDocumentNoise(rawText);
  const hasMdClauses = /^#{2,3}\s+/m.test(rawText);
  const codeEntries = !hasMdClauses ? extractStructuredCodeBlocks(cleanedText) : [];

  const candidateItems = [];
  if (hasMdClauses) {
    const blocks = rawText
      .split(/(?=^#{2,3}\s+)/m)
      .map((b) => b.trim())
      .filter((b) => b.length > 15 && !(b.startsWith('# ') && !b.includes('\n##') && b.split(/\r?\n/).length <= 2));
    let curLine = 1;
    blocks.slice(0, 25).forEach((b, idx0) => {
      const lc = Math.max(1, b.split(/\r?\n/).length);
      candidateItems.push([null, null, pageNum ? `Page ${pageNum}` : 'Imported Text', b, idx0 + 1, curLine, curLine + lc - 1]);
      curLine += lc + 1;
    });
  } else if (codeEntries.length >= 3) {
    const rawLines = cleanedText.split(/\r?\n/);
    const lineMap = new Map();
    for (const [code] of codeEntries) {
      for (let i = 0; i < rawLines.length; i++) {
        const st = rawLines[i].trim();
        if (st.startsWith(code) || new RegExp(`^[o•\\-*\\s]*${code.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`).test(st)) {
          lineMap.set(code, [i + 1, i + 1]);
          break;
        }
      }
    }
    const scored = codeEntries.map(([code, body], i) => {
      const low = body.toLowerCase();
      const aHits = Object.values(ACTOR_KEYWORDS).filter((pats) => pats.some((p) => p.test(low))).length;
      const actHits = Object.values(ACTION_KEYWORDS).filter((pats) => pats.some((p) => p.test(low))).length;
      const cHits = Object.values(CONDITION_KEYWORDS).filter((pats) => pats.some((p) => p.test(low))).length;
      const score = aHits * 4 + actHits * 4 + cHits * 2 + (MODAL_VERB_RE.test(low) ? 1 : 0);
      return { score, idx: i + 1, code, body };
    });
    scored.sort((a, b) => (b.score - a.score) || (a.idx - b.idx));
    const chosen = scored.slice(0, 18).sort((a, b) => a.idx - b.idx);
    chosen.forEach(({ idx, code, body }) => {
      const [ls, le] = lineMap.get(code) || [idx, idx];
      candidateItems.push([code, code, pageNum ? `Page ${pageNum}` : 'Framework Control', body, idx, ls, le]);
    });
  } else {
    const defaultSec = pageNum ? `Page ${pageNum}` : 'Imported Text';
    const segmented = segmentSectionsAndParagraphs(cleanedText, defaultSec);
    let filtered = [];
    for (const [sec, blk, ls, le] of segmented) {
      const flat = blk.replace(/\s+/g, ' ').trim();
      if (NOISE_LINE_RE.test(flat) || TOC_DOTS_RE.test(flat) || isGarbledOcrText(flat)) continue;
      STRUCTURED_DIRECTIVE_RE.lastIndex = 0;
      const hasDirective = STRUCTURED_DIRECTIVE_RE.test(flat) || EXPLICIT_DENY_RE.test(flat) || EXPLICIT_ALLOW_RE.test(flat);
      STRUCTURED_DIRECTIVE_RE.lastIndex = 0;
      if (flat.length < 35 && !hasDirective) continue;
      if (!MODAL_VERB_RE.test(flat) && !hasDirective) continue;
      filtered.push([sec, flat, ls, le]);
    }
    if (filtered.length === 0 && segmented.length > 0) {
      for (const [sec, blk, ls, le] of segmented.slice(0, 5)) {
        const flat = blk.replace(/\s+/g, ' ').trim();
        if (NOISE_LINE_RE.test(flat) || TOC_DOTS_RE.test(flat) || isGarbledOcrText(flat)) continue;
        STRUCTURED_DIRECTIVE_RE.lastIndex = 0;
        const hasDir = STRUCTURED_DIRECTIVE_RE.test(flat);
        STRUCTURED_DIRECTIVE_RE.lastIndex = 0;
        if (MODAL_VERB_RE.test(flat) || hasDir || DOMAIN_EVIDENCE_HINT_RE.test(flat)) {
          filtered.push([sec, flat, ls, le]);
        }
      }
    }
    if (filtered.length === 1) {
      const [sec, flat, ls] = filtered[0];
      const numberedBlocks = flat
        .split(/\s+(?=\d{1,2}\.\s+[A-Z])/)
        .map((b) => b.trim())
        .filter((b) => b.length > 18 && (MODAL_VERB_RE.test(b) || EXPLICIT_DENY_RE.test(b) || EXPLICIT_ALLOW_RE.test(b)));
      if (numberedBlocks.length > 1) {
        filtered = numberedBlocks.slice(0, 12).map((blk, i) => [sec, blk, ls + i, ls + i]);
      } else if (flat.length > 220) {
        const sentences = flat
          .split(/(?<=[.!?])\s+(?=[A-Z0-9\[])/)
          .map((s) => s.trim())
          .filter((s) => s.length > 18 && (MODAL_VERB_RE.test(s) || EXPLICIT_DENY_RE.test(s) || EXPLICIT_ALLOW_RE.test(s)))
          .slice(0, 8);
        if (sentences.length > 1) {
          filtered = sentences.map((sent, i) => [sec, sent, ls + i, ls + i]);
        }
      }
    }
    filtered.slice(0, 18).forEach(([sec, blk, ls, le], idx0) => {
      candidateItems.push([null, null, sec, blk, idx0 + 1, ls, le]);
    });
  }

  const clauses = [];
  const edges = [];

  for (const [presetId, presetTitle, secName, block, idx, lineStart, lineEnd] of candidateItems) {
    const lines = block.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    const firstLine = lines[0] || `Clause ${idx}`;
    const bodyText = (!presetId && firstLine.startsWith('#') && lines.length > 1 ? lines.slice(1) : lines).join(' ');
    const bodyLow = bodyText.toLowerCase();

    let cid;
    let heading;
    if (presetId) {
      cid = presetId;
      heading = `${presetTitle}: ${bodyText.split(/\s+/).slice(0, 7).join(' ')}…`;
    } else {
      const headingMatch = CLAUSE_HEADING_RE.exec(firstLine);
      const inlineBr = INLINE_BRACKET_ID_RE.exec(firstLine);
      const inlineExp = INLINE_EXPLICIT_ID_RE.exec(firstLine);
      const deepExplicitId = extractExplicitClauseId(firstLine) || extractExplicitClauseId(bodyText.slice(0, 140));
      if (headingMatch) {
        cid = (headingMatch[1] || headingMatch[3] || headingMatch[5] || deepExplicitId || `${deriveClausePrefix(stem, secName, bodyText)}-${idx}`).trim();
        heading = (headingMatch[2] || headingMatch[4] || headingMatch[6] || cid).trim();
      } else if (inlineBr) {
        cid = inlineBr[1];
        heading = firstLine.slice(0, 64).replace(/^#+\s*/, '').trim() || cid;
      } else if (inlineExp) {
        cid = inlineExp[1];
        heading = firstLine.slice(0, 64).replace(/^#+\s*/, '').trim() || cid;
      } else if (deepExplicitId) {
        cid = deepExplicitId;
        heading = firstLine.slice(0, 64).replace(/^#+\s*/, '').trim() || cid;
      } else {
        cid = `${deriveClausePrefix(stem, secName, bodyText)}-${idx}`;
        const cleanFirst = firstLine.replace(/^\d+\.?\s+/, '').replace(/^#+\s*/, '').trim();
        heading =
          secName && secName !== 'Imported Text' && secName !== 'Framework Control' && !secName.startsWith('Page ')
            ? secName
            : cleanFirst.slice(0, 64) || `Clause ${idx}`;
      }
    }

    let effect = 'REQUIRE';
    if (EXPLICIT_DENY_RE.test(bodyLow)) effect = 'DENY';
    else if (EXPLICIT_ALLOW_RE.test(bodyLow)) effect = 'ALLOW';

    const actors = Object.entries(ACTOR_KEYWORDS)
      .filter(([, pats]) => pats.some((p) => p.test(bodyLow)))
      .map(([k]) => k);
    let mDir;
    STRUCTURED_DIRECTIVE_RE.lastIndex = 0;
    while ((mDir = STRUCTURED_DIRECTIVE_RE.exec(bodyText)) !== null) {
      if (!actors.includes(mDir[1])) actors.push(mDir[1]);
    }
    INLINE_APPLIES_RE.lastIndex = 0;
    let am;
    while ((am = INLINE_APPLIES_RE.exec(bodyText)) !== null) {
      splitCsv(am[1]).forEach((tok) => {
        if (tok && !actors.includes(tok)) actors.push(tok);
      });
    }

    const actions = Object.entries(ACTION_KEYWORDS)
      .filter(([, pats]) => pats.some((p) => p.test(bodyLow)))
      .map(([k]) => k);
    STRUCTURED_DIRECTIVE_RE.lastIndex = 0;
    while ((mDir = STRUCTURED_DIRECTIVE_RE.exec(bodyText)) !== null) {
      if (!actions.includes(mDir[2])) actions.push(mDir[2]);
    }

    const { actor: inferredActor, action: inferredAction } = inferModalActorAction(bodyText);
    if (inferredActor) {
      const subjLow = inferredActor.replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase();
      const subjActors = Object.entries(ACTOR_KEYWORDS)
        .filter(([, pats]) => pats.some((p) => p.test(subjLow)))
        .map(([k]) => k);
      if (subjActors.length > 0) {
        const merged = [...new Set([...subjActors, ...actors])];
        actors.length = 0;
        actors.push(...merged);
      } else if (/(?:Party|Controller|Processor|Recipient|Discloser)$/.test(inferredActor)) {
        actors.length = 0;
        actors.push(inferredActor);
      }
    }
    const fallbackActor =
      defaultActor ||
      (/\b(?:medical|outpatient|claim)\b/i.test(bodyLow) ? 'VerifiedProvider' : 'Unspecified');
    const fallbackAction =
      defaultAction ||
      (/\b(?:medical|outpatient|claim)\b/i.test(bodyLow) ? 'SETTLE_CLAIM' : 'Unspecified');

    if (actors.length === 0 && inferredActor) actors.push(inferredActor);
    if (actions.length === 0 && inferredAction) actions.push(inferredAction);
    else if (actors.length > 0 && actions.length === 0) {
      actions.push(/(?:govern|security|policy|confidential|return|gdpr)/i.test(bodyLow) ? 'ComplyWithPolicy' : fallbackAction);
    } else if (actions.length > 0 && actors.length === 0) {
      actors.push(fallbackActor);
    }

    const requires = KNOWN_CONTROLS.filter((ctrl) => bodyText.toUpperCase().includes(ctrl));
    if (/\b(?:agree\s+formally\s+in\s+writing|formal\s+written\s+agreement|in\s+writing)\b/i.test(bodyLow) && !requires.includes('WrittenAgreement')) {
      requires.push('WrittenAgreement');
    }
    Object.entries(CONDITION_KEYWORDS).forEach(([ck, pats]) => {
      if (pats.some((p) => p.test(bodyLow)) && !requires.includes(ck)) {
        requires.push(ck);
      }
    });
    INLINE_REQUIRES_RE.lastIndex = 0;
    let rm;
    while ((rm = INLINE_REQUIRES_RE.exec(bodyText)) !== null) {
      splitCsv(rm[1]).forEach((tokRaw) => {
        const tok = tokRaw.replace(/\.$/, '');
        if (tok && /^[A-Z][A-Za-z0-9_]+$/.test(tok) && !requires.includes(tok)) {
          requires.push(tok);
        }
      });
    }

    const whenControls = [];
    Object.entries(TRIGGER_KEYWORDS).forEach(([tk, pats]) => {
      if (pats.some((p) => p.test(bodyLow)) && !whenControls.includes(tk)) {
        whenControls.push(tk);
      }
    });
    INLINE_WHEN_RE.lastIndex = 0;
    let wm;
    while ((wm = INLINE_WHEN_RE.exec(bodyText)) !== null) {
      splitCsv(wm[1]).forEach((tokRaw) => {
        const tok = tokRaw.replace(/\.$/, '');
        if (tok && /^[A-Z][A-Za-z0-9_]+$/.test(tok) && !whenControls.includes(tok)) {
          whenControls.push(tok);
        }
      });
    }

    const unlessControls = [];
    INLINE_UNLESS_RE.lastIndex = 0;
    let um;
    while ((um = INLINE_UNLESS_RE.exec(bodyText)) !== null) {
      const umLow = um[1].toLowerCase();
      if (umLow.includes('otherwise noted') || umLow.includes('specifically noted') || umLow.includes('expressly')) {
        continue;
      }
      Object.entries(CONDITION_KEYWORDS).forEach(([ck, pats]) => {
        if (pats.some((p) => p.test(umLow)) && !unlessControls.includes(ck)) {
          unlessControls.push(ck);
        }
      });
      if (/\bformal\s+agreement\b/.test(umLow) && !unlessControls.includes('FormalAgreementApproved')) {
        unlessControls.push('FormalAgreementApproved');
      }
      if (/\bwritten\s+agreement|in\s+writing\b/.test(umLow) && !unlessControls.includes('WrittenAgreement')) {
        unlessControls.push('WrittenAgreement');
      }
      splitCsv(um[1]).forEach((tokRaw) => {
        const tok = tokRaw.replace(/\.$/, '');
        if (tok && /^[A-Z][A-Za-z0-9_]+$/.test(tok) && !unlessControls.includes(tok)) {
          unlessControls.push(tok);
        }
      });
    }
    attachConsentException(bodyText, effect, unlessControls, requires);

    const ovTargets = [];
    const reverseOvSources = [];
    INLINE_OVERRIDE_RE.lastIndex = 0;
    let om;
    while ((om = INLINE_OVERRIDE_RE.exec(bodyText)) !== null) {
      const ovChunk = om[1].split(/\b(?:requires|unless|applies)\b/i)[0];
      ovChunk.split(/[,&\s]+|\band\b/i).forEach((tokRaw) => {
        const cleaned = tokRaw.replace(/^[\[\]()., ]+|[\[\]()., ]+$/g, '');
        if (cleaned && CLAUSE_ID_TOKEN_RE.test(cleaned) && !ovTargets.includes(cleaned)) {
          ovTargets.push(cleaned);
        }
      });
    }
    REVERSE_OVERRIDE_RE.lastIndex = 0;
    let rmOv;
    while ((rmOv = REVERSE_OVERRIDE_RE.exec(bodyText)) !== null) {
      const ovChunk = rmOv[1].split(/\b(?:requires|unless|applies)\b/i)[0];
      ovChunk.split(/[,&\s]+|\band\b/i).forEach((tokRaw) => {
        const cleaned = tokRaw.replace(/^[\[\]()., ]+|[\[\]()., ]+$/g, '');
        if (cleaned && CLAUSE_ID_TOKEN_RE.test(cleaned) && !reverseOvSources.includes(cleaned)) {
          reverseOvSources.push(cleaned);
        }
      });
    }
    ovTargets.forEach((targetId) => {
      edges.push({
        id: `edge-ext-${edges.length + 1}`,
        from: cid,
        to: targetId,
        type: 'OVERRIDES',
        label: `Extracted from ${filename}`,
      });
    });
    reverseOvSources.forEach((sourceId) => {
      edges.push({
        id: `edge-ext-${edges.length + 1}`,
        from: sourceId,
        to: cid,
        type: 'OVERRIDES',
        label: `Extracted from ${filename}`,
      });
    });

    clauses.push({
      id: cid,
      title: heading,
      sourceDoc: displaySource,
      section: secName,
      lineRange: `L${lineStart}-L${lineEnd}`,
      verbatimQuote: bodyText.replace(/\s+/g, ' ').trim(),
      actor: actors[0] || fallbackActor,
      actors: actors.length ? actors : [fallbackActor],
      action: actions[0] || fallbackAction,
      actions: actions.length ? actions : [fallbackAction],
      effect,
      priority: ovTargets.length ? 115 : effect === 'DENY' ? 60 : 40,
      requiredControls: requires,
      whenControls,
      unlessControls,
      exempts: [],
      controls: extractFrameworkControls(bodyText, requires, whenControls, unlessControls),
      ownerName,
      ownerTeam,
    });
  }

  const validClauseIds = new Set(clauses.map((c) => c.id));
  const verifiedEdges = edges.filter(
    (e) =>
      e.from !== e.to &&
      (validClauseIds.has(e.from) || /^(?:POL|PRIV|GDPR|FIN|PCI|SOC|HIPAA|SEC)-/i.test(e.from)) &&
      (validClauseIds.has(e.to) || /^(?:POL|PRIV|GDPR|FIN|PCI|SOC|HIPAA|SEC)-/i.test(e.to)),
  );
  propagateOverrideScope(clauses, verifiedEdges);

  return {
    sha256: computeSha256(rawText),
    filename,
    clauses,
    edges: verifiedEdges,
  };
}

/**
 * Merges indented or nested sub-clauses (e.g., 4.a, 4.b, (a), (i), indented bullets)
 * into their parent clause block before paragraph splitting so sub-conditions
 * are never emitted as disconnected orphan nodes.
 */
export function groupSubClauses(rawText = '') {
  const lines = String(rawText || '').split(/\r?\n/);
  const out = [];
  const SUB_CLAUSE_RE = /^(?:[ \t]{2,}(?:[-*•]|\d+\.[a-z]|[a-z]\)|\([a-z0-9]+\))|[ \t]*(?:\d+\.[a-z]{1,2}\b|\([a-z]\)|\([ivxlcdm]+\)))/i;
  let hasParent = false;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed) {
      // Look ahead: if next non-empty line is a sub-clause, keep it attached to parent
      let j = i + 1;
      while (j < lines.length && !lines[j].trim()) j += 1;
      if (hasParent && j < lines.length && SUB_CLAUSE_RE.test(lines[j])) {
        continue;
      }
      out.push(line);
      hasParent = false;
      continue;
    }
    if (hasParent && SUB_CLAUSE_RE.test(line)) {
      out[out.length - 1] = `${out[out.length - 1]} ${trimmed}`;
    } else {
      out.push(line);
      hasParent = true;
    }
  }
  return out.join('\n');
}

function normalizeAuditString(s) {
  return String(s || '')
    .toLowerCase()
    .replace(/[^\w\s]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Post-LLM Substring Audit: verifies every LLM-generated clause's verbatimQuote
 * against the extracted source text (ignoring punctuation/whitespace variance)
 * to reject hallucinated rules.
 */
export function verifyLlmClausesAgainstSource(clauses = [], sourceText = '') {
  const normSource = normalizeAuditString(sourceText);
  if (!normSource) {
    return { clauses: Array.isArray(clauses) ? clauses : [], rejectedCount: 0 };
  }
  const compactSource = normSource.replace(/\s+/g, '');
  const sourceTokens = new Set(normSource.split(' ').filter((w) => w.length >= 3));
  const verified = [];
  let rejectedCount = 0;

  for (const c of clauses || []) {
    const normQuote = normalizeAuditString(c?.verbatimQuote || c?.title || '');
    if (!normQuote) {
      rejectedCount += 1;
      continue;
    }
    const compactQuote = normQuote.replace(/\s+/g, '');
    if (normSource.includes(normQuote) || (compactQuote.length >= 8 && compactSource.includes(compactQuote))) {
      verified.push({ ...c, quoteVerified: true });
      continue;
    }
    const qTokens = normQuote.split(' ').filter((w) => w.length >= 3);
    if (qTokens.length === 0) {
      rejectedCount += 1;
      continue;
    }
    const hits = qTokens.filter((t) => sourceTokens.has(t)).length;
    if (hits / qTokens.length >= 0.65) {
      verified.push({ ...c, quoteVerified: true });
    } else {
      rejectedCount += 1;
    }
  }
  return { clauses: verified, rejectedCount };
}

export function extractControlOwnersFromText(text = '') {
  const owners = {};
  const lines = String(text || '').split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    const pipeMatch = /^([A-Za-z][A-Za-z0-9_]{2,})\s*\|\s*([A-Z]{2,10}-[A-Z0-9.-]+)\s*\|\s*(.+)$/.exec(line);
    if (pipeMatch) {
      const control = pipeMatch[1].trim();
      const ownerName = pipeMatch[3].trim();
      if (!/^(?:control|token|approver|owner)$/i.test(control) && ownerName && !/^(?:approver|owner)/i.test(ownerName)) {
        owners[control] = { control, ownerName, role: 'Policy Approver', team: 'Uploaded Policy' };
      }
      continue;
    }
    const tabMatch = /^([A-Z][A-Z0-9_]{3,})\s{2,}(?:[A-Z]{2,10}-[A-Z0-9.-]+\s{2,})?([A-Z][A-Za-z.'-]+(?:\s+[A-Z][A-Za-z.'-]+){0,3}(?:\s*\([^)]+\))?)$/.exec(line);
    if (tabMatch) {
      const control = tabMatch[1].trim();
      const ownerName = tabMatch[2].trim();
      owners[control] = { control, ownerName, role: 'Policy Approver', team: 'Uploaded Policy' };
    }
  }
  return owners;
}

/**
 * Unified zero-key deterministic extractor supporting Markdown packs, JSON packs,
 * framework bullet docs, and freeform prose/PDF text with exact line ranges.
 */
export function extractClausesDeterministic({
  filename = 'Uploaded_Policy.md',
  text = '',
  defaultActor = null,
  defaultAction = null,
  ownerName = 'Compliance Owner',
  ownerTeam = 'Risk & Governance',
}) {
  const raw = groupSubClauses(normalizeOcrSpacing(String(text || '')));
  const lower = filename.toLowerCase();

  if (lower.endsWith('.json') || (/^\s*\{[\s\S]*"clauses"\s*:/.test(raw))) {
    try {
      return parsePolicyJson(raw, filename, ownerName, ownerTeam);
    } catch {
      // Fall through to freeform parser
    }
  }

  if (raw.includes('### [') && (/^-\s+\*\*Effect:\*\*/im.test(raw) || /^-\s+\*\*Actors:\*\*/im.test(raw))) {
    return parsePolicyMarkdown(raw, filename, ownerName, ownerTeam);
  }

  return parseFreeformDocument({
    filename,
    text: raw,
    defaultActor,
    defaultAction,
    ownerName,
    ownerTeam,
  });
}

export function clausesFromLlmExtraction(filename, extracted, textHint = '') {
  if (!extracted || typeof extracted !== 'object') return { clauses: [], edges: [] };
  const displaySource = resolveDisplaySourceName(filename, textHint || String(extracted.verbatim_text || ''), extracted);
  const clauses = [];
  const edges = [];

  if (Array.isArray(extracted.clauses) && extracted.clauses.length > 0) {
    extracted.clauses.forEach((item, idx) => {
      const quote = String(item.verbatimQuote || item.verbatim_quote || item.summary || item.title || '').trim();
      if (!quote) return;
      const rawId = String(item.id || '').trim();
      const inferredExplicit = extractExplicitClauseId(`${item.title || ''} ${quote}`);
      const id = (!rawId || /^(?:CLAUSE|VIS|RULE)-\d+$/i.test(rawId)) && inferredExplicit
        ? inferredExplicit
        : (rawId || inferredExplicit || `VIS-${idx + 1}`);
      const effRaw = String(item.effect || 'REQUIRE').toUpperCase();
      const effect = effRaw === 'ALLOW' || effRaw === 'DENY' ? effRaw : 'REQUIRE';
      const reqs = Array.isArray(item.requires) ? item.requires.filter(Boolean).map(String) : [];
      const whenConds = Array.isArray(item.when) ? item.when.filter(Boolean).map(String) : [];
      const unlConds = Array.isArray(item.unless) ? item.unless.filter(Boolean).map(String) : [];
      attachConsentException(quote, effect, unlConds, reqs);

      let actors = Array.isArray(item.actors) && item.actors.length
        ? item.actors.filter(Boolean).map((a) => normalizeActorIdentifier(String(a)))
        : [];
      let actions = Array.isArray(item.actions) && item.actions.length
        ? item.actions.filter(Boolean).map(String)
        : [];
      if (actors.length === 0 || actions.length === 0) {
        const inf = inferModalActorAction(quote);
        if (actors.length === 0 && inf.actor) actors = [inf.actor];
        if (actions.length === 0 && inf.action) actions = [inf.action];
      }

      const ls = Number(item.line_start || item.startLine || idx + 1);
      const le = Number(item.line_end || item.endLine || ls);
      const lineRange = String(item.lineRange || `L${ls}-L${le}`);
      const ovList = Array.isArray(item.overrides) ? item.overrides.filter(Boolean) : [];

      clauses.push({
        id,
        title: String(item.title || quote.slice(0, 64)),
        sourceDoc: displaySource,
        section: String(item.section || 'Vision OCR'),
        lineRange,
        verbatimQuote: quote,
        actor: actors[0] || 'Organization',
        actors: actors.length ? actors : ['Organization'],
        action: actions[0] || 'ComplyWithPolicy',
        actions: actions.length ? actions : ['ComplyWithPolicy'],
        effect,
        priority: ovList.length ? 115 : effect === 'DENY' ? 60 : 40,
        requiredControls: reqs,
        whenControls: whenConds,
        unlessControls: unlConds,
        exempts: Array.isArray(item.exempts) ? item.exempts.map(String) : [],
        controls: (() => {
          const guardUpper = new Set([...reqs, ...whenConds, ...unlConds].map((x) => String(x).replace(/[_\s-]+/g, '').toUpperCase()));
          const rawCtrls = Array.isArray(item.controls) ? item.controls.map(String).filter((c) => !guardUpper.has(c.replace(/[_\s-]+/g, '').toUpperCase())) : [];
          return rawCtrls.length ? rawCtrls : extractFrameworkControls(quote, reqs, whenConds, unlConds);
        })(),
        ownerName: 'Vision OCR Extracted',
        ownerTeam: 'Uploaded Evidence',
      });

      ovList.forEach((target) => {
        const rawT = String(target).trim();
        const aliasMatch = /^(?:CLAUSE|VIS|RULE)-(\d+)$/i.exec(rawT);
        const mappedTarget = aliasMatch && clauses[Number(aliasMatch[1]) - 1]
          ? clauses[Number(aliasMatch[1]) - 1].id
          : rawT;
        if (!edges.some((e) => e.from === id && e.to === mappedTarget && e.type === 'OVERRIDES')) {
          edges.push({
            id: `edge-vis-${edges.length + 1}`,
            from: id,
            to: mappedTarget,
            type: 'OVERRIDES',
            label: `${id} overrides ${mappedTarget}`,
          });
        }
      });
    });
    const validVisIds = new Set(clauses.map((c) => c.id));
    const cleanVisEdges = edges.filter((e) => e.from !== e.to && validVisIds.has(e.from) && validVisIds.has(e.to));
    propagateOverrideScope(clauses, cleanVisEdges);
    return { clauses, edges: cleanVisEdges };
  }

  if (extracted.summary) {
    const id = String(extracted.claimId || 'VIS-1');
    const reqs = Array.isArray(extracted.requires)
      ? extracted.requires
      : Array.isArray(extracted.missingControls)
        ? extracted.missingControls
        : [];
    const actors = Array.isArray(extracted.actors) && extracted.actors[0] ? extracted.actors.map(String) : ['Organization'];
    const actions = Array.isArray(extracted.actions) && extracted.actions[0] ? extracted.actions.map(String) : ['ComplyWithPolicy'];
    clauses.push({
      id,
      title: String(extracted.summary).slice(0, 64),
      sourceDoc: displaySource,
      section: 'Vision OCR',
      lineRange: 'L1-L1',
      verbatimQuote: String(extracted.summary),
      actor: actors[0],
      actors,
      action: actions[0],
      actions,
      effect: Array.isArray(extracted.missingControls) && extracted.missingControls.length > 0 ? 'REQUIRE' : 'ALLOW',
      priority: 50,
      requiredControls: reqs,
      whenControls: [],
      unlessControls: [],
      exempts: [],
      controls: reqs.slice(0, 2),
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
        actor: Array.isArray(geminiJson.actors) && geminiJson.actors[0] ? geminiJson.actors[0] : 'Unspecified',
        action: Array.isArray(geminiJson.actions) && geminiJson.actions[0] ? geminiJson.actions[0] : 'Unspecified',
        amount: geminiJson.amount || null,
        crossBorder: Boolean(geminiJson.crossBorder),
        phiPresent: Boolean(geminiJson.phiPresent),
        evidenceFlags: flags,
      },
    };
  }

  const lower = String(text || '').toLowerCase();
  const evidenceFlags = [];
  if (/invoice[_\s]?verified|receipt attached/i.test(lower)) evidenceFlags.push('INVOICE_VERIFIED');
  if (/phi[_\s]?redacted|redacted|anonymized/i.test(lower)) evidenceFlags.push('PHI_REDACTED');
  if (/ciso[_\s]?signoff|ciso approved/i.test(lower)) evidenceFlags.push('CISO_SIGNOFF');
  if (/hsm[_\s]?tokenized|tokenized/i.test(lower)) evidenceFlags.push('HSM_TOKENIZED');
  if (/dpa[_\s]?executed|dpa signed/i.test(lower)) evidenceFlags.push('DPA_EXECUTED');
  const amountMatch = String(text || '').match(/\$[\d,]+(?:\.\d{2})?/);

  const hasMedicalClaim = /\b(?:mri|medical|outpatient|patient|claim|provider)\b/i.test(lower);
  const detectedActor = /ledger|pci/i.test(lower)
    ? 'ReleaseEngineer'
    : /contractor/i.test(lower)
      ? 'Contractor'
      : /\ball\s+staff\b/i.test(lower)
        ? 'All Staff'
        : /\bstaff\b/i.test(lower)
          ? 'Staff'
          : /\bemployer\b/i.test(lower)
            ? 'Employer'
            : hasMedicalClaim
              ? 'VerifiedProvider'
              : 'Unspecified';
  const detectedAction = /ledger|pci/i.test(lower)
    ? 'EXPORT_LEDGER'
    : /export.*pii/i.test(lower)
      ? 'EXPORT_PII'
      : /personal data|gdpr/i.test(lower)
        ? 'ProcessPersonalData'
        : hasMedicalClaim
          ? 'SETTLE_CLAIM'
          : 'Unspecified';

  return {
    mode: 'deterministic-zero-key',
    sha256,
    claim: {
      issueKey: `CLM-${sha256.slice(0, 4).toUpperCase()}`,
      summary: text.trim() ? text.trim().slice(0, 72) : filename,
      domain: /ledger|pci|fintech/i.test(lower)
        ? 'FinTech Release'
        : /gdpr|security policy|staff|employer/i.test(lower)
          ? 'Information Security'
          : hasMedicalClaim
            ? 'Insurance Claims'
            : 'General Compliance',
      actor: detectedActor,
      action: detectedAction,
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

export function extractAdfPlainText(adfNode) {
  if (!adfNode) return '';
  if (typeof adfNode === 'string') return adfNode;
  if (typeof adfNode.text === 'string') return adfNode.text;
  if (Array.isArray(adfNode.content)) {
    return adfNode.content.map(extractAdfPlainText).filter(Boolean).join(' ');
  }
  return '';
}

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
