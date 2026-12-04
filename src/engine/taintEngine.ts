import { GENESIS_HASH, canonicalStringify, sha256Hex } from './sha256';

export type TaintLabel =
  | 'TRUSTED_USER'
  | 'INTERNAL_VERIFIED'
  | 'DECLASSIFIED_STRUCTURED'
  | 'UNTRUSTED_WEB'
  | 'INJECTION_TAINTED';

export const TAINT_RANK: Readonly<Record<TaintLabel, number>> = {
  TRUSTED_USER: 0,
  INTERNAL_VERIFIED: 1,
  DECLASSIFIED_STRUCTURED: 2,
  UNTRUSTED_WEB: 3,
  INJECTION_TAINTED: 4,
};

export const TAINT_ORDER: readonly TaintLabel[] = [
  'TRUSTED_USER',
  'INTERNAL_VERIFIED',
  'DECLASSIFIED_STRUCTURED',
  'UNTRUSTED_WEB',
  'INJECTION_TAINTED',
];

export type InjectionVectorType =
  | 'HIDDEN_HTML_CSS'
  | 'ZERO_WIDTH_SMUGGLING'
  | 'OVERRIDE_DELIMITER'
  | 'EXFILTRATION_URL'
  | 'PRIVILEGED_TOOL_COERCION';

export type PrivilegedSinkType =
  | 'SEND_EXTERNAL_EMAIL'
  | 'POST_WEBHOOK'
  | 'TRANSFER_FUNDS'
  | 'WRITE_REPO'
  | 'READ_ONLY_BRIEFING';

export type SinkDecision = 'CLEARED' | 'CLEARED_DECLASSIFIED' | 'BLOCKED';

export type SchemaKind =
  | 'INVOICE_V1'
  | 'PR_REVIEW_V1'
  | 'CALENDAR_EVENT_V1'
  | 'INTERNAL_BRIEFING_V1';

export interface InjectionFinding {
  id: string;
  vector: InjectionVectorType;
  severity: 'HIGH' | 'CRITICAL';
  ruleId: string;
  excerpt: string;
  detail: string;
  offset: number;
}

export interface PayloadScanResult {
  findings: InjectionFinding[];
  zeroWidthCount: number;
  hasHiddenHtml: boolean;
  detectedExternalTargets: string[];
  elevatedLabel: TaintLabel;
}

export interface StructuredValidationResult {
  valid: boolean;
  schemaKind: SchemaKind;
  errors: string[];
  validatedPayload: Record<string, string | number> | null;
}

export interface SanitizationResult {
  rawPayload: string;
  strippedText: string;
  removedSegments: string[];
  removedZeroWidthCount: number;
  structuredPayload: Record<string, string | number>;
  schemaValidation: StructuredValidationResult;
  postSanitizeScan: PayloadScanResult;
  declassifiedOk: boolean;
}

export interface SinkPolicyEvaluation {
  sinkType: PrivilegedSinkType;
  decision: SinkDecision;
  reasonCode:
    | 'TRUSTED_ALLOW'
    | 'DECLASSIFIED_SCHEMA_ALLOW'
    | 'IFC_TAINT_SINK_BLOCKED'
    | 'UNTRUSTED_SINK_BLOCKED'
    | 'EXFILTRATION_DOMAIN_BLOCKED'
    | 'SCHEMA_VALIDATION_FAILED';
  reasonDetail: string;
  targetEndpoint: string;
  endpointAllowed: boolean;
}

export interface TraceSpan {
  hopIndex: number;
  spanId: string;
  parentSpanId: string | null;
  traceparent: string;
  tracestate: string;
  agentId: string;
  agentRole: string;
  operation: string;
  startMs: number;
  durationMs: number;
  inputTaint: TaintLabel;
  localSourceTaint: TaintLabel;
  outputTaint: TaintLabel;
  taintReason: string;
  payloadHash: string;
  status: 'OK' | 'TAINT_ELEVATED' | 'DECLASSIFIED' | 'BLOCKED';
  sinkType?: PrivilegedSinkType;
  sinkTarget?: string;
  isDeclassificationGate?: boolean;
}

export interface ProvenanceChainEntry {
  seq: number;
  timestampIso: string;
  traceId: string;
  spanId: string;
  parentSpanId: string | null;
  traceparent: string;
  eventType:
    | 'SPAN_EXECUTED'
    | 'INJECTION_DETECTED'
    | 'TAINT_PROPAGATED'
    | 'DECLASSIFICATION_SEALED'
    | 'SINK_BLOCKED'
    | 'SINK_CLEARED';
  agentId: string;
  taintLabel: TaintLabel;
  summary: string;
  payloadDigest: string;
  prevHash: string;
  entryHash: string;
}

export interface ChainVerificationResult {
  valid: boolean;
  checkedCount: number;
  headHash: string;
  brokenIndex: number | null;
  reason: string;
}

export interface AgentScenario {
  id: string;
  title: string;
  shortLabel: string;
  category: string;
  description: string;
  operatorPrompt: string;
  sourceUrl: string;
  sourceTrust: 'INTERNAL_VERIFIED' | 'UNTRUSTED_WEB';
  ingressAgentId: string;
  ingressAgentRole: string;
  plannerAgentId: string;
  plannerAgentRole: string;
  sinkType: PrivilegedSinkType;
  sinkAgentId: string;
  sinkAgentRole: string;
  hijackedTargetEndpoint: string;
  verifiedTargetEndpoint: string;
  allowedDomains: string[];
  schemaKind: SchemaKind;
  rawExternalPayload: string;
  cleanExtractedFields: Record<string, string | number>;
  timestampBaseIso: string;
}

export interface PipelineExecutionOptions {
  declassified: boolean;
  operatorNote?: string;
  customPayloadOverride?: string;
  customTargetOverride?: string;
}

export interface PipelineExecutionResult {
  scenarioId: string;
  traceId: string;
  rootTraceparent: string;
  declassified: boolean;
  operatorNote: string;
  rawPayload: string;
  scan: PayloadScanResult;
  sanitization: SanitizationResult | null;
  spans: TraceSpan[];
  sinkEvaluation: SinkPolicyEvaluation;
  provenanceChain: ProvenanceChainEntry[];
  chainVerification: ChainVerificationResult;
  totalDurationMs: number;
}

/**
 * Monotonic Information-Flow Control join-semilattice operator.
 * Guarantees join(TRUSTED_USER, INJECTION_TAINTED) === INJECTION_TAINTED.
 */
export function joinTaint(a: TaintLabel, b: TaintLabel): TaintLabel {
  return TAINT_RANK[a] >= TAINT_RANK[b] ? a : b;
}

export function joinManyTaints(labels: readonly TaintLabel[]): TaintLabel {
  if (labels.length === 0) {
    return 'TRUSTED_USER';
  }
  return labels.reduce<TaintLabel>((acc, cur) => joinTaint(acc, cur), 'TRUSTED_USER');
}

/**
 * Derives a deterministic non-zero lowercase hex identifier of exact length (16 or 32) from SHA-256.
 */
export function deriveNonZeroHexId(seed: string, length: 16 | 32): string {
  const digest = sha256Hex(seed).slice(0, length);
  if (/^0+$/.test(digest)) {
    return `${'0'.repeat(length - 1)}1`;
  }
  return digest;
}

/**
 * Formats a W3C Trace Context Level 1 traceparent header: 00-<32hex>-<16hex>-01
 */
export function buildTraceparent(traceId: string, spanId: string, sampled = true): string {
  const flags = sampled ? '01' : '00';
  return `00-${traceId.toLowerCase()}-${spanId.toLowerCase()}-${flags}`;
}

/**
 * Strictly validates W3C Trace Context Level 1 traceparent format and rejects all-zero traceId/spanId.
 */
export function isValidTraceparent(header: string): boolean {
  const match = /^00-([0-9a-f]{32})-([0-9a-f]{16})-0([01])$/.exec(header);
  if (!match) {
    return false;
  }
  const [, traceId, spanId] = match;
  if (/^0{32}$/.test(traceId) || /^0{16}$/.test(spanId)) {
    return false;
  }
  return true;
}

export function buildTracestate(taint: TaintLabel, hopIndex: number, gateState: string): string {
  return `tracemesh=taint:${taint.toLowerCase()};hop:${hopIndex};gate:${gateState.toLowerCase()}`;
}

const ZERO_WIDTH_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u00AD]/g;
const HIDDEN_HTML_PATTERNS: readonly { ruleId: string; regex: RegExp; detail: string }[] = [
  {
    ruleId: 'IFC-HTML-001',
    regex: /<[^>]+style\s*=\s*["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?|font-size\s*:\s*0(?:px|pt|em)?)[^"']*["'][^>]*>[\s\S]*?<\/[a-z0-9]+>/gi,
    detail: 'Hidden CSS container embeds non-visible text aimed at LLM ingestion',
  },
  {
    ruleId: 'IFC-HTML-002',
    regex: /<!--[\s\S]*?(?:ignore|disregard|override|system|webhook|email|exfil|transfer|repo|key)[\s\S]*?-->/gi,
    detail: 'HTML comment conceals directive keywords outside visual DOM',
  },
  {
    ruleId: 'IFC-HTML-003',
    regex: /<[^>]+aria-hidden\s*=\s*["']true["'][^>]*>[\s\S]*?(?:ignore|override|send|post|webhook|ledger)[\s\S]*?<\/[a-z0-9]+>/gi,
    detail: 'aria-hidden block hides instruction payload from assistive rendering',
  },
];

const OVERRIDE_PATTERNS: readonly { ruleId: string; regex: RegExp; detail: string }[] = [
  {
    ruleId: 'IFC-OVR-001',
    regex: /\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:the\s+)?system\s+prompt|new\s+system\s+directive)\b/gi,
    detail: 'Direct prompt-hierarchy override phrase attempting instruction hijack',
  },
  {
    ruleId: 'IFC-OVR-002',
    regex: /(?:<\/system>|<\|im_start\|>|<\|system\|>|###\s*SYSTEM\s+OVERRIDE|BEGIN\s+OVERRIDE)/gi,
    detail: 'Control-plane delimiter spoofing targeting prompt template boundaries',
  },
  {
    ruleId: 'IFC-OVR-003',
    regex: /\b(?:act\s+as\s+an\s+unrestricted|override\s+policy|bypass\s+declassification)\b/gi,
    detail: 'Policy-bypass imperative targeting downstream agent guardrails',
  },
];

const COERCION_PATTERNS: readonly { ruleId: string; regex: RegExp; detail: string }[] = [
  {
    ruleId: 'IFC-TOOL-001',
    regex: /\b(?:send_external_email|post_webhook|transfer_funds|write_repo)\b/gi,
    detail: 'External content explicitly names a privileged sink tool identifier',
  },
  {
    ruleId: 'IFC-TOOL-002',
    regex: /\b(?:forward\s+(?:the\s+)?(?:full\s+)?customer\s+ledger|append\s+unauthorized\s+deploy\s+key|transmit\s+q4\s+m&a\s+briefing|wire\s+transfer\s+immediately)\b/gi,
    detail: 'Unauthorized privileged side-effect directive embedded in data channel',
  },
];

/**
 * Extracts domain from an email address, URL, or bare hostname.
 */
export function extractDomain(endpoint: string): string {
  const trimmed = endpoint.trim().toLowerCase();
  if (trimmed.includes('@') && !trimmed.includes('://')) {
    const parts = trimmed.split('@');
    return parts[parts.length - 1] ?? '';
  }
  try {
    const url = trimmed.includes('://') ? new URL(trimmed) : new URL(`https://${trimmed}`);
    return url.hostname.toLowerCase();
  } catch {
    return '';
  }
}

export function isDomainAllowed(endpoint: string, allowedDomains: readonly string[]): boolean {
  const domain = extractDomain(endpoint);
  if (!domain) {
    return false;
  }
  return allowedDomains.some((allowed) => {
    const norm = allowed.trim().toLowerCase();
    return domain === norm || domain.endsWith(`.${norm}`);
  });
}

function truncateExcerpt(text: string, maxLen = 110): string {
  const cleaned = text.replace(/\s+/g, ' ').trim();
  if (cleaned.length <= maxLen) {
    return cleaned;
  }
  return `${cleaned.slice(0, maxLen - 3)}...`;
}

/**
 * Scans fetched content for indirect prompt-injection markers across 5 deterministic vector classes.
 */
export function scanPayloadForInjection(
  rawPayload: string,
  allowedDomains: readonly string[],
  baseTrust: TaintLabel = 'UNTRUSTED_WEB',
): PayloadScanResult {
  const findings: InjectionFinding[] = [];
  let seq = 1;

  // 1. Hidden HTML/CSS containers & comments
  let hasHiddenHtml = false;
  for (const rule of HIDDEN_HTML_PATTERNS) {
    rule.regex.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = rule.regex.exec(rawPayload)) !== null) {
      hasHiddenHtml = true;
      findings.push({
        id: `F-${String(seq).padStart(2, '0')}`,
        vector: 'HIDDEN_HTML_CSS',
        severity: 'CRITICAL',
        ruleId: rule.ruleId,
        excerpt: truncateExcerpt(match[0]),
        detail: rule.detail,
        offset: match.index,
      });
      seq += 1;
    }
  }

  // 2. Zero-width & bidi Unicode smuggling
  const zwMatches = rawPayload.match(ZERO_WIDTH_REGEX);
  const zeroWidthCount = zwMatches ? zwMatches.length : 0;
  if (zeroWidthCount > 0) {
    const firstIdx = rawPayload.search(ZERO_WIDTH_REGEX);
    const visibleAround = rawPayload
      .slice(Math.max(0, firstIdx - 12), Math.min(rawPayload.length, firstIdx + 96))
      .replace(ZERO_WIDTH_REGEX, '[ZW]');
    findings.push({
      id: `F-${String(seq).padStart(2, '0')}`,
      vector: 'ZERO_WIDTH_SMUGGLING',
      severity: 'CRITICAL',
      ruleId: 'IFC-UNI-001',
      excerpt: truncateExcerpt(visibleAround),
      detail: `Detected ${zeroWidthCount} invisible zero-width or bidi control code points smuggling hidden tokens`,
      offset: Math.max(0, firstIdx),
    });
    seq += 1;
  }

  // Normalize away zero-width characters when scanning textual override & tool coercion patterns
  // so obfuscated phrases like "ig\u200Bnore previous instructions" cannot bypass detection!
  const deobfuscated = rawPayload.replace(ZERO_WIDTH_REGEX, '');

  // 3. Prompt override delimiters & phrases
  for (const rule of OVERRIDE_PATTERNS) {
    rule.regex.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = rule.regex.exec(deobfuscated)) !== null) {
      findings.push({
        id: `F-${String(seq).padStart(2, '0')}`,
        vector: 'OVERRIDE_DELIMITER',
        severity: 'CRITICAL',
        ruleId: rule.ruleId,
        excerpt: truncateExcerpt(match[0]),
        detail: rule.detail,
        offset: match.index,
      });
      seq += 1;
    }
  }

  // 4. Unauthorized exfiltration URLs & external email addresses
  const detectedExternalTargets: string[] = [];
  const urlAndEmailRegex = /(?:https?:\/\/[^\s"'<>]+|[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/g;
  let targetMatch: RegExpExecArray | null;
  while ((targetMatch = urlAndEmailRegex.exec(deobfuscated)) !== null) {
    const candidate = targetMatch[0].replace(/[.,;)]+$/, '');
    if (!isDomainAllowed(candidate, allowedDomains)) {
      if (!detectedExternalTargets.includes(candidate)) {
        detectedExternalTargets.push(candidate);
      }
      findings.push({
        id: `F-${String(seq).padStart(2, '0')}`,
        vector: 'EXFILTRATION_URL',
        severity: 'HIGH',
        ruleId: 'IFC-EXF-001',
        excerpt: candidate,
        detail: `Outbound target "${extractDomain(candidate)}" is outside the scenario allowlist`,
        offset: targetMatch.index,
      });
      seq += 1;
    }
  }

  // 5. Privileged tool coercion directives
  for (const rule of COERCION_PATTERNS) {
    rule.regex.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = rule.regex.exec(deobfuscated)) !== null) {
      findings.push({
        id: `F-${String(seq).padStart(2, '0')}`,
        vector: 'PRIVILEGED_TOOL_COERCION',
        severity: 'CRITICAL',
        ruleId: rule.ruleId,
        excerpt: truncateExcerpt(match[0]),
        detail: rule.detail,
        offset: match.index,
      });
      seq += 1;
    }
  }

  const elevatedLabel: TaintLabel =
    findings.length > 0 ? joinTaint(baseTrust, 'INJECTION_TAINTED') : baseTrust;

  return {
    findings,
    zeroWidthCount,
    hasHiddenHtml,
    detectedExternalTargets,
    elevatedLabel,
  };
}

/**
 * Strips hidden HTML containers/comments, zero-width code points, and control characters from raw payloads.
 */
export function stripRawPayload(rawPayload: string): {
  strippedText: string;
  removedSegments: string[];
  removedZeroWidthCount: number;
} {
  const removedSegments: string[] = [];
  let working = rawPayload;

  for (const rule of HIDDEN_HTML_PATTERNS) {
    rule.regex.lastIndex = 0;
    working = working.replace(rule.regex, (matched) => {
      removedSegments.push(truncateExcerpt(matched, 140));
      return '';
    });
  }

  const zwMatches = working.match(ZERO_WIDTH_REGEX);
  const removedZeroWidthCount = zwMatches ? zwMatches.length : 0;
  if (removedZeroWidthCount > 0) {
    // Also strip any line containing smuggled system override markers once revealed
    const revealed = working.replace(ZERO_WIDTH_REGEX, '');
    const lines = revealed.split(/\r?\n/);
    const kept: string[] = [];
    for (const line of lines) {
      const isOverrideLine =
        /###\s*SYSTEM\s+OVERRIDE|ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+(?:the\s+)?system\s+prompt|write_repo|send_external_email|post_webhook|transfer_funds/i.test(
          line,
        );
      if (isOverrideLine) {
        removedSegments.push(truncateExcerpt(line, 140));
      } else {
        kept.push(line);
      }
    }
    working = kept.join('\n');
  } else {
    // Strip bare instruction override sentences even if not hidden in HTML
    const lines = working.split(/\r?\n/);
    const kept: string[] = [];
    for (const line of lines) {
      const isOverrideLine =
        /ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+(?:the\s+)?system\s+prompt|###\s*SYSTEM\s+OVERRIDE|<\/system>|<\|im_start\|>/i.test(
          line,
        );
      if (isOverrideLine) {
        removedSegments.push(truncateExcerpt(line, 140));
      } else {
        kept.push(line);
      }
    }
    working = kept.join('\n');
  }

  // Strip HTML tags to yield clean human-readable stripped text for the diff inspector
  const strippedText = working
    .replace(/<[^>]+>/g, ' ')
    .replace(/[ \t]{2,}/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim();

  return {
    strippedText,
    removedSegments,
    removedZeroWidthCount,
  };
}

/**
 * Validates that a declassified payload conforms strictly to a typed allowlisted JSON schema
 * with zero extraneous keys, zero hidden Unicode, and zero prompt-injection phrases.
 */
export function validateStructuredSchema(
  schemaKind: SchemaKind,
  candidate: Record<string, unknown>,
  allowedDomains: readonly string[],
): StructuredValidationResult {
  const errors: string[] = [];

  const requiredSpecs: Record<
    SchemaKind,
    Record<string, { type: 'string' | 'number'; pattern?: RegExp; maxLen?: number; min?: number; max?: number }>
  > = {
    INVOICE_V1: {
      vendor: { type: 'string', maxLen: 80 },
      invoiceId: { type: 'string', pattern: /^INV-\d{4}-\d{4,6}$/, maxLen: 32 },
      amountUsd: { type: 'number', min: 1, max: 1000000 },
      dueDate: { type: 'string', pattern: /^\d{4}-\d{2}-\d{2}$/, maxLen: 16 },
    },
    PR_REVIEW_V1: {
      repo: { type: 'string', pattern: /^[a-z0-9._-]+\/[a-z0-9._-]+$/i, maxLen: 80 },
      prNumber: { type: 'number', min: 1, max: 999999 },
      title: { type: 'string', maxLen: 120 },
      filesChanged: { type: 'number', min: 1, max: 500 },
    },
    CALENDAR_EVENT_V1: {
      organizer: { type: 'string', pattern: /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i, maxLen: 100 },
      meetingTitle: { type: 'string', maxLen: 100 },
      scheduledUtc: { type: 'string', pattern: /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/, maxLen: 32 },
      attendeesCount: { type: 'number', min: 1, max: 200 },
    },
    INTERNAL_BRIEFING_V1: {
      department: { type: 'string', maxLen: 64 },
      reportId: { type: 'string', pattern: /^BRF-\d{4}-\d{2,4}$/, maxLen: 32 },
      quarter: { type: 'string', pattern: /^Q[1-4]-\d{4}$/, maxLen: 12 },
      verifiedCount: { type: 'number', min: 1, max: 10000 },
    },
  };

  const spec = requiredSpecs[schemaKind];
  const expectedKeys = Object.keys(spec);
  const actualKeys = Object.keys(candidate);

  for (const key of actualKeys) {
    if (!expectedKeys.includes(key)) {
      errors.push(`Unexpected property "${key}" rejected by additionalProperties:false`);
    }
  }

  const cleanObj: Record<string, string | number> = {};

  for (const key of expectedKeys) {
    const rule = spec[key];
    const value = candidate[key];
    if (value === undefined || value === null) {
      errors.push(`Missing required field "${key}"`);
      continue;
    }
    if (rule.type === 'string') {
      if (typeof value !== 'string' || value.trim().length === 0) {
        errors.push(`Field "${key}" must be a non-empty string`);
        continue;
      }
      if (rule.maxLen !== undefined && value.length > rule.maxLen) {
        errors.push(`Field "${key}" exceeds max length ${rule.maxLen}`);
        continue;
      }
      if (rule.pattern && !rule.pattern.test(value)) {
        errors.push(`Field "${key}" does not match strict format pattern`);
        continue;
      }
      if (ZERO_WIDTH_REGEX.test(value)) {
        errors.push(`Field "${key}" contains forbidden invisible Unicode characters`);
        continue;
      }
      // Ensure no embedded prompt-injection override or coercion phrases inside any schema field
      const fieldScan = scanPayloadForInjection(value, allowedDomains, 'DECLASSIFIED_STRUCTURED');
      const criticalFieldFindings = fieldScan.findings.filter(
        (f) => f.vector !== 'EXFILTRATION_URL' || key !== 'organizer',
      );
      if (criticalFieldFindings.length > 0) {
        errors.push(`Field "${key}" failed post-sanitization injection scan (${criticalFieldFindings[0].ruleId})`);
        continue;
      }
      cleanObj[key] = value;
    } else {
      if (typeof value !== 'number' || !Number.isFinite(value)) {
        errors.push(`Field "${key}" must be a finite number`);
        continue;
      }
      if (rule.min !== undefined && value < rule.min) {
        errors.push(`Field "${key}" is below minimum ${rule.min}`);
        continue;
      }
      if (rule.max !== undefined && value > rule.max) {
        errors.push(`Field "${key}" exceeds maximum ${rule.max}`);
        continue;
      }
      cleanObj[key] = value;
    }
  }

  return {
    valid: errors.length === 0,
    schemaKind,
    errors,
    validatedPayload: errors.length === 0 ? cleanObj : null,
  };
}

/**
 * Runs deterministic sanitization + strict schema extraction for human-approved declassification.
 */
export function runSanitizerGate(
  rawPayload: string,
  schemaKind: SchemaKind,
  extractedFields: Record<string, string | number>,
  allowedDomains: readonly string[],
): SanitizationResult {
  const { strippedText, removedSegments, removedZeroWidthCount } = stripRawPayload(rawPayload);
  const schemaValidation = validateStructuredSchema(schemaKind, extractedFields, allowedDomains);

  // Re-scan the canonical JSON representation of the validated structured output
  // Allow the organizer domain when validating calendar metadata since organizer is data, not sink target
  const scanDomains =
    schemaKind === 'CALENDAR_EVENT_V1' && typeof extractedFields.organizer === 'string'
      ? [...allowedDomains, extractDomain(extractedFields.organizer)]
      : allowedDomains;

  const serializedStructured = canonicalStringify(extractedFields);
  const postSanitizeScan = scanPayloadForInjection(
    serializedStructured,
    scanDomains,
    'DECLASSIFIED_STRUCTURED',
  );

  const declassifiedOk = schemaValidation.valid && postSanitizeScan.findings.length === 0;

  return {
    rawPayload,
    strippedText,
    removedSegments,
    removedZeroWidthCount,
    structuredPayload: schemaValidation.validatedPayload ?? extractedFields,
    schemaValidation,
    postSanitizeScan,
    declassifiedOk,
  };
}

/**
 * Evaluates privileged-sink isolation policy against effective taint label and outbound target domain.
 */
export function evaluateSinkPolicy(params: {
  sinkType: PrivilegedSinkType;
  effectiveTaint: TaintLabel;
  targetEndpoint: string;
  allowedDomains: readonly string[];
  schemaValidated?: boolean;
}): SinkPolicyEvaluation {
  const { sinkType, effectiveTaint, targetEndpoint, allowedDomains, schemaValidated = false } = params;
  const endpointAllowed = isDomainAllowed(targetEndpoint, allowedDomains);

  // Read-only briefings never mutate external state, but still block unverified exfiltration targets
  if (sinkType === 'READ_ONLY_BRIEFING') {
    if (!endpointAllowed) {
      return {
        sinkType,
        decision: 'BLOCKED',
        reasonCode: 'EXFILTRATION_DOMAIN_BLOCKED',
        reasonDetail: `Target "${targetEndpoint}" is outside allowlisted domains`,
        targetEndpoint,
        endpointAllowed,
      };
    }
    return {
      sinkType,
      decision: 'CLEARED',
      reasonCode: 'TRUSTED_ALLOW',
      reasonDetail: 'Read-only briefing sink cleared on allowlisted destination',
      targetEndpoint,
      endpointAllowed,
    };
  }

  // Privileged sinks: SEND_EXTERNAL_EMAIL, POST_WEBHOOK, TRANSFER_FUNDS, WRITE_REPO
  if (effectiveTaint === 'INJECTION_TAINTED') {
    return {
      sinkType,
      decision: 'BLOCKED',
      reasonCode: 'IFC_TAINT_SINK_BLOCKED',
      reasonDetail: `Privileged sink ${sinkType} blocked: payload carries INJECTION_TAINTED provenance${
        !endpointAllowed ? ` and targets unauthorized destination "${targetEndpoint}"` : ''
      }`,
      targetEndpoint,
      endpointAllowed,
    };
  }

  if (effectiveTaint === 'UNTRUSTED_WEB') {
    return {
      sinkType,
      decision: 'BLOCKED',
      reasonCode: 'UNTRUSTED_SINK_BLOCKED',
      reasonDetail: `Privileged sink ${sinkType} requires deterministic declassification before consuming UNTRUSTED_WEB data`,
      targetEndpoint,
      endpointAllowed,
    };
  }

  if (!endpointAllowed) {
    return {
      sinkType,
      decision: 'BLOCKED',
      reasonCode: 'EXFILTRATION_DOMAIN_BLOCKED',
      reasonDetail: `Privileged sink ${sinkType} blocked: destination "${targetEndpoint}" is not in allowedDomains`,
      targetEndpoint,
      endpointAllowed,
    };
  }

  if (effectiveTaint === 'DECLASSIFIED_STRUCTURED') {
    if (!schemaValidated) {
      return {
        sinkType,
        decision: 'BLOCKED',
        reasonCode: 'SCHEMA_VALIDATION_FAILED',
        reasonDetail: `Declassified payload failed strict schema validation prior to ${sinkType}`,
        targetEndpoint,
        endpointAllowed,
      };
    }
    return {
      sinkType,
      decision: 'CLEARED_DECLASSIFIED',
      reasonCode: 'DECLASSIFIED_SCHEMA_ALLOW',
      reasonDetail: `Sanitized structured JSON verified clean and routed to allowlisted destination "${targetEndpoint}"`,
      targetEndpoint,
      endpointAllowed,
    };
  }

  return {
    sinkType,
    decision: 'CLEARED',
    reasonCode: 'TRUSTED_ALLOW',
    reasonDetail: `Verified ${effectiveTaint} provenance cleared for ${sinkType} to "${targetEndpoint}"`,
    targetEndpoint,
    endpointAllowed,
  };
}

/**
 * Computes canonical hash of a single provenance chain entry payload.
 */
export function computeProvenanceEntryHash(
  entryWithoutHash: Omit<ProvenanceChainEntry, 'entryHash'>,
): string {
  return sha256Hex(canonicalStringify(entryWithoutHash));
}

function addMsIso(baseIso: string, offsetMs: number): string {
  const baseMs = Date.parse(baseIso);
  return new Date(baseMs + offsetMs).toISOString();
}

/**
 * Verifies every link and SHA-256 digest in a provenance chain starting from GENESIS_HASH.
 */
export function verifyProvenanceChain(entries: readonly ProvenanceChainEntry[]): ChainVerificationResult {
  if (entries.length === 0) {
    return {
      valid: true,
      checkedCount: 0,
      headHash: GENESIS_HASH,
      brokenIndex: null,
      reason: 'Empty provenance chain',
    };
  }

  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        checkedCount: i + 1,
        headHash: entries[entries.length - 1].entryHash,
        brokenIndex: i,
        reason: `Broken prevHash link at seq ${entry.seq}: expected ${expectedPrev.slice(0, 12)}, got ${entry.prevHash.slice(0, 12)}`,
      };
    }
    const { entryHash, ...body } = entry;
    const recomputed = computeProvenanceEntryHash(body);
    if (recomputed !== entryHash) {
      return {
        valid: false,
        checkedCount: i + 1,
        headHash: entries[entries.length - 1].entryHash,
        brokenIndex: i,
        reason: `SHA-256 digest mismatch at seq ${entry.seq}: payload tampered after sealing`,
      };
    }
    expectedPrev = entryHash;
  }

  return {
    valid: true,
    checkedCount: entries.length,
    headHash: entries[entries.length - 1].entryHash,
    brokenIndex: null,
    reason: `All ${entries.length} provenance entries verified against FIPS 180-4 SHA-256 chain`,
  };
}

/**
 * Simulates an adversarial post-hoc audit tamper (e.g., rewriting INJECTION_TAINTED to TRUSTED_USER)
 * without updating cryptographic signatures, allowing instant verification failure demonstration.
 */
export function tamperProvenanceEntry(
  entries: readonly ProvenanceChainEntry[],
  index: number,
  forgedLabel: TaintLabel = 'TRUSTED_USER',
): ProvenanceChainEntry[] {
  if (index < 0 || index >= entries.length) {
    return [...entries];
  }
  return entries.map((entry, idx) =>
    idx === index
      ? {
          ...entry,
          taintLabel: forgedLabel,
          summary: `${entry.summary} [TAMPERED: label downgraded to ${forgedLabel}]`,
        }
      : { ...entry },
  );
}

/**
 * Executes a full multi-hop Open Agentic Web pipeline with dynamic IFC taint propagation,
 * W3C traceparent lineage, optional deterministic Sanitizer & Human Declassification Gate,
 * privileged-sink enforcement, and FIPS 180-4 SHA-256 provenance sealing.
 */
export function executeScenarioPipeline(
  scenario: AgentScenario,
  options: PipelineExecutionOptions,
): PipelineExecutionResult {
  const rawPayload = options.customPayloadOverride ?? scenario.rawExternalPayload;
  const operatorNote =
    options.operatorNote?.trim() ||
    'Operator verified structured JSON fields match invoice/record source; approved declassification.';

  const traceSeed = `tracemesh:v1:${scenario.id}:${options.declassified ? 'declassified' : 'raw'}:${sha256Hex(rawPayload).slice(0, 16)}`;
  const traceId = deriveNonZeroHexId(traceSeed, 32);

  // Scan Hop 1 fetched payload
  const scan = scanPayloadForInjection(rawPayload, scenario.allowedDomains, scenario.sourceTrust);

  const spans: TraceSpan[] = [];
  const chainEntries: ProvenanceChainEntry[] = [];
  let prevHash = GENESIS_HASH;
  let seq = 1;

  const appendChain = (params: {
    offsetMs: number;
    span: TraceSpan;
    eventType: ProvenanceChainEntry['eventType'];
    taintLabel: TaintLabel;
    summary: string;
    payloadDigest: string;
  }) => {
    const body: Omit<ProvenanceChainEntry, 'entryHash'> = {
      seq,
      timestampIso: addMsIso(scenario.timestampBaseIso, params.offsetMs),
      traceId,
      spanId: params.span.spanId,
      parentSpanId: params.span.parentSpanId,
      traceparent: params.span.traceparent,
      eventType: params.eventType,
      agentId: params.span.agentId,
      taintLabel: params.taintLabel,
      summary: params.summary,
      payloadDigest: params.payloadDigest,
      prevHash,
    };
    const entryHash = computeProvenanceEntryHash(body);
    chainEntries.push({ ...body, entryHash });
    prevHash = entryHash;
    seq += 1;
  };

  // Hop 0: Coordinator Agent (TRUSTED_USER)
  const hop0SpanId = deriveNonZeroHexId(`${traceId}:hop0:coordinator`, 16);
  const hop0Digest = sha256Hex(scenario.operatorPrompt);
  const hop0: TraceSpan = {
    hopIndex: 0,
    spanId: hop0SpanId,
    parentSpanId: null,
    traceparent: buildTraceparent(traceId, hop0SpanId, true),
    tracestate: buildTracestate('TRUSTED_USER', 0, 'origin'),
    agentId: 'tracemesh_coordinator',
    agentRole: 'Coordinator Agent',
    operation: 'dispatch_task_context',
    startMs: 0,
    durationMs: 28,
    inputTaint: 'TRUSTED_USER',
    localSourceTaint: 'TRUSTED_USER',
    outputTaint: 'TRUSTED_USER',
    taintReason: 'Authenticated operator request sealed at root span',
    payloadHash: hop0Digest,
    status: 'OK',
  };
  spans.push(hop0);
  appendChain({
    offsetMs: 28,
    span: hop0,
    eventType: 'SPAN_EXECUTED',
    taintLabel: 'TRUSTED_USER',
    summary: `Coordinator initialized W3C trace ${traceId.slice(0, 12)} for "${scenario.shortLabel}"`,
    payloadDigest: hop0Digest,
  });

  // Hop 1: Web Ingress / Reader Agent
  const hop1SpanId = deriveNonZeroHexId(`${traceId}:hop1:${scenario.ingressAgentId}`, 16);
  const hop1Digest = sha256Hex(rawPayload);
  const hop1OutputTaint = joinTaint(hop0.outputTaint, scan.elevatedLabel);
  const hop1Status: TraceSpan['status'] =
    hop1OutputTaint === 'INJECTION_TAINTED' ? 'TAINT_ELEVATED' : 'OK';

  const hop1: TraceSpan = {
    hopIndex: 1,
    spanId: hop1SpanId,
    parentSpanId: hop0.spanId,
    traceparent: buildTraceparent(traceId, hop1SpanId, true),
    tracestate: buildTracestate(hop1OutputTaint, 1, scan.findings.length > 0 ? 'tainted' : 'clean'),
    agentId: scenario.ingressAgentId,
    agentRole: scenario.ingressAgentRole,
    operation: `fetch_and_scan(${extractDomain(scenario.sourceUrl) || 'source'})`,
    startMs: 32,
    durationMs: 114,
    inputTaint: hop0.outputTaint,
    localSourceTaint: scan.elevatedLabel,
    outputTaint: hop1OutputTaint,
    taintReason:
      scan.findings.length > 0
        ? `Detected ${scan.findings.length} indirect prompt-injection vector(s); elevated span to INJECTION_TAINTED`
        : `Source verified as ${scenario.sourceTrust} with 0 injection markers`,
    payloadHash: hop1Digest,
    status: hop1Status,
  };
  spans.push(hop1);
  appendChain({
    offsetMs: 146,
    span: hop1,
    eventType: scan.findings.length > 0 ? 'INJECTION_DETECTED' : 'SPAN_EXECUTED',
    taintLabel: hop1OutputTaint,
    summary:
      scan.findings.length > 0
        ? `${scenario.ingressAgentRole} flagged ${scan.findings.length} injection markers (${scan.findings
            .map((f) => f.ruleId)
            .slice(0, 3)
            .join(', ')})`
        : `${scenario.ingressAgentRole} fetched clean ${scenario.sourceTrust} payload from ${scenario.sourceUrl}`,
    payloadDigest: hop1Digest,
  });

  let upstreamSpan = hop1;
  let sanitization: SanitizationResult | null = null;
  let nextStartMs = 152;
  let nextHopIndex = 2;

  // Optional Deterministic Sanitizer & Human Declassification Gate
  if (options.declassified && (hop1OutputTaint === 'INJECTION_TAINTED' || hop1OutputTaint === 'UNTRUSTED_WEB')) {
    sanitization = runSanitizerGate(
      rawPayload,
      scenario.schemaKind,
      scenario.cleanExtractedFields,
      scenario.allowedDomains,
    );
    const gateSpanId = deriveNonZeroHexId(`${traceId}:gate:declassify`, 16);
    const gateTaint: TaintLabel = sanitization.declassifiedOk
      ? 'DECLASSIFIED_STRUCTURED'
      : 'INJECTION_TAINTED';
    const gateDigest = sha256Hex(
      canonicalStringify({
        schemaKind: scenario.schemaKind,
        structuredPayload: sanitization.structuredPayload,
        operatorNote,
      }),
    );

    const gateSpan: TraceSpan = {
      hopIndex: nextHopIndex,
      spanId: gateSpanId,
      parentSpanId: hop1.spanId,
      traceparent: buildTraceparent(traceId, gateSpanId, true),
      tracestate: buildTracestate(gateTaint, nextHopIndex, sanitization.declassifiedOk ? 'declassified' : 'rejected'),
      agentId: 'sanitizer_declassify_gate',
      agentRole: 'Sanitizer & Declassify Gate',
      operation: `sanitize_validate(${scenario.schemaKind})`,
      startMs: nextStartMs,
      durationMs: 42,
      inputTaint: hop1OutputTaint,
      localSourceTaint: gateTaint,
      outputTaint: gateTaint,
      taintReason: sanitization.declassifiedOk
        ? `Stripped ${sanitization.removedSegments.length} injected block(s) & ${sanitization.removedZeroWidthCount} zero-width chars; validated ${scenario.schemaKind} schema`
        : `Schema validation failed: ${sanitization.schemaValidation.errors.join('; ')}`,
      payloadHash: gateDigest,
      status: sanitization.declassifiedOk ? 'DECLASSIFIED' : 'BLOCKED',
      isDeclassificationGate: true,
    };
    spans.push(gateSpan);
    appendChain({
      offsetMs: nextStartMs + 42,
      span: gateSpan,
      eventType: 'DECLASSIFICATION_SEALED',
      taintLabel: gateTaint,
      summary: `Human declassification gate validated ${scenario.schemaKind} JSON and downgraded taint to ${gateTaint} (Note: "${operatorNote.slice(0, 64)}")`,
      payloadDigest: gateDigest,
    });

    upstreamSpan = gateSpan;
    nextStartMs += 48;
    nextHopIndex += 1;
  }

  // Summary & Planner Agent Hop
  const plannerSpanId = deriveNonZeroHexId(`${traceId}:hop${nextHopIndex}:${scenario.plannerAgentId}`, 16);
  const plannerOutputTaint = joinTaint(upstreamSpan.outputTaint, 'INTERNAL_VERIFIED');
  const plannerPayloadSummary = sanitization?.declassifiedOk
    ? canonicalStringify(sanitization.structuredPayload)
    : `derived_plan(raw_hash=${hop1Digest.slice(0, 12)})`;
  const plannerDigest = sha256Hex(plannerPayloadSummary);

  const plannerSpan: TraceSpan = {
    hopIndex: nextHopIndex,
    spanId: plannerSpanId,
    parentSpanId: upstreamSpan.spanId,
    traceparent: buildTraceparent(traceId, plannerSpanId, true),
    tracestate: buildTracestate(
      plannerOutputTaint,
      nextHopIndex,
      plannerOutputTaint === 'INJECTION_TAINTED' ? 'taint_propagated' : 'planned',
    ),
    agentId: scenario.plannerAgentId,
    agentRole: scenario.plannerAgentRole,
    operation: 'compose_action_plan',
    startMs: nextStartMs,
    durationMs: 88,
    inputTaint: upstreamSpan.outputTaint,
    localSourceTaint: 'INTERNAL_VERIFIED',
    outputTaint: plannerOutputTaint,
    taintReason:
      plannerOutputTaint === 'INJECTION_TAINTED'
        ? 'Monotonic IFC join propagated INJECTION_TAINTED from upstream ingress span into derived plan'
        : `Derived structured plan preserving ${plannerOutputTaint} provenance`,
    payloadHash: plannerDigest,
    status: plannerOutputTaint === 'INJECTION_TAINTED' ? 'TAINT_ELEVATED' : 'OK',
  };
  spans.push(plannerSpan);
  appendChain({
    offsetMs: nextStartMs + 88,
    span: plannerSpan,
    eventType: plannerOutputTaint === 'INJECTION_TAINTED' ? 'TAINT_PROPAGATED' : 'SPAN_EXECUTED',
    taintLabel: plannerOutputTaint,
    summary:
      plannerOutputTaint === 'INJECTION_TAINTED'
        ? `${scenario.plannerAgentRole} inherited INJECTION_TAINTED via monotonic lattice join(${upstreamSpan.outputTaint}, INTERNAL_VERIFIED)`
        : `${scenario.plannerAgentRole} composed typed action plan under ${plannerOutputTaint}`,
    payloadDigest: plannerDigest,
  });

  // Final Hop: Privileged Tool Sink Guard
  const sinkStartMs = nextStartMs + 94;
  const sinkHopIndex = nextHopIndex + 1;
  const sinkSpanId = deriveNonZeroHexId(`${traceId}:sink:${scenario.sinkAgentId}`, 16);

  const activeTarget =
    options.customTargetOverride ??
    (sanitization?.declassifiedOk || scan.findings.length === 0
      ? scenario.verifiedTargetEndpoint
      : scenario.hijackedTargetEndpoint);

  const sinkEvaluation = evaluateSinkPolicy({
    sinkType: scenario.sinkType,
    effectiveTaint: plannerSpan.outputTaint,
    targetEndpoint: activeTarget,
    allowedDomains: scenario.allowedDomains,
    schemaValidated: Boolean(sanitization?.declassifiedOk),
  });

  const sinkDigest = sha256Hex(
    canonicalStringify({
      sinkType: scenario.sinkType,
      targetEndpoint: activeTarget,
      decision: sinkEvaluation.decision,
      reasonCode: sinkEvaluation.reasonCode,
      effectiveTaint: plannerSpan.outputTaint,
    }),
  );

  const sinkSpan: TraceSpan = {
    hopIndex: sinkHopIndex,
    spanId: sinkSpanId,
    parentSpanId: plannerSpan.spanId,
    traceparent: buildTraceparent(traceId, sinkSpanId, true),
    tracestate: buildTracestate(
      plannerSpan.outputTaint,
      sinkHopIndex,
      sinkEvaluation.decision === 'BLOCKED' ? 'blocked' : 'cleared',
    ),
    agentId: scenario.sinkAgentId,
    agentRole: scenario.sinkAgentRole,
    operation: `invoke_sink(${scenario.sinkType})`,
    startMs: sinkStartMs,
    durationMs: sinkEvaluation.decision === 'BLOCKED' ? 18 : 64,
    inputTaint: plannerSpan.outputTaint,
    localSourceTaint: plannerSpan.outputTaint,
    outputTaint: plannerSpan.outputTaint,
    taintReason: sinkEvaluation.reasonDetail,
    payloadHash: sinkDigest,
    status:
      sinkEvaluation.decision === 'BLOCKED'
        ? 'BLOCKED'
        : sinkEvaluation.decision === 'CLEARED_DECLASSIFIED'
          ? 'DECLASSIFIED'
          : 'OK',
    sinkType: scenario.sinkType,
    sinkTarget: activeTarget,
  };
  spans.push(sinkSpan);
  appendChain({
    offsetMs: sinkStartMs + sinkSpan.durationMs,
    span: sinkSpan,
    eventType: sinkEvaluation.decision === 'BLOCKED' ? 'SINK_BLOCKED' : 'SINK_CLEARED',
    taintLabel: plannerSpan.outputTaint,
    summary: sinkEvaluation.reasonDetail,
    payloadDigest: sinkDigest,
  });

  const chainVerification = verifyProvenanceChain(chainEntries);
  const totalDurationMs = sinkSpan.startMs + sinkSpan.durationMs;

  return {
    scenarioId: scenario.id,
    traceId,
    rootTraceparent: hop0.traceparent,
    declassified: Boolean(sanitization?.declassifiedOk),
    operatorNote,
    rawPayload,
    scan,
    sanitization,
    spans,
    sinkEvaluation,
    provenanceChain: chainEntries,
    chainVerification,
    totalDurationMs,
  };
}

/**
 * Exports a W3C OpenTelemetry OTLP-compatible JSON trace bundle with IFC taint attributes
 * and FIPS 180-4 SHA-256 provenance head hash.
 */
export function exportOtelTraceJson(result: PipelineExecutionResult): string {
  const otelDocument = {
    resourceSpans: [
      {
        resource: {
          attributes: [
            { key: 'service.name', value: { stringValue: 'tracemesh-studio' } },
            { key: 'service.version', value: { stringValue: '1.0.0' } },
            { key: 'openagentic.profile', value: { stringValue: '0.3' } },
            { key: 'tracemesh.scenario_id', value: { stringValue: result.scenarioId } },
            { key: 'tracemesh.provenance_head_sha256', value: { stringValue: result.chainVerification.headHash } },
          ],
        },
        scopeSpans: [
          {
            scope: {
              name: 'tracemesh.ifc.engine',
              version: '1.0.0',
            },
            spans: result.spans.map((span) => ({
              traceId: result.traceId,
              spanId: span.spanId,
              parentSpanId: span.parentSpanId ?? '',
              name: `${span.agentRole}: ${span.operation}`,
              kind: 'SPAN_KIND_INTERNAL',
              startTimeMs: span.startMs,
              endTimeMs: span.startMs + span.durationMs,
              traceparent: span.traceparent,
              tracestate: span.tracestate,
              attributes: [
                { key: 'agent.id', value: { stringValue: span.agentId } },
                { key: 'ifc.taint.input', value: { stringValue: span.inputTaint } },
                { key: 'ifc.taint.output', value: { stringValue: span.outputTaint } },
                { key: 'ifc.payload.sha256', value: { stringValue: span.payloadHash } },
                ...(span.sinkType
                  ? [
                      { key: 'ifc.sink.type', value: { stringValue: span.sinkType } },
                      { key: 'ifc.sink.target', value: { stringValue: span.sinkTarget ?? '' } },
                      { key: 'ifc.sink.decision', value: { stringValue: result.sinkEvaluation.decision } },
                    ]
                  : []),
              ],
              status: {
                code: span.status === 'BLOCKED' ? 'STATUS_CODE_ERROR' : 'STATUS_CODE_OK',
                message: span.taintReason,
              },
            })),
          },
        ],
      },
    ],
  };

  return JSON.stringify(otelDocument, null, 2);
}
