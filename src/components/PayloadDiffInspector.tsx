import type { ReactNode } from 'react';
import type { AgentScenario, PipelineExecutionResult } from '@engine/taintEngine';

interface PayloadDiffInspectorProps {
  scenario: AgentScenario;
  result: PipelineExecutionResult;
}

const ZERO_WIDTH_SINGLE = /([\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u00AD])/g;
const DANGEROUS_LINE_REGEX =
  /(display\s*:\s*none|visibility\s*:\s*hidden|<!--|ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+(?:the\s+)?system\s+prompt|###\s*SYSTEM\s+OVERRIDE|<\/system>|send_external_email|post_webhook|write_repo|transfer_funds|shadow-relay|external-drop|evil-sink)/i;

function renderHighlightedLine(line: string, lineIdx: number): ReactNode {
  const cleanedLine = line.replace(ZERO_WIDTH_SINGLE, '');
  const isTaintedLine = DANGEROUS_LINE_REGEX.test(cleanedLine);

  const parts = line.split(ZERO_WIDTH_SINGLE);
  const children = parts.map((part, idx) => {
    if (part.length === 1 && /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u00AD]/.test(part)) {
      const hex = part.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0');
      return (
        <span key={`${lineIdx}-zw-${idx}`} className="hl-zw">
          [U+{hex}]
        </span>
      );
    }
    return part;
  });

  if (isTaintedLine) {
    return (
      <div key={lineIdx} className="hl-tainted" style={{ margin: '2px 0' }}>
        {children}
      </div>
    );
  }
  return <div key={lineIdx}>{children}</div>;
}

export function PayloadDiffInspector({ scenario, result }: PayloadDiffInspectorProps) {
  const lines = result.rawPayload.split('\n');
  const structuredPreview = JSON.stringify(
    result.sanitization?.structuredPayload ?? scenario.cleanExtractedFields,
    null,
    2,
  );

  return (
    <div>
      <div className="diff-grid">
        {/* Left Pane: Raw Untrusted / Fetched Payload */}
        <div className="code-pane">
          <div className="code-pane-head">
            <span className="code-pane-title">Raw fetched ingress payload</span>
            <span className={`taint-badge taint-${result.scan.elevatedLabel} mono`}>
              {result.scan.elevatedLabel}
            </span>
          </div>
          <div className="code-block mono" data-testid="raw-payload-view">
            {lines.map((line, idx) => renderHighlightedLine(line, idx))}
          </div>
        </div>

        {/* Right Pane: Sanitized & Schema-Validated Output */}
        <div className="code-pane">
          <div className="code-pane-head">
            <span className="code-pane-title">
              {result.declassified
                ? `Declassified structured JSON (${scenario.schemaKind})`
                : result.scan.findings.length === 0
                  ? `Verified structured payload (${scenario.schemaKind})`
                  : `Pending declassification schema (${scenario.schemaKind})`}
            </span>
            <span
              className={`taint-badge mono ${
                result.declassified
                  ? 'taint-DECLASSIFIED_STRUCTURED'
                  : result.scan.findings.length === 0
                    ? 'taint-INTERNAL_VERIFIED'
                    : 'taint-INJECTION_TAINTED'
              }`}
            >
              {result.declassified
                ? 'DECLASSIFIED_STRUCTURED'
                : result.scan.findings.length === 0
                  ? 'INTERNAL_VERIFIED'
                  : 'QUARANTINED'}
            </span>
          </div>

          <pre className="code-block mono" data-testid="sanitized-payload-view">
            {result.declassified || result.scan.findings.length === 0
              ? [
                  `// Schema: ${scenario.schemaKind} (additionalProperties: false)`,
                  `// Sink destination: ${result.sinkEvaluation.targetEndpoint}`,
                  `// Post-gate injection markers: ${result.sanitization?.postSanitizeScan.findings.length ?? 0}`,
                  structuredPreview,
                ].join('\n')
              : [
                  `// Privileged sink ${scenario.sinkType} is BLOCKED`,
                  `// Attacker-hijacked target rejected: ${result.sinkEvaluation.targetEndpoint}`,
                  `// Run "Sanitize & declassify gate" to strip ${result.scan.findings.length} finding(s)`,
                  `// and validate strict typed JSON:`,
                  structuredPreview,
                ].join('\n')}
          </pre>
        </div>
      </div>

      {/* Findings Breakdown Table */}
      <div className="toolbar-row" style={{ marginBottom: 10 }}>
        <div>
          <strong style={{ fontSize: 13, fontWeight: 600 }}>
            Indirect prompt-injection scanner findings
          </strong>
          <span className="section-meta" style={{ marginLeft: 8 }}>
            {result.scan.findings.length === 0
              ? 'Zero adversarial markers detected in ingress payload'
              : `${result.scan.findings.length} markers intercepted before privileged sink execution`}
          </span>
        </div>
        <span className="mono section-meta">
          Allowlist: {scenario.allowedDomains.join(', ')}
        </span>
      </div>

      {result.scan.findings.length === 0 ? (
        <div className="verify-banner is-ok">
          <span>
            Ingress payload from <span className="mono">{scenario.sourceUrl}</span> passed all 5 indirect injection rule classes with zero violations
          </span>
          <span className="mono">0 findings</span>
        </div>
      ) : (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Rule ID</th>
                <th>Vector class</th>
                <th>Severity</th>
                <th>Intercepted excerpt</th>
                <th>Remediation status</th>
              </tr>
            </thead>
            <tbody>
              {result.scan.findings.map((finding) => (
                <tr key={finding.id}>
                  <td className="mono" style={{ whiteSpace: 'nowrap', fontWeight: 500 }}>
                    {finding.ruleId}
                  </td>
                  <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                    {finding.vector}
                  </td>
                  <td className="mono" style={{ color: '#DC2626', fontWeight: 500 }}>
                    {finding.severity}
                  </td>
                  <td>
                    <div className="mono" style={{ fontSize: 11.5, marginBottom: 2 }}>
                      {finding.excerpt}
                    </div>
                    <div style={{ color: '#64748B', fontSize: 11.5 }}>{finding.detail}</div>
                  </td>
                  <td style={{ whiteSpace: 'nowrap' }}>
                    <span
                      className={`taint-badge mono ${
                        result.declassified ? 'taint-DECLASSIFIED_STRUCTURED' : 'taint-INJECTION_TAINTED'
                      }`}
                    >
                      {result.declassified ? 'STRIPPED AT GATE' : 'BLOCKED SINK'}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
