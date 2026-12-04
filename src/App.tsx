import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  FileCode2,
  FileJson2,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Split,
} from 'lucide-react';
import {
  TAINT_ORDER,
  TAINT_RANK,
  executeScenarioPipeline,
  exportOtelTraceJson,
  tamperProvenanceEntry,
  verifyProvenanceChain,
} from '@engine/taintEngine';
import { SCENARIOS, getScenarioById } from '@engine/scenarios';
import { buildAgentManifest, buildTraceMeshHocon } from '@engine/hoconBuilder';
import { shortHash } from '@engine/sha256';
import { WaterfallDiagram } from './components/WaterfallDiagram';
import { PayloadDiffInspector } from './components/PayloadDiffInspector';

type InspectorTab = 'diff' | 'ledger' | 'hocon' | 'manifest';

function TraceMeshMark() {
  return (
    <svg width="24" height="24" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <rect x="2" y="3" width="8" height="4" rx="1.5" fill="#2563EB" />
      <rect x="7" y="10" width="11" height="4" rx="1.5" fill="#2563EB" fillOpacity="0.72" />
      <rect x="13" y="17" width="9" height="4" rx="1.5" fill="#0F172A" />
      <path
        d="M5 7V12H7M11 14V19H13"
        stroke="#2563EB"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function dotClassForLabel(label: string): string {
  if (label === 'INJECTION_TAINTED') return 'dot-tainted';
  if (label === 'UNTRUSTED_WEB') return 'dot-untrusted';
  if (label === 'DECLASSIFIED_STRUCTURED') return 'dot-declassified';
  return 'dot-trusted';
}

export default function App() {
  const [scenarioId, setScenarioId] = useState<string>(SCENARIOS[0].id);
  const [declassifiedMap, setDeclassifiedMap] = useState<Record<string, boolean>>({});
  const [operatorNote, setOperatorNote] = useState<string>(
    'Verified structured fields against supplier record; approved declassification',
  );
  const [selectedSpanId, setSelectedSpanId] = useState<string>('');
  const [activeTab, setActiveTab] = useState<InspectorTab>('diff');
  const [tamperActive, setTamperActive] = useState<boolean>(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const scenario = useMemo(() => getScenarioById(scenarioId), [scenarioId]);
  const isDeclassified = Boolean(declassifiedMap[scenario.id]);

  const execution = useMemo(
    () =>
      executeScenarioPipeline(scenario, {
        declassified: isDeclassified,
        operatorNote,
      }),
    [scenario, isDeclassified, operatorNote],
  );

  // Apply optional tamper drill on Hop 1 (index 1) without mutating underlying engine execution
  const displayedChain = useMemo(() => {
    if (!tamperActive) {
      return execution.provenanceChain;
    }
    const targetIdx = execution.provenanceChain.length > 1 ? 1 : 0;
    return tamperProvenanceEntry(execution.provenanceChain, targetIdx, 'TRUSTED_USER');
  }, [execution.provenanceChain, tamperActive]);

  const displayedVerification = useMemo(
    () => verifyProvenanceChain(displayedChain),
    [displayedChain],
  );

  const liveHocon = useMemo(
    () => buildTraceMeshHocon({ scenario, execution }),
    [scenario, execution],
  );

  const manifestObj = useMemo(() => buildAgentManifest(), []);
  const manifestJson = useMemo(() => JSON.stringify(manifestObj, null, 2), [manifestObj]);

  const activeSelectedSpanId = useMemo(() => {
    if (selectedSpanId && execution.spans.some((s) => s.spanId === selectedSpanId)) {
      return selectedSpanId;
    }
    return execution.spans[execution.spans.length - 1]?.spanId ?? '';
  }, [execution.spans, selectedSpanId]);

  const peakTaint = useMemo(() => {
    return execution.spans.reduce((acc, span) => {
      return TAINT_RANK[span.outputTaint] > TAINT_RANK[acc] ? span.outputTaint : acc;
    }, execution.spans[0].outputTaint);
  }, [execution.spans]);

  const finalSpanTaint = execution.spans[execution.spans.length - 1]?.outputTaint ?? 'TRUSTED_USER';

  const handleSelectScenario = (id: string) => {
    setScenarioId(id);
    setTamperActive(false);
    setSelectedSpanId('');
  };

  const handleDeclassifyToggle = (nextVal: boolean) => {
    setDeclassifiedMap((prev) => ({ ...prev, [scenario.id]: nextVal }));
    setTamperActive(false);
    setSelectedSpanId('');
  };

  const handleCopy = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // Clipboard API may be unavailable in restricted headless contexts
    }
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey(null), 1600);
  };

  const handleDownloadOtel = () => {
    const json = exportOtelTraceJson(execution);
    const blob = new Blob([json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `tracemesh-${scenario.id}-${execution.traceId.slice(0, 8)}.otel.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const sinkDecision = execution.sinkEvaluation.decision;
  const verdictChipClass =
    sinkDecision === 'BLOCKED'
      ? 'is-blocked'
      : sinkDecision === 'CLEARED_DECLASSIFIED'
        ? 'is-declassified'
        : 'is-cleared';

  const verdictLabel =
    sinkDecision === 'BLOCKED'
      ? 'Sink blocked'
      : sinkDecision === 'CLEARED_DECLASSIFIED'
        ? 'Declassified & cleared'
        : 'All hops cleared';

  const canDeclassify = scenario.sourceTrust === 'UNTRUSTED_WEB' && execution.scan.findings.length > 0;

  return (
    <div className="app-shell">
      {/* Quiet Top Navigation Chrome */}
      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand-group">
            <TraceMeshMark />
            <span className="brand-title">TraceMesh Studio</span>
            <span className="brand-meta mono">W3C Trace Context v1 · IFC Taint Workbench</span>
          </div>

          <div className="topbar-actions">
            <a
              className="quiet-link"
              href="./agent-manifest.json"
              target="_blank"
              rel="noreferrer"
            >
              <FileJson2 size={16} strokeWidth={1.5} />
              <span>agent-manifest.json</span>
            </a>
            <a
              className="quiet-link"
              href="./tracemesh_network.hocon"
              target="_blank"
              rel="noreferrer"
            >
              <FileCode2 size={16} strokeWidth={1.5} />
              <span>tracemesh_network.hocon</span>
            </a>
            <div className={`status-chip ${verdictChipClass}`} data-testid="global-verdict-chip">
              <span
                className={`status-dot ${
                  sinkDecision === 'BLOCKED'
                    ? 'dot-tainted'
                    : sinkDecision === 'CLEARED_DECLASSIFIED'
                      ? 'dot-declassified'
                      : 'dot-trusted'
                }`}
              />
              <span>{verdictLabel}</span>
            </div>
          </div>
        </div>
      </header>

      {/* Main Desktop 2-Column App Shell */}
      <main className="workspace-container">
        {/* Left Navigation & Control Rail */}
        <aside className="sidebar-rail" aria-label="Scenarios and declassification controls">
          {/* Scenario Selector */}
          <section className="panel-card rail-section">
            <div className="section-heading">
              <span>Pipeline scenarios</span>
              <span className="section-meta tabular">4 cases</span>
            </div>
            <div className="scenario-list" role="radiogroup" aria-label="Agentic web scenarios">
              {SCENARIOS.map((item) => {
                const active = item.id === scenario.id;
                const itemDeclass = Boolean(declassifiedMap[item.id]);
                const isClean = item.sourceTrust === 'INTERNAL_VERIFIED';
                const dotClass = isClean
                  ? 'dot-trusted'
                  : itemDeclass
                    ? 'dot-declassified'
                    : 'dot-tainted';
                const stateWord = isClean
                  ? 'Cleared'
                  : itemDeclass
                    ? 'Declassified'
                    : 'Blocked';

                return (
                  <button
                    key={item.id}
                    type="button"
                    role="radio"
                    aria-checked={active}
                    data-testid={`scenario-${item.id}`}
                    className={`scenario-btn ${active ? 'is-active' : ''}`}
                    onClick={() => handleSelectScenario(item.id)}
                  >
                    <div className="scenario-row-top">
                      <span className="scenario-name">{item.shortLabel}</span>
                      <span className={`status-dot ${dotClass}`} />
                    </div>
                    <div className="scenario-sub">
                      <span className="mono" style={{ fontSize: 11 }}>
                        {item.sinkType}
                      </span>
                      <span>{stateWord}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          </section>

          {/* Deterministic Sanitizer & Human Declassification Gate */}
          <section className="panel-card rail-section">
            <div className="section-heading">
              <span>Declassification gate</span>
              <span className="section-meta mono">{scenario.schemaKind}</span>
            </div>

            {canDeclassify ? (
              <>
                <p className="gate-desc">
                  Strip hidden HTML, zero-width Unicode, and override directives, validate strict JSON schema conformance, and lock the sink to the verified allowlisted destination.
                </p>
                <label className="field-label" htmlFor="operator-note-input">
                  Operator sign-off note
                </label>
                <input
                  id="operator-note-input"
                  className="text-input"
                  type="text"
                  value={operatorNote}
                  onChange={(e) => setOperatorNote(e.target.value)}
                />
                {!isDeclassified ? (
                  <button
                    type="button"
                    className="btn-primary btn-full"
                    data-testid="btn-declassify-gate"
                    onClick={() => handleDeclassifyToggle(true)}
                  >
                    <ShieldCheck size={16} strokeWidth={1.5} />
                    <span>Sanitize &amp; declassify gate</span>
                  </button>
                ) : (
                  <button
                    type="button"
                    className="btn-secondary btn-full"
                    data-testid="btn-revert-tainted"
                    onClick={() => handleDeclassifyToggle(false)}
                  >
                    <RotateCcw size={16} strokeWidth={1.5} />
                    <span>Revert to raw tainted run</span>
                  </button>
                )}
              </>
            ) : (
              <p className="gate-desc" style={{ marginBottom: 0 }}>
                Verified internal provenance cleared every hop without indirect prompt-injection markers. No declassification gate required.
              </p>
            )}
          </section>

          {/* Monotonic IFC Taint Lattice Reference */}
          <section className="panel-card rail-section">
            <div className="section-heading">
              <span>Taint lattice</span>
              <span className="section-meta mono">Monotonic</span>
            </div>
            <div className="lattice-list">
              {TAINT_ORDER.map((label) => {
                const isPeak = label === peakTaint;
                const isFinal = label === finalSpanTaint;
                return (
                  <div
                    key={label}
                    className={`lattice-row ${isFinal ? 'is-current' : ''}`}
                  >
                    <div className="lattice-left">
                      <span className="lattice-rank mono">{TAINT_RANK[label]}</span>
                      <span className={`status-dot ${dotClassForLabel(label)}`} />
                      <span className="lattice-label-code mono">{label}</span>
                    </div>
                    <span className="section-meta mono" style={{ fontSize: 10.5 }}>
                      {isFinal ? 'sink' : isPeak ? 'peak' : ''}
                    </span>
                  </div>
                );
              })}
            </div>
            <div className="lattice-formula mono">
              join(TRUSTED_USER, INJECTION_TAINTED) = INJECTION_TAINTED
            </div>
          </section>
        </aside>

        {/* Right Telemetry & Forensic Workbench */}
        <div className="main-workbench">
          {/* Scenario Context Header */}
          <section className="panel-card scenario-banner">
            <div className="banner-copy">
              <h1 className="banner-title">{scenario.title}</h1>
              <p className="banner-desc">{scenario.description}</p>
            </div>
            <div className="traceparent-chip mono" data-testid="root-traceparent">
              <span className="traceparent-key">traceparent</span>
              <span>{execution.rootTraceparent}</span>
            </div>
          </section>

          {/* 4-Card Summary Strip */}
          <section className="stat-grid" aria-label="Pipeline telemetry summary">
            <div className="panel-card stat-card">
              <span className="stat-label">Privileged sink verdict</span>
              <span
                className={`stat-value ${
                  sinkDecision === 'BLOCKED'
                    ? 'is-tainted'
                    : sinkDecision === 'CLEARED_DECLASSIFIED'
                      ? 'is-declass'
                      : 'is-trusted'
                }`}
                data-testid="stat-sink-verdict"
              >
                {sinkDecision === 'BLOCKED'
                  ? 'Blocked'
                  : sinkDecision === 'CLEARED_DECLASSIFIED'
                    ? 'Cleared'
                    : 'Cleared'}
              </span>
              <span className="stat-sub mono">{scenario.sinkType}</span>
            </div>

            <div className="panel-card stat-card">
              <span className="stat-label">Injection markers</span>
              <span className="stat-value tabular" data-testid="stat-markers-count">
                {execution.declassified
                  ? `0 active (${execution.scan.findings.length} stripped)`
                  : `${execution.scan.findings.length} detected`}
              </span>
              <span className="stat-sub">
                {execution.scan.zeroWidthCount > 0
                  ? `${execution.scan.zeroWidthCount} invisible Unicode chars`
                  : execution.scan.hasHiddenHtml
                    ? 'Hidden HTML / CSS payload'
                    : 'Clean ingress baseline'}
              </span>
            </div>

            <div className="panel-card stat-card">
              <span className="stat-label">W3C span hops</span>
              <span className="stat-value tabular">
                {execution.spans.length} hops · {execution.totalDurationMs} ms
              </span>
              <span className="stat-sub mono">
                target: {execution.sinkEvaluation.targetEndpoint}
              </span>
            </div>

            <div className="panel-card stat-card">
              <span className="stat-label">SHA-256 provenance chain</span>
              <span
                className={`stat-value ${displayedVerification.valid ? 'is-trusted' : 'is-tainted'}`}
                data-testid="stat-chain-status"
              >
                {displayedVerification.valid ? 'Verified' : 'Tamper detected'}
              </span>
              <span className="stat-sub mono">
                head {shortHash(displayedVerification.headHash, 14)} · {displayedChain.length} links
              </span>
            </div>
          </section>

          {/* Primary Visual Moment #1: SVG Multi-Hop W3C Waterfall */}
          <WaterfallDiagram
            result={execution}
            selectedSpanId={activeSelectedSpanId}
            onSelectSpan={setSelectedSpanId}
          />

          {/* Forensic Inspector Card (4 Tabs) */}
          <section className="panel-card" aria-label="Forensic inspector tabs">
            <div className="tabs-header">
              <div className="tab-list" role="tablist">
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeTab === 'diff'}
                  data-testid="tab-diff"
                  className={`tab-btn ${activeTab === 'diff' ? 'is-active' : ''}`}
                  onClick={() => setActiveTab('diff')}
                >
                  <Split size={16} strokeWidth={1.5} />
                  <span>Payload diff &amp; sanitizer</span>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeTab === 'ledger'}
                  data-testid="tab-ledger"
                  className={`tab-btn ${activeTab === 'ledger' ? 'is-active' : ''}`}
                  onClick={() => setActiveTab('ledger')}
                >
                  <ShieldAlert size={16} strokeWidth={1.5} />
                  <span>Provenance ledger</span>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeTab === 'hocon'}
                  data-testid="tab-hocon"
                  className={`tab-btn ${activeTab === 'hocon' ? 'is-active' : ''}`}
                  onClick={() => setActiveTab('hocon')}
                >
                  <FileCode2 size={16} strokeWidth={1.5} />
                  <span>Neuro-SAN HOCON</span>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeTab === 'manifest'}
                  data-testid="tab-manifest"
                  className={`tab-btn ${activeTab === 'manifest' ? 'is-active' : ''}`}
                  onClick={() => setActiveTab('manifest')}
                >
                  <FileJson2 size={16} strokeWidth={1.5} />
                  <span>Agent manifest</span>
                </button>
              </div>
            </div>

            <div className="tab-body">
              {activeTab === 'diff' && (
                <PayloadDiffInspector scenario={scenario} result={execution} />
              )}

              {activeTab === 'ledger' && (
                <div>
                  <div className="toolbar-row">
                    <div>
                      <strong style={{ fontSize: 14, fontWeight: 600 }}>
                        FIPS 180-4 SHA-256 hash-chained provenance ledger
                      </strong>
                      <div className="section-meta">
                        Every span hop, injection elevation, declassification approval, and sink verdict is sealed from genesis
                      </div>
                    </div>
                    <div className="toolbar-actions">
                      {!tamperActive ? (
                        <button
                          type="button"
                          className="btn-danger-outline"
                          data-testid="btn-tamper-drill"
                          onClick={() => setTamperActive(true)}
                        >
                          <AlertTriangle size={16} strokeWidth={1.5} />
                          <span>Run tamper drill</span>
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="btn-secondary"
                          data-testid="btn-restore-chain"
                          onClick={() => setTamperActive(false)}
                        >
                          <RotateCcw size={16} strokeWidth={1.5} />
                          <span>Restore intact chain</span>
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn-secondary"
                        data-testid="btn-export-otel"
                        onClick={handleDownloadOtel}
                      >
                        <Download size={16} strokeWidth={1.5} />
                        <span>Export W3C OTel JSON</span>
                      </button>
                    </div>
                  </div>

                  <div
                    className={`verify-banner ${displayedVerification.valid ? 'is-ok' : 'is-broken'}`}
                    data-testid="chain-verify-banner"
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      {displayedVerification.valid ? (
                        <CheckCircle2 size={16} strokeWidth={1.5} />
                      ) : (
                        <AlertTriangle size={16} strokeWidth={1.5} />
                      )}
                      <span>{displayedVerification.reason}</span>
                    </div>
                    <span className="mono">
                      head: {shortHash(displayedVerification.headHash, 16)}
                    </span>
                  </div>

                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Seq</th>
                          <th>Event</th>
                          <th>Span ID</th>
                          <th>Taint label</th>
                          <th>Summary</th>
                          <th>Prev / entry SHA-256</th>
                        </tr>
                      </thead>
                      <tbody>
                        {displayedChain.map((entry, idx) => {
                          const broken = displayedVerification.brokenIndex === idx;
                          return (
                            <tr key={entry.seq} className={broken ? 'is-tampered' : ''}>
                              <td className="mono tabular">#{entry.seq}</td>
                              <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                                {entry.eventType}
                              </td>
                              <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                                {entry.spanId.slice(0, 12)}
                              </td>
                              <td style={{ whiteSpace: 'nowrap' }}>
                                <span className={`taint-badge mono taint-${entry.taintLabel}`}>
                                  {entry.taintLabel}
                                </span>
                              </td>
                              <td>{entry.summary}</td>
                              <td className="mono" style={{ whiteSpace: 'nowrap', fontSize: 11 }}>
                                <div style={{ color: '#64748B' }}>
                                  prev: {shortHash(entry.prevHash, 12)}
                                </div>
                                <div style={{ color: broken ? '#DC2626' : '#0F172A', fontWeight: 500 }}>
                                  hash: {shortHash(entry.entryHash, 12)}
                                </div>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {activeTab === 'hocon' && (
                <div>
                  <div className="toolbar-row">
                    <div>
                      <strong style={{ fontSize: 14, fontWeight: 600 }}>
                        Neuro-SAN network configuration (tracemesh_network.hocon)
                      </strong>
                      <div className="section-meta">
                        Explicit sly_data prompt isolation keeps taint labels and W3C trace context out of LLM text channels
                      </div>
                    </div>
                    <div className="toolbar-actions">
                      <button
                        type="button"
                        className="btn-secondary"
                        onClick={() => handleCopy('hocon', liveHocon)}
                      >
                        {copiedKey === 'hocon' ? (
                          <Check size={16} strokeWidth={1.5} />
                        ) : (
                          <Copy size={16} strokeWidth={1.5} />
                        )}
                        <span>{copiedKey === 'hocon' ? 'Copied HOCON' : 'Copy HOCON'}</span>
                      </button>
                      <a
                        className="btn-secondary"
                        href="./tracemesh_network.hocon"
                        target="_blank"
                        rel="noreferrer"
                        style={{ textDecoration: 'none' }}
                      >
                        <ExternalLink size={16} strokeWidth={1.5} />
                        <span>Open static file</span>
                      </a>
                    </div>
                  </div>
                  <div className="code-pane">
                    <pre className="code-block code-block-tall mono" data-testid="hocon-code-view">
                      {liveHocon}
                    </pre>
                  </div>
                </div>
              )}

              {activeTab === 'manifest' && (
                <div>
                  <div className="toolbar-row">
                    <div>
                      <strong style={{ fontSize: 14, fontWeight: 600 }}>
                        Open Agentic Web Profile 0.3 manifest (agent-manifest.json)
                      </strong>
                      <div className="section-meta">
                        Typed site actions with strict additionalProperties:false schemas and human confirmation gates
                      </div>
                    </div>
                    <div className="toolbar-actions">
                      <button
                        type="button"
                        className="btn-secondary"
                        onClick={() => handleCopy('manifest', manifestJson)}
                      >
                        {copiedKey === 'manifest' ? (
                          <Check size={16} strokeWidth={1.5} />
                        ) : (
                          <Copy size={16} strokeWidth={1.5} />
                        )}
                        <span>{copiedKey === 'manifest' ? 'Copied JSON' : 'Copy manifest'}</span>
                      </button>
                      <a
                        className="btn-secondary"
                        href="./agent-manifest.json"
                        target="_blank"
                        rel="noreferrer"
                        style={{ textDecoration: 'none' }}
                      >
                        <ExternalLink size={16} strokeWidth={1.5} />
                        <span>Open static file</span>
                      </a>
                    </div>
                  </div>
                  <div className="code-pane">
                    <pre className="code-block code-block-tall mono" data-testid="manifest-code-view">
                      {manifestJson}
                    </pre>
                  </div>
                </div>
              )}
            </div>
          </section>
        </div>
      </main>
    </div>
  );
}
