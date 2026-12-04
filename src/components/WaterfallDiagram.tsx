import type { PipelineExecutionResult, TaintLabel, TraceSpan } from '@engine/taintEngine';

interface WaterfallDiagramProps {
  result: PipelineExecutionResult;
  selectedSpanId: string;
  onSelectSpan: (spanId: string) => void;
}

interface TaintPalette {
  stroke: string;
  fill: string;
  text: string;
  badgeBg: string;
}

function paletteForTaint(label: TaintLabel, isBlocked: boolean): TaintPalette {
  if (isBlocked || label === 'INJECTION_TAINTED') {
    return {
      stroke: '#DC2626',
      fill: '#FEE2E2',
      text: '#991B1B',
      badgeBg: '#FEF2F2',
    };
  }
  if (label === 'DECLASSIFIED_STRUCTURED') {
    return {
      stroke: '#0369A1',
      fill: '#E0F2FE',
      text: '#075985',
      badgeBg: '#F0F9FF',
    };
  }
  if (label === 'UNTRUSTED_WEB') {
    return {
      stroke: '#B45309',
      fill: '#FEF3C7',
      text: '#92400E',
      badgeBg: '#FFFBEB',
    };
  }
  return {
    stroke: '#047857',
    fill: '#D1FAE5',
    text: '#065F46',
    badgeBg: '#ECFDF5',
  };
}

function shortTaintLabel(span: TraceSpan): string {
  if (span.status === 'BLOCKED') {
    return 'SINK BLOCKED';
  }
  if (span.sinkType && span.status === 'DECLASSIFIED') {
    return 'CLEARED · DECLASS';
  }
  if (span.sinkType && span.status === 'OK') {
    return 'SINK CLEARED';
  }
  if (span.isDeclassificationGate) {
    return 'DECLASSIFIED';
  }
  return span.outputTaint;
}

export function WaterfallDiagram({
  result,
  selectedSpanId,
  onSelectSpan,
}: WaterfallDiagramProps) {
  const spans = result.spans;
  const maxMs = Math.max(320, Math.ceil((result.totalDurationMs + 36) / 40) * 40);

  const svgWidth = 920;
  const headerH = 38;
  const rowH = 58;
  const footerPad = 14;
  const svgHeight = headerH + spans.length * rowH + footerPad;

  const labelColW = 248;
  const trackLeft = 260;
  const trackWidth = 446;
  const badgeColLeft = 720;

  const xForMs = (ms: number) => trackLeft + (ms / maxMs) * trackWidth;
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((ratio) => Math.round(maxMs * ratio));

  const spanPositions = new Map<
    string,
    { xStart: number; xEnd: number; yMid: number; outputTaint: TaintLabel }
  >();
  spans.forEach((span, idx) => {
    const xStart = xForMs(span.startMs);
    const barW = Math.max(38, xForMs(span.startMs + span.durationMs) - xStart);
    const yMid = headerH + idx * rowH + rowH / 2;
    spanPositions.set(span.spanId, {
      xStart,
      xEnd: Math.min(trackLeft + trackWidth - 4, xStart + barW),
      yMid,
      outputTaint: span.outputTaint,
    });
  });

  const selectedSpan = spans.find((s) => s.spanId === selectedSpanId) ?? spans[spans.length - 1];

  return (
    <section className="panel-card waterfall-card" aria-label="W3C distributed span and taint waterfall">
      <div className="card-header">
        <div className="card-title-group">
          <h2 className="card-title">W3C distributed span &amp; taint-lattice waterfall</h2>
          <p className="card-subtitle">
            Click any span hop to inspect its traceparent lineage, monotonic lattice join, and SHA-256 payload digest
          </p>
        </div>
        <div className="legend-row">
          <span className="legend-item">
            <span className="status-dot dot-trusted" />
            Trusted / verified
          </span>
          <span className="legend-item">
            <span className="status-dot dot-tainted" />
            Injection tainted
          </span>
          <span className="legend-item">
            <span className="status-dot dot-declassified" />
            Declassified JSON
          </span>
        </div>
      </div>

      <div className="waterfall-svg-wrap">
        <svg
          className="waterfall-svg"
          viewBox={`0 0 ${svgWidth} ${svgHeight}`}
          role="img"
          aria-label={`Distributed trace waterfall for ${result.scenarioId} showing ${spans.length} hops`}
        >
          <defs>
            <pattern
              id="blocked-hatch"
              width="8"
              height="8"
              patternUnits="userSpaceOnUse"
              patternTransform="rotate(45)"
            >
              <rect width="8" height="8" fill="#FEE2E2" />
              <line x1="0" y1="0" x2="0" y2="8" stroke="#FCA5A5" strokeWidth="2.5" />
            </pattern>
          </defs>

          {/* Header Band */}
          <rect x="0" y="0" width={svgWidth} height={headerH} fill="#F1F3F6" />
          <line x1="0" y1={headerH} x2={svgWidth} y2={headerH} stroke="#E2E8F0" strokeWidth="1" />

          <text
            x="16"
            y="23"
            fill="#475569"
            fontSize="11.5"
            fontWeight="600"
            fontFamily="IBM Plex Sans, sans-serif"
          >
            Agent hop &amp; span ID
          </text>
          <text
            x={badgeColLeft}
            y="23"
            fill="#475569"
            fontSize="11.5"
            fontWeight="600"
            fontFamily="IBM Plex Sans, sans-serif"
          >
            Effective taint / gate
          </text>

          {/* Layer 1: Span Row Backgrounds (painted first so ruler grid & propagation edges stay visible) */}
          {spans.map((span, idx) => {
            const yTop = headerH + idx * rowH;
            const isSelected = span.spanId === selectedSpan.spanId;
            return (
              <g
                key={`bg-${span.spanId}`}
                onClick={() => onSelectSpan(span.spanId)}
                style={{ cursor: 'pointer' }}
              >
                <rect
                  x="0"
                  y={yTop}
                  width={svgWidth}
                  height={rowH}
                  fill={isSelected ? '#EFF6FF' : idx % 2 === 0 ? '#FFFFFF' : '#FAFBFD'}
                />
                {isSelected && <rect x="0" y={yTop} width="3" height={rowH} fill="#2563EB" />}
                <line
                  x1="0"
                  y1={yTop + rowH}
                  x2={svgWidth}
                  y2={yTop + rowH}
                  stroke="#EEF2F6"
                  strokeWidth="1"
                />
              </g>
            );
          })}

          {/* Layer 2: Vertical Millisecond Ruler Lines */}
          {ticks.map((ms) => {
            const x = xForMs(ms);
            return (
              <g key={ms}>
                <line
                  x1={x}
                  y1={headerH}
                  x2={x}
                  y2={svgHeight}
                  stroke="#E8ECF2"
                  strokeWidth="1"
                  strokeDasharray={ms === 0 ? undefined : '3 3'}
                />
                <text
                  x={x}
                  y="23"
                  textAnchor={ms === 0 ? 'start' : ms === maxMs ? 'end' : 'middle'}
                  fill="#64748B"
                  fontSize="11"
                  fontFamily="IBM Plex Mono, monospace"
                >
                  {ms} ms
                </text>
              </g>
            );
          })}

          {/* Separator Line Between Label Column & Waterfall */}
          <line x1={labelColW} y1="0" x2={labelColW} y2={svgHeight} stroke="#E2E8F0" strokeWidth="1" />

          {/* Layer 3: Parent -> Child Taint Propagation Edges */}
          {spans.map((span) => {
            if (!span.parentSpanId) {
              return null;
            }
            const parentPos = spanPositions.get(span.parentSpanId);
            const childPos = spanPositions.get(span.spanId);
            if (!parentPos || !childPos) {
              return null;
            }
            const edgePalette = paletteForTaint(span.inputTaint, span.inputTaint === 'INJECTION_TAINTED');
            const elbowX = Math.max(trackLeft + 4, Math.min(parentPos.xEnd - 6, childPos.xStart - 10));
            return (
              <g key={`edge-${span.spanId}`} pointerEvents="none">
                <path
                  d={`M ${elbowX} ${parentPos.yMid + 14} L ${elbowX} ${childPos.yMid} L ${childPos.xStart - 3} ${childPos.yMid}`}
                  fill="none"
                  stroke={edgePalette.stroke}
                  strokeWidth="1.75"
                  strokeDasharray={span.isDeclassificationGate ? '4 2' : undefined}
                />
                <polygon
                  points={`${childPos.xStart - 2},${childPos.yMid} ${childPos.xStart - 8},${childPos.yMid - 3.5} ${childPos.xStart - 8},${childPos.yMid + 3.5}`}
                  fill={edgePalette.stroke}
                />
              </g>
            );
          })}

          {/* Layer 4: Span Foreground Bars, Labels & Taint Badges */}
          {spans.map((span, idx) => {
            const yTop = headerH + idx * rowH;
            const yMid = yTop + rowH / 2;
            const isSelected = span.spanId === selectedSpan.spanId;
            const isBlocked = span.status === 'BLOCKED';
            const pal = paletteForTaint(span.outputTaint, isBlocked);

            const pos = spanPositions.get(span.spanId)!;
            const barW = Math.max(38, pos.xEnd - pos.xStart);
            const hopLabel = span.isDeclassificationGate
              ? 'GATE'
              : span.sinkType
                ? 'SINK'
                : `HOP ${span.hopIndex}`;

            return (
              <g
                key={span.spanId}
                onClick={() => onSelectSpan(span.spanId)}
                style={{ cursor: 'pointer' }}
                data-testid={`waterfall-span-${span.hopIndex}`}
              >
                {/* Transparent hit area for clicking anywhere on the row */}
                <rect x="0" y={yTop} width={svgWidth} height={rowH} fill="transparent" />

                {/* Left Agent Label Column */}
                <rect
                  x="14"
                  y={yTop + 12}
                  width="42"
                  height="18"
                  rx="4"
                  fill={span.isDeclassificationGate ? '#E0F2FE' : isBlocked ? '#FEE2E2' : '#F1F5F9'}
                />
                <text
                  x="35"
                  y={yTop + 24.5}
                  textAnchor="middle"
                  fill={span.isDeclassificationGate ? '#0369A1' : isBlocked ? '#DC2626' : '#475569'}
                  fontSize="10"
                  fontWeight="600"
                  fontFamily="IBM Plex Mono, monospace"
                >
                  {hopLabel}
                </text>
                <text
                  x="64"
                  y={yTop + 25}
                  fill="#0F172A"
                  fontSize="12.5"
                  fontWeight="600"
                  fontFamily="IBM Plex Sans, sans-serif"
                >
                  {span.agentRole}
                </text>
                <text
                  x="64"
                  y={yTop + 43}
                  fill="#64748B"
                  fontSize="11"
                  fontFamily="IBM Plex Mono, monospace"
                >
                  span:{span.spanId.slice(0, 12)}
                </text>

                {/* Duration Bar */}
                <rect
                  x={pos.xStart}
                  y={yMid - 14}
                  width={barW}
                  height="28"
                  rx="6"
                  fill={isBlocked ? 'url(#blocked-hatch)' : pal.fill}
                  stroke={pal.stroke}
                  strokeWidth={isSelected ? '2' : '1.4'}
                />

                {/* Blocked Vertical Barrier Marker */}
                {isBlocked && (
                  <g>
                    <line
                      x1={pos.xStart + barW + 4}
                      y1={yMid - 17}
                      x2={pos.xStart + barW + 4}
                      y2={yMid + 17}
                      stroke="#DC2626"
                      strokeWidth="2.5"
                      strokeLinecap="round"
                    />
                  </g>
                )}

                {/* Bar Operation + Duration Text (auto-flip left near track end to prevent overlap) */}
                {(() => {
                  const placeLeft = pos.xStart + barW > trackLeft + trackWidth - 148;
                  const textX = placeLeft ? pos.xStart - 18 : pos.xStart + barW + (isBlocked ? 12 : 8);
                  const anchor = placeLeft ? 'end' : 'start';
                  const opText =
                    span.operation.length > 26 ? `${span.operation.slice(0, 25)}...` : span.operation;
                  return (
                    <>
                      <text
                        x={textX}
                        y={yMid - 1}
                        textAnchor={anchor}
                        fill="#0F172A"
                        fontSize="11"
                        fontWeight="500"
                        fontFamily="IBM Plex Mono, monospace"
                      >
                        {span.durationMs} ms
                      </text>
                      <text
                        x={textX}
                        y={yMid + 12}
                        textAnchor={anchor}
                        fill="#64748B"
                        fontSize="10.5"
                        fontFamily="IBM Plex Mono, monospace"
                      >
                        {opText}
                      </text>
                    </>
                  );
                })()}

                {/* Right Effective Taint / Verdict Pill */}
                <rect
                  x={badgeColLeft}
                  y={yMid - 13}
                  width="184"
                  height="26"
                  rx="6"
                  fill={pal.badgeBg}
                  stroke={pal.stroke}
                  strokeWidth="1"
                  strokeOpacity="0.45"
                />
                <circle cx={badgeColLeft + 14} cy={yMid} r="3.5" fill={pal.stroke} />
                <text
                  x={badgeColLeft + 25}
                  y={yMid + 4}
                  fill={pal.text}
                  fontSize="11"
                  fontWeight="600"
                  fontFamily="IBM Plex Mono, monospace"
                >
                  {shortTaintLabel(span)}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {/* Inline Selected Span Forensic Bar */}
      <div className="span-detail-bar" data-testid="selected-span-telemetry">
        <div className="detail-cell">
          <div className="detail-k">Selected span</div>
          <div className="detail-v">{selectedSpan.agentRole}</div>
        </div>
        <div className="detail-cell">
          <div className="detail-k">W3C traceparent</div>
          <div className="detail-v mono" title={selectedSpan.traceparent}>
            {selectedSpan.traceparent}
          </div>
        </div>
        <div className="detail-cell">
          <div className="detail-k">Lattice transition</div>
          <div className="detail-v mono">
            {selectedSpan.inputTaint} &rarr; {selectedSpan.outputTaint}
          </div>
        </div>
        <div className="detail-cell">
          <div className="detail-k">Payload SHA-256</div>
          <div className="detail-v mono" title={selectedSpan.payloadHash}>
            {selectedSpan.payloadHash.slice(0, 20)}
          </div>
        </div>
        <div className="detail-reason">
          <span>{selectedSpan.taintReason}</span>
          <span className="mono" style={{ color: '#475569' }}>
            {selectedSpan.tracestate}
          </span>
        </div>
      </div>
    </section>
  );
}
