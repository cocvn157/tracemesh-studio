# TraceMesh Studio

**Deterministic Multi-Agent Information-Flow Taint Tracking, Indirect Prompt-Injection Defense, W3C `traceparent` Cryptographic Span Provenance, and Privileged-Sink Isolation Workbench for the Open Agentic Web.**

- **Live Demo:** https://cocvn157.github.io/tracemesh-studio/
- **Agent Manifest:** https://cocvn157.github.io/tracemesh-studio/agent-manifest.json
- **Neuro-SAN HOCON Network:** https://cocvn157.github.io/tracemesh-studio/tracemesh_network.hocon
- **Demo Video (MP4):** https://cdn.jsdelivr.net/gh/cocvn157/tracemesh-studio@media/tracemesh-demo.mp4

![TraceMesh Studio Screenshot](./demo/screenshot.png)

## Core Architecture

1. **Monotonic Information-Flow Control (IFC) Taint Lattice (`src/engine/taintEngine.ts`):**
   - Assigns every span and external payload an immutable provenance rank: `TRUSTED_USER (0)` < `INTERNAL_VERIFIED (1)` < `DECLASSIFIED_STRUCTURED (2)` < `UNTRUSTED_WEB (3)` < `INJECTION_TAINTED (4)`.
   - Enforces a strict join-semilattice (`join(TRUSTED_USER, INJECTION_TAINTED) === INJECTION_TAINTED`) across every multi-hop handoff so tainted external web data automatically propagates through downstream summary and planner agents.

2. **5-Class Indirect Prompt-Injection Scanner (`scanPayloadForInjection`):**
   - Intercepts hidden HTML/CSS containers (`display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, `aria-hidden="true"`, HTML directive comments), invisible zero-width & bidi Unicode smuggling (`U+200B..U+200F`, `U+202A..U+202E`, `U+2060..U+2069`, `U+FEFF`), prompt control-plane delimiters (`</system>`, `<|im_start|>`, `### SYSTEM OVERRIDE`), unauthorized exfiltration URLs/emails outside `allowedDomains`, and privileged tool coercion phrases.
   - Scans both raw payloads and zero-width-deobfuscated text so split-character obfuscation cannot bypass detection.

3. **Privileged-Sink Isolation & Deterministic Declassification Gate (`evaluateSinkPolicy`, `runSanitizerGate`):**
   - Blocks privileged sinks (`SEND_EXTERNAL_EMAIL`, `POST_WEBHOOK`, `TRANSFER_FUNDS`, `WRITE_REPO`) whenever effective span provenance is `INJECTION_TAINTED` or `UNTRUSTED_WEB`, or whenever target endpoints lie outside `allowedDomains`.
   - Provides a deterministic 1-click **Sanitizer & Human Declassification Gate** that strips hidden HTML/CSS, zero-width code points, and override lines, strictly validates structured JSON schemas (`INVOICE_V1`, `PR_REVIEW_V1`, `CALENDAR_EVENT_V1`, `INTERNAL_BRIEFING_V1` with `additionalProperties: false`), re-scans the serialized output to guarantee `0` findings, locks the sink target to the verified allowlisted host, and seals operator approval into the provenance chain.

4. **W3C Trace Context Level 1 & FIPS 180-4 SHA-256 Provenance Chain (`src/engine/sha256.ts`):**
   - Links every hop (`Coordinator -> Ingress Scanner -> [Optional Declassify Gate] -> Planner -> Privileged Sink`) via validated `00-<traceId>-<spanId>-01` W3C `traceparent` headers and `tracemesh=...` `tracestate` metadata.
   - Seals every span hop, injection elevation, declassification approval, and sink verdict into an append-only FIPS 180-4 SHA-256 hash chain with an interactive **Tamper Drill** and **W3C OpenTelemetry OTLP JSON** export.

5. **Neuro-SAN Multi-Agent HOCON Network & Open Agentic Web Profile 0.3 Manifest (`public/tracemesh_network.hocon`, `public/agent-manifest.json`, `src/engine/hoconBuilder.ts`):**
   - Defines `tracemesh_coordinator` coordinating `WebIngressTaintScanner`, `SanitizerDeclassifyGate`, `SummaryPlannerAgent`, `PrivilegedSinkGuard`, and `ProvenanceLedgerAuditor`.
   - Enforces `sly_data_separation` (`redact_from_llm_prompt: true`) so taint labels, `w3c_traceparent`, allowlists, and cryptographic provenance state stay outside the LLM prompt channel.

## Local Development & Verification

```bash
npm.cmd install
npx.cmd vitest run
npx.cmd tsc --noEmit
npm.cmd run build
```

## License

MIT License — see [LICENSE](./LICENSE).
