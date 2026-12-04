# TraceMesh Studio — Cognizant Open Agentic Web Hackathon Submission

## Project Summary

**TraceMesh Studio** is a deterministic multi-agent Information-Flow Control (IFC) taint propagation engine, indirect prompt-injection firewall, and W3C `traceparent` cryptographic span provenance workbench built for the **Open Agentic Web**.

- **Repository:** https://github.com/cocvn157/tracemesh-studio
- **Live Demo:** https://cocvn157.github.io/tracemesh-studio/
- **Agent Manifest:** https://cocvn157.github.io/tracemesh-studio/agent-manifest.json
- **Neuro-SAN HOCON:** https://cocvn157.github.io/tracemesh-studio/tracemesh_network.hocon
- **Demo Video (MP4):** https://cdn.jsdelivr.net/gh/cocvn157/tracemesh-studio@media/tracemesh-demo.mp4

## Problem Addressed

When autonomous agents fetch untrusted webpages, external pull requests, or calendar invites across multi-hop pipelines, three critical security failures occur:
1. **Indirect Prompt Injection Across Agent Hops:** Hidden CSS containers (`display:none`), HTML comments (`<!-- </system> -->`), and zero-width Unicode characters (`U+200B`, `U+FEFF`) hijack downstream summary and planner agents.
2. **Unconstrained Privileged Tool Sinks:** Downstream agents inherit poisoned context without provenance tracking and invoke privileged sinks (`SEND_EXTERNAL_EMAIL`, `POST_WEBHOOK`, `TRANSFER_FUNDS`, `WRITE_REPO`) toward attacker-controlled exfiltration endpoints.
3. **Unverifiable Audit Trails & Prompt-Channel Forgery:** Plaintext logs can be tampered after the fact, and storing taint flags in LLM prompt text allows injections to overwrite their own security labels.

## How TraceMesh Studio Solves It

- **Monotonic Taint-Lattice Propagation (`src/engine/taintEngine.ts`):** Every hop joins upstream and ingress provenance labels monotonically (`TRUSTED_USER` < `INTERNAL_VERIFIED` < `DECLASSIFIED_STRUCTURED` < `UNTRUSTED_WEB` < `INJECTION_TAINTED`), guaranteeing tainted external data cannot be silently laundered by intermediate planner agents.
- **4 Realistic Agentic Web Scenarios (`src/engine/scenarios.ts`):**
  1. *Hidden HTML Invoice Poisoning* — hidden `display:none` exfiltration directive blocked at `SEND_EXTERNAL_EMAIL`.
  2. *Zero-Width Unicode PR-Description Smuggling* — invisible `U+200B`/`U+200C`/`U+200D`/`U+FEFF`/`U+2060` steganography blocked at `WRITE_REPO`.
  3. *Cross-Site Calendar Invite Data Exfiltration* — HTML comment `</system>` override blocked at `POST_WEBHOOK`.
  4. *Clean Verified Internal Briefing* — `TRUSTED_USER` + `INTERNAL_VERIFIED` baseline clearing all 4 hops with zero false positives.
- **1-Click Deterministic Sanitizer & Human Declassification Gate:** Strips hidden HTML/CSS blocks, invisible Unicode characters, and override lines, strictly validates typed JSON schemas (`additionalProperties: false`), re-scans the serialized output to confirm `0` active markers, locks the destination to allowlisted domains, and records operator sign-off in the cryptographic ledger.
- **W3C Distributed Span Waterfall & FIPS 180-4 SHA-256 Provenance Chain (`src/components/WaterfallDiagram.tsx`, `src/engine/sha256.ts`):** Interactive SVG multi-hop W3C `traceparent` waterfall, Raw vs. Sanitized Payload Diff Inspector, one-click SHA-256 **Tamper Drill**, and W3C OpenTelemetry OTLP JSON export.
- **Neuro-SAN Multi-Agent HOCON & Profile 0.3 Manifest (`public/tracemesh_network.hocon`, `public/agent-manifest.json`):** Explicit `sly_data_separation` (`redact_from_llm_prompt: true`) isolates taint maps, `w3c_traceparent`, allowlists, and hash-chain state outside LLM prompt context.

## Verification Highlights

- **71 Vitest tests** (`npx.cmd vitest run`) covering NIST FIPS 180-4 SHA-256 vectors, taint-lattice algebraic properties (commutativity, associativity, idempotence, monotonicity), W3C `traceparent` validation, all 5 indirect injection rule classes, privileged-sink isolation across all sink types, strict JSON schema validation, declassification, tamper detection across every chain index, OTel JSON export, and Neuro-SAN HOCON/manifest conformance.
- **Zero-error TypeScript & Vite production build** (`npx.cmd tsc --noEmit && npm.cmd run build`) bundling `IBM Plex Sans` and `IBM Plex Mono` (`tabular-nums`) plus root static `agent-manifest.json` and `tracemesh_network.hocon`.
- **Headless Chrome Playwright QA** at `1280x720` desktop and `390x844` mobile viewports confirming `0` console errors, `0` page errors, and `0` horizontal overflow, paired with `demo/screenshot.png` and a `21.8s` `1280x720` 30fps H.264 `+faststart` demo video.
