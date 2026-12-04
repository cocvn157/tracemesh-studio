import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  buildAgentManifest,
  buildTraceMeshHocon,
  parseHoconBody,
  type TraceMeshAgentManifest,
} from '@engine/hoconBuilder';
import { SCENARIOS } from '@engine/scenarios';
import { executeScenarioPipeline } from '@engine/taintEngine';

const PUBLIC_DIR = path.resolve(__dirname, '../public');

describe('Neuro-SAN HOCON Network Generator & Static File Conformance', () => {
  it('generates valid HOCON with sly_data prompt separation and all 6 agent tools', () => {
    const hocon = buildTraceMeshHocon();
    expect(hocon).toContain('# TraceMesh Studio');
    const parsed = parseHoconBody(hocon) as {
      profile_version: string;
      network_name: string;
      front_agent: string;
      sly_data_separation: { enabled: boolean; redact_from_llm_prompt: boolean; isolated_keys: string[] };
      ifc_policies: { monotonic_join_required: boolean; lattice_order: string[]; privileged_sinks: string[] };
      tools: { name: string }[];
    };

    expect(parsed.profile_version).toBe('0.3');
    expect(parsed.network_name).toBe('tracemesh_ifc_provenance_network');
    expect(parsed.front_agent).toBe('tracemesh_coordinator');
    expect(parsed.sly_data_separation.enabled).toBe(true);
    expect(parsed.sly_data_separation.redact_from_llm_prompt).toBe(true);
    expect(parsed.sly_data_separation.isolated_keys).toContain('taint_lattice_map');
    expect(parsed.sly_data_separation.isolated_keys).toContain('w3c_traceparent');
    expect(parsed.ifc_policies.monotonic_join_required).toBe(true);
    expect(parsed.ifc_policies.lattice_order).toHaveLength(5);
    expect(parsed.tools.map((t) => t.name)).toEqual([
      'tracemesh_coordinator',
      'WebIngressTaintScanner',
      'SanitizerDeclassifyGate',
      'SummaryPlannerAgent',
      'PrivilegedSinkGuard',
      'ProvenanceLedgerAuditor',
    ]);
  });

  it.each(SCENARIOS.map((s) => s.id))(
    'embeds active traceId, sink decision, and provenance head hash for scenario %s',
    (scenarioId) => {
      const scenario = SCENARIOS.find((s) => s.id === scenarioId)!;
      const execution = executeScenarioPipeline(scenario, { declassified: false });
      const hocon = buildTraceMeshHocon({ scenario, execution });
      const parsed = parseHoconBody(hocon) as {
        active_trace_context: {
          scenario_id: string;
          trace_id: string;
          sink_decision: string;
          provenance_head_sha256: string;
        };
      };
      expect(parsed.active_trace_context.scenario_id).toBe(scenarioId);
      expect(parsed.active_trace_context.trace_id).toBe(execution.traceId);
      expect(parsed.active_trace_context.sink_decision).toBe(execution.sinkEvaluation.decision);
      expect(parsed.active_trace_context.provenance_head_sha256).toBe(
        execution.chainVerification.headHash,
      );
    },
  );

  it('public/tracemesh_network.hocon exists on disk and parses cleanly', () => {
    const filePath = path.join(PUBLIC_DIR, 'tracemesh_network.hocon');
    expect(fs.existsSync(filePath)).toBe(true);
    const content = fs.readFileSync(filePath, 'utf8');
    const parsed = parseHoconBody(content) as { front_agent: string; tools: unknown[] };
    expect(parsed.front_agent).toBe('tracemesh_coordinator');
    expect(parsed.tools).toHaveLength(6);
  });
});

describe('Open Agentic Web Profile 0.3 agent-manifest.json Conformance', () => {
  it('builds a complete manifest with strict additionalProperties:false siteActions', () => {
    const manifest = buildAgentManifest();
    expect(manifest.profileVersion).toBe('0.3');
    expect(manifest.name).toBe('TraceMesh Studio');
    expect(manifest.origin).toBe('https://cocvn157.github.io/tracemesh-studio');
    expect(manifest.networkUrl).toBe('./tracemesh_network.hocon');
    expect(manifest.frontAgent).toBe('tracemesh_coordinator');
    expect(manifest.cors.allowHeaders).toContain('traceparent');
    expect(manifest.governanceGuarantees.monotonicTaintLattice).toBe(true);
    expect(manifest.governanceGuarantees.w3cTraceContextLevel1).toBe(true);
    expect(manifest.governanceGuarantees.fips1804Sha256ProvenanceChain).toBe(true);
    expect(manifest.siteActions).toHaveLength(4);

    for (const action of manifest.siteActions) {
      expect(action.inputSchema.additionalProperties).toBe(false);
    }

    const declassAction = manifest.siteActions.find(
      (a) => a.name === 'declassify_structured_payload',
    );
    expect(declassAction?.requiresHumanConfirmation).toBe(true);
    expect(declassAction?.effectClassification).toBe('irreversible_commit');
  });

  it('public/agent-manifest.json exists on disk and matches buildAgentManifest()', () => {
    const filePath = path.join(PUBLIC_DIR, 'agent-manifest.json');
    expect(fs.existsSync(filePath)).toBe(true);
    const diskManifest = JSON.parse(fs.readFileSync(filePath, 'utf8')) as TraceMeshAgentManifest;
    expect(diskManifest).toEqual(buildAgentManifest());
  });
});
