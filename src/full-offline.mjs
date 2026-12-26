import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import { p0Eligibility } from './p0_paseo.mjs';
import { deriveP0Verdict, sha256 } from './policy.mjs';
import { dispatchRequest } from './lite-audit.mjs';
import path from 'node:path';

const info = 'INFO: offline stand-in recorded this seat and left later checks to their owners.';

function reply(task, role, phase, verdict, findings) {
  const cfg = task.frozen.roles[role];
  return {
    role, phase, verdict, findings,
    summary: verdict === 'FAIL' ? 'Offline stand-in found a confirmed issue.' : 'Offline stand-in passed this seat.',
    taskSpec: 'Keep the approved scope. Add one isolated marker line and leave commits to the Controller.',
    userAlignment: 'The user approved a bounded change. Gate 0.2 freezes the high-level specification before implementation, and Gate 5.9 is still required before close.',
    disputeResolution: null,
    model: cfg.model, harness: cfg.harness, soulSha256: task.frozen.souls[role].sha256,
    raw: 'offline-fixture', evidenceSource: 'PASEO_LOCAL_DAEMON',
  };
}

export function offlineRuntime(store) {
  let remediation = false;
  return {
    client: { providers: {
      listAvailable: async () => ({ providers: [
        { provider: 'codex', available: true }, { provider: 'opencode', available: true }] }),
      listModels: async () => ({ models: [{ id: 'fixture' }] }),
    } },
    close: async () => {},
    execute: async ({ task, role, phase, cwd }) => {
      const dispatchId = randomUUID();
      const agentId = 'offline-' + randomUUID();
      store.recordIntent(task.id, phase, dispatchId);
      store.recordAck(dispatchId, agentId);
      if (role === 'worker' || role === 'worker_remediation') {
        fs.appendFileSync(path.join(cwd, 'README.md'), phase + ' offline change\n');
        if (role === 'worker_remediation') remediation = true;
      }
      const output = reply(task, role, phase, 'PASS', [info]);
      output.agentId = agentId;
      output.dispatchId = dispatchId;
      output.requestSha256 = sha256(dispatchRequest(task, role, cwd, false));
      store.recordTerminal(dispatchId);
      return output;
    },
  };
}

export function offlineP0(store) {
  return {
    validateInventory() {},
    review: async ({ task, commit, cycle }) => {
      const nodes = (task.frozen.p0.nodes ?? []).filter(node => node.enabled !== false);
      const eligible = nodes.filter(node => p0Eligibility(node).status === 'PREFLIGHT_REQUIRED');
      if (eligible.length < 2) throw new Error('P0 requires two eligible physical nodes');
      const initial = String(cycle).startsWith('initial-');
      const verdict = initial ? 'FAIL' : 'PASS';
      const findings = initial ? ['IMPORTANT: offline remediation is required before the final SHA.'] : [];
      const reports = eligible.slice(0, 2).map(node => {
        const dispatchId = randomUUID();
        store.recordIntent(task.id, 'P0:' + cycle + ':' + node.id, dispatchId);
        store.recordAck(dispatchId, 'offline-p0-' + node.id);
        store.recordTerminal(dispatchId);
        return { nodeId: node.id, physicalId: node.physicalId, commit, verdict, findings: [...findings], model: node.model, harness: node.harness };
      });
      const technical = deriveP0Verdict(reports);
      return { transport: 'paseo', commit, cycle, reports, passed: technical.passed, dispute: technical.dispute,
        findings: technical.findings, quorum: { established: true, validReportCount: reports.length,
          physicalIds: reports.map(report => report.physicalId) }, execution: { state: 'CLOSED' } };
    },
  };
}
