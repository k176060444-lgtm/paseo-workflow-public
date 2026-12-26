import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PaseoAgentRuntime } from '../src/agents.mjs';
import { WorkflowController } from '../src/controller.mjs';
import { LOCAL_ROLES, sha256 } from '../src/policy.mjs';
import { Store } from '../src/store.mjs';

const approvalRule = 'V3 Lite approval: QQ Gate 0.1 is the only human approval gate. ' +
  'The Controller freezes the audited candidate specification before detailed planning.';
const intent = 'Add a no-argument script which needs no environment variables, prints PASEO_V3_CANARY_OK, exits 0, and documents the check. Use the default models.json assignments.';
const spec = 'Add one script with no arguments or environment dependencies. Its exact stdout is PASEO_V3_CANARY_OK plus a newline and its exit code is 0. Add one README line.';
const alignment = 'QQ Gate 0.1 confirms the scope. The Controller freezes this candidate automatically after the compliance audit.';
const initialPlan = 'Add the canary output script, update the README, and run the tests.';
const revisedPlan = `TDD implementation plan. Add a test for every requirement. ${spec} Run all frozen test commands.`;
const firstFailure = {
  verdict: 'FAIL', summary: 'The plan omitted two interface requirements.',
  findings: ['HIGH: Add the explicit no-arguments constraint.', 'HIGH: Preserve "no environment variables".\nVerify from the fixture.'],
};
const canaryCommands = [['node', 'canary-check.mjs'], ['node', 'canary-check.mjs', '--probe', 'example']];
const tests = {
  commands: [['node', '--test'], ...canaryCommands],
  gateB: {smoke: [['git', 'diff', '--check', 'HEAD^', 'HEAD']],
    canary: [['git', 'fsck', '--no-reflogs'], ...canaryCommands], regression: [['node', '--test']]},
};
const baselineReadme = 'Offline fixture.\n';
const initialDetail = 'planner-detail';
const initialReview = 'workplan-scope-review';
const revisedDetail = 'planner-detail-revision';
const revisedReview = 'workplan-scope-review-revision';
const proposalPhases = ['planner', initialDetail, initialReview, revisedDetail, revisedReview];
const pass = {verdict: 'PASS', summary: 'Offline fixture passed.', findings: []};

function jsonLine(prompt, key) {
  const line = prompt.split('\n').find(row => row.startsWith(key + '='));
  assert(line, `Prompt is missing ${key}`);
  return JSON.parse(line.slice(key.length + 1));
}

function setup(t, {first = 'FAIL', second = 'PASS', remediation = false,
  plannerQuestion = false, workerQuestion = false,
  reviewerVerdict = 'PASS', wrongOutput = false, waitForRoleReply, notesForAllSeats = false} = {}) {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'v3-plan-')));
  let store;
  t.after(() => {
    store?.close();
    fs.rmSync(root, {recursive:true, force:true, maxRetries:10, retryDelay:100});
  });
  const repo = path.join(root, 'repo');
  fs.mkdirSync(repo);
  const git = (...args) => execFileSync(process.env.PASEO_V3_GIT ?? 'git',
    ['-c', `core.hooksPath=${process.platform === 'win32' ? 'NUL' : '/dev/null'}`, '-C', repo, ...args],
    {encoding:'utf8', windowsHide:true}).trim();
  git('init', '--quiet');
  git('config', 'core.autocrlf', 'true');
  fs.writeFileSync(path.join(repo, 'README.md'), baselineReadme);
  git('add', 'README.md');
  git('-c', 'user.name=Fixture', '-c', 'user.email=fixture', 'commit', '--quiet', '-m', 'Fixture baseline');
  const originalHead = git('rev-parse', 'HEAD');
  // This fixture exercises the managed Lite entry point on every platform.
  const priorLiteFlag = process.env.PASEO_V3_LITE;
  process.env.PASEO_V3_LITE = '1';
  t.after(() => { if (priorLiteFlag === undefined) delete process.env.PASEO_V3_LITE; else process.env.PASEO_V3_LITE = priorLiteFlag; });
  const priorLiveFlag = process.env.P1_LIVE_ALLOWED;
  process.env.P1_LIVE_ALLOWED = 'YES';
  t.after(() => {
    if (priorLiveFlag === undefined) delete process.env.P1_LIVE_ALLOWED;
    else process.env.P1_LIVE_ALLOWED = priorLiveFlag;
  });

  fs.mkdirSync(path.join(root, 'souls'));
  const roles = Object.fromEntries(LOCAL_ROLES.map(role => {
    const harness = ['quality_reviewer', 'tester_gate_a', 'tester_gate_b', 'arbitrator'].includes(role) ? 'codex' : 'opencode';
    const prefix = harness === 'codex' ? 'codex/group/' : 'opencode/router/group/';
    const dir=role==='pro_audit'?'souls':'souls-lite';
    fs.copyFileSync(new URL(`../config/${dir}/${role}.md`, import.meta.url), path.join(root, 'souls', `${role}.md`));
    return [role, {harness, model:prefix + 'fixture-' + role, soul:`souls/${role}.md`}];
  }));
  const configFile = path.join(root, 'matrix.json');
  const intentFile = path.join(root, 'intent.md');
  fs.writeFileSync(configFile, JSON.stringify({schema:1, project:{repo}, roles, tests,
    p0:{transport:'paseo', nodes:[]}, runtime:{paseoUrl:'ws://127.0.0.1:6767/ws'}}));
  fs.writeFileSync(intentFile, intent);
  store = new Store(path.join(root, 'state'), {lite:true});
  const id = randomUUID();
  const calls = [];
  const runtime = new PaseoAgentRuntime('ws://127.0.0.1:1/ws', {lite:true});
  runtime.open = () => assert.fail('Offline test must never open the Paseo daemon');
  let arbitrationCount = 0;
  runtime.client = {
    providers: {
      listAvailable: async () => ({providers:['opencode','codex'].map(provider => ({provider,available:true}))}),
      listModels: async harness => ({models:Object.values(roles).filter(role => role.harness === harness)
        .map(role => ({id:role.model.slice(harness.length + 1)}))}),
    },
    agents: {create: async options => {
      const role = options.labels['p1-role'];
      const phase = options.labels['p1-phase'];
      assert.equal(options.labels['p1-task'], id);
      assert(!path.relative(root, options.cwd).startsWith('..'));
      calls.push({role, phase, prompt:options.prompt, systemPrompt:options.config.systemPrompt,
        options:options.config.options, schema:options.outputSchema, commit:options.labels['p1-commit']});
      assert.notEqual(role,'pro_audit','Lite must not call the model auditor');
      let output = pass;
      if (phase === 'planner') {
        output = plannerQuestion ? {...pass, verdict:'QUESTION', summary:'Clarify whether the README instruction replaces the existing example.'}
          : {...pass, taskSpec:spec, userAlignment:alignment};
      }
      if (phase === initialDetail) output = {...pass, taskSpec:first === 'PASS' ? revisedPlan : initialPlan};
      if (phase === revisedDetail) output = {...pass, taskSpec:revisedPlan};
      if (phase === initialReview && first === 'FAIL') output = firstFailure;
      if (phase === initialReview && first === 'QUESTION') output = {...pass, verdict:'QUESTION', summary:'A frozen requirement is ambiguous.'};
      if (phase === revisedReview && second === 'FAIL') output = {...firstFailure, summary:'The second review still found a material defect.'};
      if (phase === 'A1-review-spec_reviewer' && reviewerVerdict!=='PASS') {
        output={verdict:reviewerVerdict,summary:'Inspect a concrete acceptance mismatch.',
          findings:[reviewerVerdict==='FAIL'?'HIGH: canary-check.mjs emits an unapproved marker.':'QUESTION: The expected stdout contract is ambiguous.']};
      }
      if (role === 'worker') {
        const readme = path.join(options.cwd, 'README.md');
        assert.deepEqual(fs.readFileSync(readme), Buffer.from(baselineReadme));
        const stdout=wrongOutput?'WRONG\n':'PASEO_V3_CANARY_OK\n';
        fs.writeFileSync(path.join(options.cwd, 'canary-check.mjs'), `process.stdout.write(${JSON.stringify(stdout)});\n`);
        fs.appendFileSync(readme, 'Offline canary check.\n');
        assert.deepEqual(fs.readFileSync(readme), Buffer.from(baselineReadme + 'Offline canary check.\n'));
        if (workerQuestion) output = {...pass, verdict:'QUESTION', summary:'Clarify a required behavior.'};
      }
      if (role === 'tester_gate_a' || role === 'tester_gate_b') {
        const contents = fs.readFileSync(path.join(options.cwd, 'README.md'));
        assert.equal(contents.includes(0x0d), false);
        assert.deepEqual(contents.subarray(0, Buffer.byteLength(baselineReadme)), Buffer.from(baselineReadme));
      }
      if (role === 'worker_remediation') {
        fs.writeFileSync(path.join(options.cwd, 'README.md'), 'Offline fixture.\nRun node canary-check.mjs.\n');
      }
      if (role === 'tester_gate_a' && wrongOutput) {
        const evidence=jsonLine(options.prompt,'LOCAL_STAGE_EVIDENCE');
        const receipt=evidence.gateA.receipts.find(r=>r.argv[1]==='canary-check.mjs');
        assert.equal(receipt.code,0);
        assert.deepEqual(receipt.stdout,{text:'WRONG\n',complete:true});
        return {id:randomUUID(),waitForFinish:async()=>({status:'idle',lastMessage:JSON.stringify({
          verdict:'FAIL',summary:'Actual stdout violates the frozen acceptance contract.',findings:['HIGH: Incorrect stdout.']})})};
      }
      if (role === 'tester_gate_a') {
        fs.mkdirSync(path.join(options.cwd, 'test'));
        fs.writeFileSync(path.join(options.cwd, 'test', 'canary.test.cjs'), [
          'const test=require("node:test"), assert=require("node:assert/strict");',
          'const {spawnSync}=require("node:child_process");',
          'test("canary contract",()=>{',
          '  const keys = process.platform === "win32" ? ["COMSPEC", "SYSTEMROOT", "WINDIR"] : [];',
          '  for (const key of keys) assert(process.env[key], key);',
          '  const env = Object.fromEntries(keys.map(key => [key, process.env[key]]));',
          '  const result=spawnSync(process.execPath,["canary-check.mjs"],{encoding:"utf8",env});',
          '  assert.equal(result.status,0);',
          '  assert.equal(result.stdout,"PASEO_V3_CANARY_OK\\n");',
          '});',
        ].join('\n'));
        output = {...pass, verdict:'GATE_A_PASS'};
      }
      if (role === 'tester_gate_b' || role === 'arbitrator') {
        assert.match(options.config.systemPrompt,/Use empty findings or single-line non-blocking observations with PASS/);
        assert.match(options.config.systemPrompt,/有事实缺陷返回 `FAIL`/u);
        output = {...pass, verdict:role==='tester_gate_b'?'GATE_B_PASS':'PASS',
          findings:['INFO: Checked the local output and exit codes for the frozen commit.']};
      }
      if (role === 'arbitrator' && remediation && ++arbitrationCount === 1) {
        output = {...pass, verdict:'FAIL', findings:['HIGH: Document the exact execution command.']};
      }
      if(notesForAllSeats&&['PASS','GATE_A_PASS','GATE_B_PASS','APPROVE_WITH_COMMENTS'].includes(output.verdict)){
        output={...output,findings:[...output.findings,'VERIFIED: Bound to checked local evidence.']};
      }
      const reply={status:'idle',lastMessage:JSON.stringify(output)};
      return {id:randomUUID(), waitForFinish:async () => waitForRoleReply?.(role,reply,phase)??reply};
    }},
  };
  const controller = new WorkflowController({store,runtime,p0:null});
  const creation = controller.create({id,configFile,intentFile});
  assert.equal(creation.stage, 'WAIT_GATE_01');
  const request = {schema:1, taskId:'V3-OFFLINE-TEST', requestId:id, repo, intent,
    models:Object.fromEntries(Object.entries(roles).map(([role,cfg]) => [role,cfg.model])),
    approval:{platform:'qqbot',chatType:'dm',userId:'fixture',chatId:'fixture',sessionKey:'fixture',
      messageId:'fixture',text:`确认 V3 ${id}`,confirmedAt:new Date().toISOString()}};
  assert.equal(controller.approveLite({id,digest:creation.digest,request}).stage, 'PLANNER');
  return {id, store, controller, runtime, calls, git, originalHead};
}

function planningCalls(fixture) {
  return fixture.calls.filter(call => proposalPhases.includes(call.phase));
}

function verifyLedger(fixture, phases) {
  const {controller,store,calls,id} = fixture;
  const state = store.get(id);
  assert.deepEqual(planningCalls(fixture).map(call => call.phase), phases);
  for (const phase of phases) {
    const result = state.history.find(h => h.phase === phase);
    const audits = state.history.filter(h => h.role === 'pro_audit' && h.auditSessionId === result.auditSessionId);
    assert.deepEqual(audits.map(h => [h.auditBinding.checkpoint,h.verdict]), [['PRE','PASS'],['POST','PASS']]);
    assert.equal(audits[1].auditBinding.targetEvidenceSha256, result.evidenceSha256);
    assert.equal(audits[1].auditBinding.targetAgentId, result.agentId);
    assert(state.history.indexOf(audits[0]) < state.history.indexOf(result));
    assert(state.history.indexOf(result) < state.history.indexOf(audits[1]));
  }
  const dispatches = store.dispatches(id);
  assert.equal(dispatches.length, calls.length);
  assert(dispatches.every(row => row.state === 'TERMINAL'));
  assert.equal(controller.inspect(id).ledger.events, store.verify(id).events);
  assert(!calls.some(call=>call.role==='pro_audit'));
  assert.equal(store.db.prepare("SELECT count(*) AS n FROM events WHERE task_id=? AND type='V3_LITE_AUDIT'").get(id).n,
    state.history.filter(h=>h.role==='pro_audit').length);
  return state;
}

function checkSource(fixture) {
  assert.equal(fixture.git('rev-parse', 'HEAD'), fixture.originalHead);
  assert.equal(fixture.git('--no-optional-locks', 'status', '--porcelain'), '');
}

test('Lite initial Planner, detailed Planner and scope reviewer receive one approval rule and frozen inputs', async t => {
  const fixture = setup(t, {first:'PASS'});
  await assert.rejects(fixture.controller.run(fixture.id, {maxSteps:2}), /maxStep guard/);
  const state = verifyLedger(fixture, proposalPhases.slice(0,3));
  const [candidate,detail,review] = planningCalls(fixture);
  for (const call of [candidate,detail,review]) {
    assert(call.prompt.includes(approvalRule));
    assert.match(call.systemPrompt,/Controller/);
    assert.doesNotMatch(call.systemPrompt,/Gate 0\.2|仓外|落盘/i);
  }
  assert(candidate.prompt.split('\n').includes(`Target repository HEAD (measured by the Controller): ${fixture.originalHead}`),
    'missing Controller-measured HEAD in the initial Planner prompt');
  assert(candidate.prompt.includes('User goal:\n' + intent));
  assert(candidate.prompt.includes('draft the first TASK_SPEC. Do not request a pre-existing TASK_SPEC, its SHA'));
  assert(candidate.prompt.includes('leave model configuration verification to the Controller'));
  assert(!candidate.prompt.startsWith('Obey the frozen Soul, approved TASK_SPEC'));
  assert.deepEqual(jsonLine(candidate.prompt,'APPROVED_ROLE_MODELS'),
    Object.fromEntries(Object.entries(state.frozen.roles).map(([role,{model}])=>[role,model])));
  assert.match(candidate.systemPrompt,/初审.*userAlignment.*taskSpec/);
  assert.match(candidate.systemPrompt,/Controller.*已批准需求/);
  assert.match(candidate.prompt, /Both documents must describe this run/);
  assert.doesNotMatch(candidate.prompt, /Gate 0\.2/);
  assert.match(detail.prompt, /explicitly preserve every frozen interface, runtime and acceptance constraint/);
  assert.match(detail.prompt, /arguments, environment dependencies, exact stdout, exit codes and test commands/);
  for (const call of [detail,review]) {
    assert(call.prompt.includes('ORIGINAL USER INTENT:\n' + intent));
    assert(call.prompt.includes('FROZEN TASK_SPEC:\n' + spec));
    assert(call.prompt.includes('USER_ALIGNMENT:\n' + alignment));
    assert.deepEqual(jsonLine(call.prompt,'FROZEN_TEST_COMMANDS'), tests);
    assert.match(call.prompt, /Only the Controller makes local commits in the isolated task worktree after implementation or remediation\. Remote git push is prohibited/);
  }
  assert.equal(state.stage, 'PREPARE');
  assert(!fs.existsSync(path.join(fixture.store.dir(fixture.id), 'worktree')));
  assert.equal(state.workPlan, revisedPlan);
  t.diagnostic('S6 offline: first review PASS → PREPARE, no revision dispatch');
});

test('Lite initial Planner QUESTION for a real ambiguity still waits for the user', async t => {
  const fixture = setup(t, {plannerQuestion:true});
  const result = await fixture.controller.run(fixture.id);
  const state = verifyLedger(fixture, ['planner']);
  assert.equal(result.stage, 'WAIT_HUMAN');
  assert.equal(result.status, 'WAITING_HUMAN');
  assert.equal(result.message, 'Planner requires clarification: Clarify whether the README instruction replaces the existing example.');
  assert.equal(state.aRound, 0);
  assert.equal(state.taskSpec, null);
  assert.equal(state.baseSha, null);
  assert.equal(result.worktree, null);
  checkSource(fixture);
});

test('Lite FAIL → full feedback → one revision and PASS → PREPARE → real isolated worktree', async t => {
  const fixture = setup(t);
  await assert.rejects(fixture.controller.run(fixture.id, {maxSteps:2}), /maxStep guard/);
  const state = verifyLedger(fixture, proposalPhases);
  const [, , review, revision, recheck] = planningCalls(fixture);
  assert(review.prompt.endsWith('PROPOSED WORK_PLAN:\n' + initialPlan));
  assert(recheck.prompt.endsWith('PROPOSED WORK_PLAN:\n' + revisedPlan));
  assert(!recheck.prompt.includes('REVISION_INPUT='));
  assert.deepEqual(jsonLine(revision.prompt,'REVISION_INPUT'),
    {plan:initialPlan,summary:firstFailure.summary,findings:firstFailure.findings});
  assert(!Object.hasOwn(revision.schema.properties, 'userAlignment'));
  assert.equal(state.stage, 'PREPARE');
  assert.equal(state.workPlan, revisedPlan);
  assert.equal(state.taskSpecSha, sha256(spec));
  assert.equal(state.alignmentSha, sha256(alignment));
  assert(!fs.existsSync(path.join(fixture.store.dir(fixture.id), 'worktree')));
  await assert.rejects(fixture.controller.run(fixture.id, {maxSteps:1}), /maxStep guard/);
  const prepared = fixture.store.get(fixture.id);
  assert.equal(prepared.stage, 'A_WORKER');
  assert.equal(prepared.baseSha, fixture.originalHead);
  assert(fs.existsSync(path.join(prepared.worktree, '.git')));
  assert.equal(fixture.calls.length, 5);
  checkSource(fixture);
  t.diagnostic('V3.2 offline: FAIL/PASS, 5 terminal fixture dispatches, actual isolated worktree');
});

test('Lite second FAIL keeps both reviews and blocks without creating a worktree or retrying again', async t => {
  const fixture = setup(t, {second:'FAIL'});
  const result = await fixture.controller.run(fixture.id);
  assert.equal(result.stage, 'BLOCKED');
  assert.equal(result.status, 'WAITING_HUMAN');
  assert.equal(result.worktree, null);
  assert.equal(result.baseSha, null);
  assert.equal(result.currentSha, null);
  assert.equal(result.aRound, 0);
  assert.match(result.message,/Independent Spec Reviewer rejected changed scope/);
  const state = verifyLedger(fixture, proposalPhases);
  assert.equal(state.blockedStage, 'PLAN_DETAIL');
  assert.equal(state.workPlan, null);
  assert(!fs.existsSync(path.join(fixture.store.dir(fixture.id), 'worktree')));
  const reviews = state.history.filter(h => [initialReview, revisedReview].includes(h.phase));
  assert.deepEqual(reviews.map(h => h.verdict), ['FAIL','FAIL']);
  const second = JSON.parse(fixture.store.readEvidenceByDigest(fixture.id,reviews[1].evidenceSha256).content);
  assert.equal(second.summary, 'The second review still found a material defect.');
  assert.equal((await fixture.controller.run(fixture.id)).stage, 'BLOCKED');
  assert.equal(fixture.calls.length, 5);
  checkSource(fixture);
  t.diagnostic('V3.2 offline: FAIL/FAIL, 5 terminal fixture dispatches, BLOCKED/WAITING_HUMAN, no worktree');
});

test('Lite root baseline stays pinned while Gate B smoke uses the committed checkout', async t => {
  const rootSpec = spec + '\nAcceptance: git rev-parse HEAD remains at the frozen baseline.';
  const fixture = setup(t, {first:'PASS', waitForRoleReply:(_role, reply, phase) => {
    const result = JSON.parse(reply.lastMessage);
    if (phase === 'planner') result.taskSpec = rootSpec;
    if (phase === initialDetail) result.taskSpec += '\nCheck source HEAD against the baseline and run smoke after the local worktree commit.';
    return {...reply, lastMessage:JSON.stringify(result)};
  }});
  assert.equal(fixture.git('rev-list', '--parents', '-n', '1', 'HEAD'), fixture.originalHead);
  await assert.rejects(fixture.controller.run(fixture.id, {maxSteps:2}), /maxStep guard/);
  const planned = verifyLedger(fixture, proposalPhases.slice(0,3));
  assert.equal(planned.taskSpec, rootSpec);
  assert.equal(planned.stage, 'PREPARE');
  assert.equal(planned.worktree ?? null, null);
  for (const {prompt,systemPrompt} of planningCalls(fixture)) {
    assert.match(prompt,/The source checkout stays at the baseline/);
    assert.match(prompt,/Only the Controller makes local commits in the isolated task worktree/);
    assert.match(prompt,/Gate B runs on a disposable checkout of the committed worktree SHA/);
    assert.match(prompt,/git diff --check HEAD\^ HEAD.*after the commit/);
    assert.match(prompt,/explicit checkout and timing requirements/);
    assert.match(prompt,/QUESTION only for a material requirement conflict, an infeasible constraint, or a missing prerequisite/);
    assert.match(prompt,/reasonable defaults for unspecified implementation details/);
    assert.match(systemPrompt,/缺失关键前提/);
  }
  const result = await fixture.controller.run(fixture.id);
  assert.equal(result.stage, 'CLOSED');
  const completed = fixture.store.get(fixture.id);
  const smoke = completed.lastB.tests.receipts.find(receipt => receipt.layer === 'smoke');
  assert.deepEqual(smoke.argv, ['git', 'diff', '--check', 'HEAD^', 'HEAD']);
  assert.equal(smoke.code, 0);
  assert.equal(completed.currentSha, fixture.git('-C',completed.worktree,'rev-parse','HEAD'));
  assert.equal(fixture.git('-C',completed.worktree,'rev-parse','HEAD^'), fixture.originalHead);
  checkSource(fixture);
});

test('Lite detailed Planner QUESTION keeps the original reply and limits the terminal summary', async t => {
  const blocker = 'Gate B cannot require worktree HEAD to stay at the root and also test the implementation commit.';
  const padding = '🧪'.repeat(160);
  const original = `  ${blocker}\n  ${padding}  `;
  const fixture = setup(t, {waitForRoleReply:(_role, reply, phase) => phase === initialDetail ?
    {...reply,lastMessage:JSON.stringify({verdict:'QUESTION',summary:original,findings:['QUESTION: Clarify the required worktree SHA.']})} : reply});
  const result = await fixture.controller.run(fixture.id);
  const state = verifyLedger(fixture, ['planner',initialDetail]);
  const preview = Array.from(`${blocker} ${padding}`).slice(0,159).join('') + '…';
  assert.equal(result.stage, 'WAIT_HUMAN');
  assert.equal(result.status, 'WAITING_HUMAN');
  assert.equal(result.worktree, null);
  assert.equal(state.blockedStage, 'PLAN_DETAIL');
  assert.equal(result.message, `Detailed plan needs clarification｜${preview}`);
  assert.equal(state.pendingHuman, result.message);
  const event = fixture.store.db.prepare("SELECT payload FROM events WHERE task_id=? AND type='AWAITING_CLARIFICATION'").get(fixture.id);
  assert.equal(JSON.parse(event.payload).message, result.message);
  const detailed = state.history.find(row => row.phase === initialDetail);
  const evidence = JSON.parse(fixture.store.readEvidenceByDigest(fixture.id,detailed.evidenceSha256).content);
  assert.equal(JSON.parse(evidence.raw).summary, original);
});

test('Lite QUESTION remains a human clarification and does not spend the revision', async t => {
  const fixture = setup(t, {first:'QUESTION'});
  const result = await fixture.controller.run(fixture.id);
  assert.equal(result.stage, 'WAIT_HUMAN');
  assert.equal(result.status, 'WAITING_HUMAN');
  assert.equal(result.worktree, null);
  assert.equal(result.message, 'Detailed plan needs scope clarification｜A frozen requirement is ambiguous.');
  const state = verifyLedger(fixture, proposalPhases.slice(0,3));
  assert.equal(state.pendingHuman, result.message);
  assert.equal(fixture.calls.length, 3);
});

test('Lite resumes after a terminal review before POST without resending the original model call', async t => {
  const fixture = setup(t);
  const {controller,store,runtime,id} = fixture;
  await controller.step(store.get(id));
  const auditRole = controller.auditRole.bind(controller);
  controller.auditRole = async (...args) => {
    if (args[2] === initialReview && args[3] === 'POST') throw Error('fixture interruption before POST');
    return auditRole(...args);
  };
  await assert.rejects(controller.step(store.get(id)), /fixture interruption before POST/);
  const before = store.get(id);
  assert.equal(before.stage, 'PLAN_DETAIL');
  assert.equal(before.status, 'READY');
  assert.deepEqual(planningCalls(fixture).map(call => call.phase), proposalPhases.slice(0,3));
  const [recorded] = before.history.filter(h => h.phase === initialReview);
  assert.equal(recorded.verdict, 'FAIL');
  assert.deepEqual(before.history.filter(h => h.role === 'pro_audit' && h.auditSessionId === recorded.auditSessionId)
    .map(h => h.auditBinding.checkpoint), ['PRE']);
  const resumed = new WorkflowController({store,runtime,p0:null});
  await assert.rejects(resumed.run(id, {maxSteps:1}), /maxStep guard/);
  assert.equal(verifyLedger(fixture, proposalPhases).stage, 'PREPARE');
  assert.equal(fixture.calls.length, 5);
});

test('Lite Worker can hand off with approved checks while later evidence is pending', async t => {
  // Reproduce the historical plan's mixed worktree checks and later-stage receipts.
  const legacyPlan = revisedPlan + '\nBefore handoff: git status --porcelain and node --version. Record the Controller C1-SHA and independent Gate B results.';
  const initialQuestion = 'Implementation and approved tests are ready, but the C1-SHA and Gate B results are missing.';
  const notes = 'INFO: Controller owns the C1 commit, auxiliary Git checks and independent Gate B evidence.';
  const fixture = setup(t, {first:'PASS', waitForRoleReply:(role,reply,phase)=>{
    if(phase===initialDetail)return {...reply,lastMessage:JSON.stringify({...pass,taskSpec:legacyPlan})};
    if(role!=='worker')return reply;
    const call=fixture.calls.at(-1);
    if(!call.prompt.includes('Worker PASS means this seat is ready for handoff')||
       !call.systemPrompt.includes('本席交付就绪'))return {...reply,lastMessage:JSON.stringify({
      verdict:'QUESTION',summary:initialQuestion,findings:['QUESTION: Missing later-stage receipts.']})};
    assert(call.prompt.includes('WORK PLAN:\n'+legacyPlan));
    assert.match(call.prompt,/Do not turn later-stage checks or disallowed auxiliary commands into Worker prerequisites/);
    const cwd=fixture.store.get(fixture.id).worktree;
    const git=(...args)=>fixture.git('-C',cwd,...args);
    const bash=call.options.permission.bash;
    assert.equal(bash['*'],'deny');
    assert.equal(bash['git status'],'allow');
    assert.equal(bash['git diff'],'allow');
    for(const command of ['git status --short','git status --porcelain','git remote -v','git diff --check',
      'git diff --check HEAD^ HEAD','node --version','git commit','git push'])assert(!Object.hasOwn(bash,command),command);
    assert.match(git('status'),/modified:\s+README\.md[\s\S]+canary-check\.mjs/);
    assert.match(git('diff'),/^\+Offline canary check\.$/m);
    // Match the Controller test subprocess without inheriting Node's test-worker marker.
    const keys=['SYSTEMROOT','WINDIR','COMSPEC','PATH','NODE_OPTIONS','TEMP','TMP'];
    const env=Object.fromEntries(keys.filter(key=>process.env[key]!==undefined).map(key=>[key,process.env[key]]));
    for(const argv of tests.commands){
      assert.equal(bash[argv.join(' ')],'allow');
      const ran=spawnSync(process.execPath,argv.slice(1),{cwd,env,encoding:'utf8',windowsHide:true,timeout:10000});
      assert.ifError(ran.error);
      assert.equal(ran.status,0);
      assert.equal(ran.stderr,'');
      if(argv[1]==='canary-check.mjs') assert.equal(ran.stdout,'PASEO_V3_CANARY_OK\n');
      else assert.match(ran.stdout,/tests 0/);
    }
    return {...reply,lastMessage:JSON.stringify({...pass,summary:'Worker handoff is ready.',findings:[notes]})};
  }});
  const result=await fixture.controller.run(fixture.id);
  assert.equal(result.stage,'CLOSED',result.message);
  const state=verifyLedger(fixture,proposalPhases.slice(0,3));
  assert.equal(state.workPlan,legacyPlan);
  for(const call of planningCalls(fixture)){
    assert.match(call.prompt,/Assign Worker checks and independent acceptance to their owning stages/);
  }
  assert(state.history.some(h=>h.role==='worker'&&h.verdict==='PASS'));
  assert(state.history.some(h=>h.role==='tester_gate_a'&&h.verdict==='PASS'));
  assert(state.history.some(h=>h.role==='tester_gate_b'&&h.verdict==='PASS'));
  assert(state.lastA.tests.pass&&state.lastB.tests.pass);
  const handoff=state.history.find(h=>h.role==='worker');
  const report=JSON.parse(fixture.store.readEvidenceByDigest(fixture.id,handoff.evidenceSha256).content);
  assert.deepEqual(report.findings,[notes]);
  checkSource(fixture);
});

test('Lite Worker FAIL from an approved command holds A before the Controller commits', async t => {
  const fixture=setup(t,{first:'PASS',waitForRoleReply:(role,reply)=>{
    if(role!=='worker')return reply;
    const cwd=fixture.store.get(fixture.id).worktree;
    fs.writeFileSync(path.join(cwd,'canary-check.mjs'),'process.exit(7);\n');
    const run=spawnSync(process.execPath,['canary-check.mjs'],{cwd,encoding:'utf8',windowsHide:true,timeout:10000});
    assert.ifError(run.error);
    assert.equal(run.status,7);
    return {...reply,lastMessage:JSON.stringify({verdict:'FAIL',summary:'Approved implementation check failed.',
      findings:['HIGH: node canary-check.mjs exited 7.']})};
  }});
  await assert.rejects(fixture.controller.run(fixture.id,{maxSteps:4}),/maxStep guard/);
  const state=verifyLedger(fixture,proposalPhases.slice(0,3));
  assert.equal(state.stage,'A_WORKER');
  assert.equal(state.currentSha,fixture.originalHead);
  assert.deepEqual(state.aFindings,['HIGH: node canary-check.mjs exited 7.']);
  assert.deepEqual(fixture.calls.slice(3).map(call=>call.phase),['A1-worker']);
  assert(!state.history.some(h=>h.role==='test_executor'));
  checkSource(fixture);
});

test('Lite offline business seats and deterministic audits close after revision and remediation', async t => {
  const fixture = setup(t, {remediation:true,notesForAllSeats:true});
  const result = await fixture.controller.run(fixture.id);
  assert.equal(result.stage,'CLOSED');
  assert.equal(result.status,'COMPLETED');
  assert.equal(result.p0,'SKIPPED');
  assert.equal(result.bRound,1);
  const state = verifyLedger(fixture, proposalPhases);
  assert.deepEqual([...new Set(fixture.calls.map(call => call.role))].sort(), LOCAL_ROLES.filter(role=>role!=='pro_audit').sort());
  assert.equal(fixture.calls.filter(call => call.role === 'arbitrator').length,2);
  assert.equal(fixture.calls.filter(call => call.role === 'tester_gate_b').length,2);
  assert(state.lastA.tests.receipts.every(receipt => receipt.code === 0));
  assert.equal(state.lastB.tests.receipts.length,5);
  assert(state.lastB.tests.receipts.every(receipt => receipt.code === 0));
  const worker = fixture.calls.find(call => call.role === 'worker');
  assert.deepEqual(jsonLine(worker.systemPrompt, 'FROZEN WORKER COMMANDS'), tests.commands);
  assert.match(worker.systemPrompt, /提交由 Controller 完成/);
  assert.match(worker.systemPrompt, /本席交付就绪/);
  assert.match(worker.systemPrompt, /INFO:/);
  const bash = worker.options.permission.bash;
  assert.equal(bash['*'], 'deny');
  for (const argv of [...tests.commands,['git','rev-parse','HEAD']]) assert.equal(bash[argv.join(' ')], 'allow');
  for (const command of ['git push','git rev-parse HEAD^','node canary-check.mjs --probe other','node -e']) {
    assert.equal(Object.hasOwn(bash, command), false);
  }
  for (const [gate, receipts] of [['A',state.lastA.tests.receipts],['B',state.lastB.tests.receipts]]) {
    const checks = receipts.filter(receipt => receipt.argv[1] === 'canary-check.mjs');
    assert.deepEqual(checks.map(receipt => receipt.argv), canaryCommands);
    for (const receipt of checks) {
      const log = JSON.parse(fixture.store.readEvidenceByDigest(fixture.id,receipt.logSha256).content);
      assert.equal(log.code,0);
      assert.equal(log.stdout,'PASEO_V3_CANARY_OK\n');
      assert.equal(log.stderr,'');
    }
    t.diagnostic(`S8 offline Gate ${gate}: two real Node calls, exact LF stdout, empty stderr, and exit 0`);
  }
  const byPhase = phase => fixture.calls.find(call => call.phase===phase);
  const stages = ['A1-review-spec_reviewer','A1-review-quality_reviewer','A1-test','B1-worker','B1-test'];
  for(const phase of stages){
    const call=byPhase(phase);
    const local=jsonLine(call.prompt,'LOCAL_STAGE_EVIDENCE');
    assert.equal(local.commit.baseSha,fixture.originalHead);
    assert.equal(local.commit.currentSha,call.commit);
    assert.match(local.commit.patch,/canary-check\.mjs/);
    assert.equal(local.commit.patchComplete,true);
    assert.equal(local.taskSpecSha256,state.taskSpecSha);
    assert.deepEqual(local.seat,{role:call.role,harness:state.frozen.roles[call.role].harness,
      requestedModel:state.frozen.roles[call.role].model,soulSha256:state.frozen.souls[call.role].sha256,observedModel:null});
    assert.deepEqual(local.frozenTests,tests);
    assert.match(call.systemPrompt,/证据、结论和引用直接写在回复里/);
    assert.match(call.systemPrompt,/本席/);
    assert.match(call.systemPrompt,/INFO:/);
    assert.match(call.prompt,/Use INFO: for out-of-seat verification or later-stage evidence/);
    assert.equal(local.p0,'SKIPPED');
  }
  for(const phase of stages.slice(0,2)){
    const local=jsonLine(byPhase(phase).prompt,'LOCAL_STAGE_EVIDENCE');
    assert.deepEqual(local.commit.parents,[fixture.originalHead]);
    assert.deepEqual(local.gateA,{status:'NOT_RUN'});
    assert(!Object.hasOwn(local,'peerReview'));
  }
  assert.equal(byPhase('A1-review-spec_reviewer').options.permission.bash,'deny');
  assert.equal(byPhase('A1-review-quality_reviewer').options.sandbox_mode,'read-only');
  const localA=jsonLine(byPhase('A1-test').prompt,'LOCAL_STAGE_EVIDENCE');
  assert.equal(localA.gateA.commit,state.lastA.commit);
  assert.equal(localA.gateA.phase,'A1-test');
  assert.deepEqual(localA.gateA.addedTests,[]);
  assert.equal(state.lastA.tests.executionPhase,'A1-test-with-cases');
  assert.equal(state.lastA.tests.addedTests.length,1);
  const remed=byPhase('B1-worker');
  assert.deepEqual(jsonLine(remed.prompt,'CONFIRMED_ISSUES'),['HIGH: Document the exact execution command.']);
  assert.equal(remed.options.permission.bash['git rev-parse HEAD'],'allow');
  assert.deepEqual(jsonLine(remed.systemPrompt,'FROZEN WORKER COMMANDS'),tests.commands);
  const localB=jsonLine(byPhase('B1-test').prompt,'LOCAL_STAGE_EVIDENCE');
  assert.equal(localB.gateB.commit,state.currentSha);
  assert.deepEqual(localB.gateB.addedTests,state.lastA.tests.addedTests);
  const closing=byPhase('B1-arbitrator');
  assert.match(remed.prompt,/Worker PASS means this seat is ready for handoff/);
  assert.match(closing.prompt,/Use INFO: for out-of-seat verification or later-stage evidence/);
  assert.match(closing.systemPrompt,/本席/);
  assert.match(closing.systemPrompt,/INFO:/);
  const docket=JSON.parse(closing.prompt.split('COMPLETE TECHNICAL EVIDENCE DOCKET (JSON):\n').at(-1));
  assert.equal(docket.finalCommit,state.currentSha);
  assert.equal(docket.testedCommit,state.currentSha);
  assert.equal(docket.localEvidence.gateA.commit,state.lastA.commit);
  assert.notEqual(docket.localEvidence.gateA.commit,state.currentSha);
  assert.deepEqual(docket.localEvidence.gateB,localB.gateB);
  assert.equal(docket.localEvidence.gateB.receipts.find(r=>r.argv[1]==='canary-check.mjs').stdout.text,'PASEO_V3_CANARY_OK\n');
  assert.deepEqual(docket.signedP0Originals,[]);
  assert.equal(closing.schema.properties.disputeResolution,undefined);
  assert.equal(fixture.calls.length,16);
  const observed=new Set();
  const auditCheckpoints=new Set();
  for(const entry of state.history.filter(row=>row.verdict==='PASS'||row.verdict==='APPROVE_WITH_COMMENTS')){
    const record=JSON.parse(fixture.store.readEvidenceByDigest(fixture.id,entry.evidenceSha256).content);
    if(entry.role==='pro_audit')assert.equal(record.evidenceSource,'V3_DETERMINISTIC_AUDIT');
    else assert(record.findings.includes('VERIFIED: Bound to checked local evidence.'));
    observed.add(entry.role);
    if(entry.role==='pro_audit')auditCheckpoints.add(entry.auditBinding.checkpoint);
  }
  assert.deepEqual(observed,new Set(LOCAL_ROLES));
  assert.deepEqual(auditCheckpoints,new Set(['PRE','POST']));
  checkSource(fixture);
  t.diagnostic('V3.2 offline: CLOSED, eight business seats, 16 terminal fixture dispatches, zero real model dispatches');
});

for(const [role,phase,checkpoint,raw,reason] of [
  ['planner','planner','PLANNER',JSON.stringify({...pass,taskSpec:null,userAlignment:alignment}),/TASK_SPEC absent/],
  ['quality_reviewer','A1-review-quality_reviewer','A_REVIEW',JSON.stringify({...pass,findings:['HIGH: Wrong commit.']}),
    /inconsistent PASS\/findings severity/],
  ['tester_gate_b','B0-test','B_TEST',JSON.stringify({...pass,verdict:'GATE_B_PASS',
    findings:['MEDIUM: Required unit tests did not run.']})+'\n',/inconsistent PASS\/findings severity/],
  ['arbitrator','B0-arbitrator','ARBITRATOR','[missing verdict envelope]\r\n',/ambiguous or missing final JSON verdict/],
]){
  test(`Lite received invalid ${role}/${phase} reply is preserved and stops with a terminal dispatch`, async t => {
    const fixture=setup(t,{first:'PASS',waitForRoleReply:(actual,reply,actualPhase)=>
      actual===role&&actualPhase===phase?{...reply,lastMessage:raw}:reply});
    const {id,store,controller,calls}=fixture;
    await assert.rejects(controller.run(id),reason);
    const state=controller.inspect(id);
    assert.equal(state.stage,'BLOCKED');
    assert.equal(state.blockedStage,checkpoint);
    assert.equal(state.inflight,null);
    assert(state.dispatches.every(row=>row.state==='TERMINAL'));
    const attempts=state.dispatches.filter(row=>row.phase===phase);
    assert.equal(attempts.length,2);
    const dispatch=attempts.find(row=>state.pendingHuman.includes(row.id));
    const name=`invalid-reply-${dispatch.id}.json`;
    const artifact=store.readEvidenceByDigest(id,store.evidenceDigest(id,name));
    const rejected=JSON.parse(artifact.content);
    assert.deepEqual({role:rejected.role,phase:rejected.phase,agentId:rejected.agentId,
      dispatchId:rejected.dispatchId,raw:rejected.raw},
    {role,phase,agentId:dispatch.agent_id,dispatchId:dispatch.id,raw});
    assert.match(rejected.parseError,reason);
    assert(state.pendingHuman.includes(name));
    const history=store.get(id).history;
    assert(history.some(item=>item.agentId===dispatch.agent_id&&item.verdict==='INVALID_REPLY'));
    if(checkpoint==='A_REVIEW')assert(history.some(item=>item.role==='spec_reviewer'&&item.phase==='A1-review'));
    const count=calls.length;
    assert.equal((await controller.run(id)).stage,'BLOCKED');
    assert.equal(calls.length,count);
    checkSource(fixture);
  });
}

test('Lite final role without a received terminal reply still requires reconciliation', async t => {
  const {id,store,controller}=setup(t,{first:'PASS',waitForRoleReply:(role,reply)=>{
    if(role==='tester_gate_b')throw new Error('Fixture transport disconnected');
    return reply;
  }});
  await assert.rejects(controller.run(id),/Fixture transport disconnected/);
  const state=controller.inspect(id);
  assert.equal(state.stage,'NEEDS_RECONCILIATION');
  assert.equal(state.dispatches.find(row=>row.phase==='B0-test').state,'ACKNOWLEDGED');
  assert(!fs.readdirSync(path.join(store.dir(id),'evidence')).some(name=>name.startsWith('invalid-reply-')));
});

test('Lite local reviewer QUESTION pauses and a real FAIL returns to Worker', async t => {
  for(const verdict of ['QUESTION','FAIL']) await t.test(verdict,async t=>{
    const fixture=setup(t,{first:'PASS',reviewerVerdict:verdict,wrongOutput:verdict==='FAIL'});
    if(verdict==='QUESTION'){
      const result=await fixture.controller.run(fixture.id);
      assert.equal(result.stage,'WAIT_HUMAN');
      assert.equal(result.status,'WAITING_HUMAN');
    }else await assert.rejects(fixture.controller.run(fixture.id,{maxSteps:5}),/maxStep guard/);
    const state=fixture.store.get(fixture.id);
    assert.equal(state.stage,verdict==='FAIL'?'A_WORKER':'WAIT_HUMAN');
    if(verdict==='FAIL')assert.deepEqual(state.aFindings,['HIGH: canary-check.mjs emits an unapproved marker.']);
    assert(!state.history.some(h=>h.role==='test_executor'));
    assert.deepEqual(state.history.filter(h=>h.phase==='A1-review').map(h=>h.verdict),[verdict,'PASS']);
    checkSource(fixture);
  });
});

test('Lite Tester A can fail exact stdout even when every command exits zero', async t => {
  const fixture=setup(t,{first:'PASS',wrongOutput:true});
  await assert.rejects(fixture.controller.run(fixture.id,{maxSteps:6}),/maxStep guard/);
  const state=fixture.store.get(fixture.id);
  assert.equal(state.stage,'A_WORKER');
  assert.equal(state.lastA,null);
  assert.deepEqual(state.aFindings,['HIGH: Incorrect stdout.']);
  assert(state.history.some(h=>h.role==='test_executor'&&h.phase==='A1-test'&&h.pass));
  assert(state.history.some(h=>h.role==='tester_gate_a'&&h.verdict==='FAIL'));
  checkSource(fixture);
});

test('Lite Worker QUESTION reaches WAIT_HUMAN after a bound deterministic POST', async t => {
  const fixture = setup(t, {first:'PASS', workerQuestion:true});
  const result = await fixture.controller.run(fixture.id);
  assert.equal(result.stage,'WAIT_HUMAN');
  assert.match(result.message,/Worker requests clarification/);
  const state = verifyLedger(fixture, proposalPhases.slice(0,3));
  const worker = state.history.find(h=>h.role==='worker');
  const post = state.history.find(h=>h.phase==='audit-POST-worker-A1-worker');
  const raw=JSON.parse(fixture.store.readEvidenceByDigest(fixture.id,post.evidenceSha256).content);
  assert.equal(raw.localEvidence.target.verdict,'QUESTION');
  assert.equal(raw.localEvidence.target.agentId,worker.agentId);
  assert.equal(raw.localEvidence.targetEvidenceSha256,worker.evidenceSha256);
  assert.equal(post.verdict,'PASS');
  assert.equal(fixture.calls.filter(c=>c.role==='worker').length,1);
  checkSource(fixture);
});

test('Lite deterministic POST blocks a forged Agent binding', async t => {
  const fixture=setup(t,{first:'PASS',workerQuestion:true});
  const {controller,store,id}=fixture;
  const audit=controller.auditRole.bind(controller);
  controller.auditRole=async (...args)=>{
    if(args[1]==='worker'&&args[3]==='POST')args[5]={...args[5],agentId:'forged-fixture-agent'};
    return audit(...args);
  };
  await assert.rejects(controller.run(id),/no matching approved PRE|matching terminal local dispatch/);
  assert.equal(controller.inspect(id).stage,'BLOCKED');
  const failure=store.get(id).history.findLast(h=>h.role==='pro_audit'&&h.verdict==='FAIL');
  assert.equal(failure.auditBinding.targetRole,'worker');
  checkSource(fixture);
});

test('Lite blocks an out-of-matrix runtime model before creating an Agent', async t => {
  const fixture=setup(t,{first:'PASS'});
  const {controller,runtime,id,calls}=fixture;
  const execute=runtime.execute.bind(runtime);
  runtime.execute=async args=>{
    if(args.role==='worker'){
      const task=structuredClone(args.task);
      task.frozen.roles.worker.model='opencode/router/group/unapproved-fixture';
      args={...args,task};
    }
    return execute(args);
  };
  await assert.rejects(controller.run(id),/differs from the audited role, model or permission/);
  assert.equal(controller.inspect(id).stage,'BLOCKED');
  assert.equal(calls.filter(c=>c.role==='worker').length,0);
  checkSource(fixture);
});

test('Lite rejects modified registered approval bytes before model dispatch', async t => {
  const fixture=setup(t,{first:'PASS'});
  const {controller,store,id,calls}=fixture;
  fs.appendFileSync(path.join(store.dir(id),'evidence','v3-qq-confirmation.json'),' ');
  await assert.rejects(controller.run(id),/evidence artifact hash mismatch/);
  assert.equal(calls.length,0);
});
