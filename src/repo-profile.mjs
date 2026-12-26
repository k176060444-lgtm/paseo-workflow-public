import assert from 'node:assert/strict';
import path from 'node:path';
import {credentialRules} from './credential-guard.mjs';

const RECORD = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const REPO_ID = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/u;
const SCOPE_KEYS = ['allowedPaths', 'maxChangedFiles', 'allowProtectedFiles'];
const GATE_OPTIONS = ['autoApproveGate01', 'autoCloseLocalDelivery'];
const GATE_HOLDS = ['PATHS_OUTSIDE_PROFILE', 'FILE_LIMIT_EXCEEDED', 'PROTECTED_FILES_DENIED'];
const LAYERS = ['smoke', 'canary', 'regression'];
const samePath = (a,b) => path.relative(a,b) === '';
const absolutePath = value => typeof value === 'string' && path.isAbsolute(value) && !value.includes('\0');
const argvLists = commands => Array.isArray(commands) && commands.length > 0 && commands.every(argv =>
  Array.isArray(argv) && argv.length >= 2 && argv.every(arg => typeof arg === 'string' && arg.length > 0 && !arg.includes('\0')));

function baseBranches(value) {
  assert(Array.isArray(value) && value.length > 0 && value.every(branch =>
    typeof branch === 'string' && branch.length > 0 && !branch.startsWith('refs/') && !/[\s\x00-\x1f\x7f]/u.test(branch)),
  'allowedBaseBranches must list local branch names');
  assert(new Set(value).size === value.length, 'duplicate allowed base branch');
  return value;
}

export function pathRules(value, name, {empty = false, root = false} = {}) {
  assert(Array.isArray(value) && (empty || value.length > 0), `${name} must be an array of repository-relative paths`);
  return value.map(item => {
    assert(typeof item === 'string', `${name} contains a non-string path`);
    if (root && item === '.') return item;
    const rule = item.endsWith('/**') ? item.slice(0, -2) : item;
    const parts = rule.replace(/\/$/u, '').split('/');
    assert(!/[\\:*?"<>|\p{Cc}\p{Cf}]/u.test(rule) && parts.every(part =>
      part && part !== '.' && part !== '..' && part.toLowerCase() !== '.git' && part.trim() === part && !part.endsWith('.')),
    `${name} contains an unsafe relative path: ${JSON.stringify(item)}`);
    return rule;
  });
}

export function matchesPathRule(file, rule) {
  if (process.platform === 'win32') {
    file = file.toLowerCase();
    rule = rule.toLowerCase();
  }
  return rule === '.' || (rule.endsWith('/') ? file.startsWith(rule) : file === rule);
}

function baselinePatterns(value) {
  if (value === undefined) return {};
  assert(Array.isArray(value) && value.length > 0 && value.every(rule =>
    typeof rule === 'string' && !/[\\:"<>|\[\]{}\p{Cc}\p{Cf}]/u.test(rule) &&
    rule.split('/').every(part => part && part !== '.' && part !== '..' &&
      part.toLowerCase() !== '.git' && part.trim() === part)),
  'baselineTestPatterns must list repository-relative glob patterns');
  return {baselineTestPatterns:[...new Set(value)]};
}

function repoFeatures(profile) {
  const features = baselinePatterns(profile.baselineTestPatterns);
  for (const key of ['allowLfs', 'allowSubmodules']) {
    assert(profile[key] === undefined || typeof profile[key] === 'boolean', `${key} must be boolean`);
    if (profile[key] === true) features[key] = true;
  }
  return features;
}

export function assertP0Outbound(profile) {
  assert(profile?.p0?.outboundPolicy !== 'block',
    'Gate 0.1: outboundPolicy=block conflicts with required P0 blind review');
}

function changeLimit(value) {
  assert(Number.isSafeInteger(value) && value > 0, 'maxChangedFiles must be a positive safe integer');
  return value;
}

export const FULL_HISTORY_BUNDLE_BYTES = 512 * 1024;
export const SNAPSHOT_BUNDLE_BYTES = 10 * 1024 * 1024;
export const MAX_BUNDLE_BYTES = 64 * 1024 * 1024;

export function p0Transfer(value = {}) {
  assert(RECORD(value) && Object.keys(value).every(key =>
    ['transportMode','maxBundleBytes','excludePaths','outboundPolicy'].includes(key)), 'invalid repository p0 transfer policy');
  const {transportMode='full_history',outboundPolicy='allow',excludePaths=[]}=value;
  assert(['full_history','snapshot_delta'].includes(transportMode), 'invalid P0 transportMode');
  assert(['allow','block'].includes(outboundPolicy), 'invalid P0 outboundPolicy');
  const {maxBundleBytes=transportMode==='snapshot_delta'?SNAPSHOT_BUNDLE_BYTES:FULL_HISTORY_BUNDLE_BYTES}=value;
  assert(Number.isSafeInteger(maxBundleBytes)&&maxBundleBytes>0&&maxBundleBytes<=MAX_BUNDLE_BYTES,
    'maxBundleBytes must be a positive integer up to 64 MiB');
  assert(Array.isArray(excludePaths)&&(transportMode==='snapshot_delta'||excludePaths.length===0),
    'P0 excludePaths requires snapshot_delta');
  for(const rule of excludePaths){
    assert(typeof rule==='string'&&!/[\\:"<>|\[\]{}\p{Cc}\p{Cf}]/u.test(rule)&&!credentialRules(rule).length&&
      rule.replace(/\/$/u,'').split('/').every(part=>part&&part!=='.'&&part!=='..'&&
        part.toLowerCase()!=='.git'&&part.trim()===part&&(!part.includes('**')||part==='**')), 'invalid P0 exclusion path or glob');
  }
  return {transportMode,maxBundleBytes,excludePaths:[...new Set(excludePaths)].sort(),outboundPolicy};
}

export function reviewLimits(value = {}) {
  assert(RECORD(value)&&Object.keys(value).every(key=>['maxPatchChars','maxFileListChars'].includes(key)),
    'invalid repository review limits');
  const {maxPatchChars=48_000,maxFileListChars=24_000}=value;
  assert([maxPatchChars,maxFileListChars].every(n=>Number.isSafeInteger(n)&&n>0),
    'repository review limits must be positive integers');
  return {maxPatchChars,maxFileListChars};
}

function localDelivery(value = {}) {
  assert(RECORD(value) && Object.keys(value).every(key => key === 'mode') &&
    (value.mode === undefined || value.mode === 'local'), 'repository delivery mode must be local');
  return {mode:'local'};
}

function gateOptions(value) {
  for (const key of GATE_OPTIONS)
    assert(value[key] === undefined || typeof value[key] === 'boolean', `${key} must be boolean`);
  return Object.fromEntries(GATE_OPTIONS.filter(key => value[key] === true).map(key => [key, true]));
}

function newProfiles(bridge) {
  assert(Array.isArray(bridge.repos) && bridge.repos.length > 0, 'repos must be a nonempty array of profiles');
  const profiles = [];
  for (const entry of bridge.repos) {
    assert(RECORD(entry) && typeof entry.repoId === 'string' && REPO_ID.test(entry.repoId) &&
      absolutePath(entry.path), 'repository profile requires a repoId and absolute path');
    assert(!profiles.some(row => row.repoId === entry.repoId || samePath(row.path, entry.path)),
      'repository profiles must have unique repo IDs and paths');
    assert(argvLists(entry.gateACommands), 'gateACommands must contain approved argv arrays');
    assert(RECORD(entry.gateBCommands) && Object.keys(entry.gateBCommands).length === LAYERS.length &&
      LAYERS.every(layer => argvLists(entry.gateBCommands[layer])),
    'gateBCommands requires smoke, canary and regression argv arrays');
    assert(entry.allowProtectedFilesOverride === undefined || typeof entry.allowProtectedFilesOverride === 'boolean',
      'allowProtectedFilesOverride must be boolean');
    const transfer = p0Transfer(entry.p0);
    const review = entry.review===undefined?{}:{review:reviewLimits(entry.review)};
    profiles.push({repoId:entry.repoId, path:path.resolve(entry.path),
      allowedBaseBranches:baseBranches(entry.allowedBaseBranches),
      tests:{commands:entry.gateACommands, gateB:entry.gateBCommands},
      defaultAllowedPaths:pathRules(entry.defaultAllowedPaths === undefined ? ['.'] : entry.defaultAllowedPaths, 'defaultAllowedPaths', {root:true}),
      protectedFiles:pathRules(entry.protectedFiles === undefined ? [] : entry.protectedFiles, 'protectedFiles', {empty:true}),
      maxChangedFiles:changeLimit(entry.maxChangedFiles === undefined ? 20 : entry.maxChangedFiles),
      allowProtectedFilesOverride:entry.allowProtectedFilesOverride === true,
      delivery:localDelivery(entry.delivery), p0:entry.p0&&Object.keys(entry.p0).length?transfer:{},
      ...review, ...repoFeatures(entry), ...gateOptions(entry)});
  }
  return profiles;
}

function legacyTests(repo, bridge) {
  const byRepo = bridge.repoAcceptanceCommands ?? {};
  assert(RECORD(byRepo), 'invalid per-repository acceptance commands');
  const entries = Object.entries(byRepo);
  assert(entries.every(([key]) => absolutePath(key) && bridge.allowedRepos.some(allowed => samePath(allowed,key))),
    'acceptance commands require an allowlisted repository path');
  const matches = entries.filter(([key]) => samePath(key,repo));
  assert(matches.length <= 1, 'ambiguous per-repository acceptance commands');
  if (!matches.length) return bridge.tests;
  const [,commands] = matches[0];
  assert(argvLists(commands), 'per-repository acceptance commands must be nonempty argv arrays');
  return {commands:[...bridge.tests.commands,...commands],
    gateB:{...bridge.tests.gateB,canary:[...bridge.tests.gateB.canary,...commands]}};
}

function effectiveScope(profile, requirement) {
  const {defaultAllowedPaths, protectedFiles, maxChangedFiles} = profile;
  const requested = requirement.allowedPaths === undefined ? defaultAllowedPaths :
    pathRules(requirement.allowedPaths, 'allowedPaths', {root:true,empty:true});
  const limit = requirement.maxChangedFiles === undefined ? maxChangedFiles : changeLimit(requirement.maxChangedFiles);
  const allowProtectedFiles = requirement.allowProtectedFiles === undefined ? false : requirement.allowProtectedFiles;
  assert(typeof allowProtectedFiles === 'boolean', 'allowProtectedFiles must be boolean');
  const withinFence = requested.every(rule => defaultAllowedPaths.some(allowed => matchesPathRule(rule, allowed)));
  const withinLimit = limit <= maxChangedFiles;
  const protectionPermitted = !allowProtectedFiles || profile.allowProtectedFilesOverride === true;
  if (!profile.autoApproveGate01) {
    assert(withinFence, 'Gate 0.1: requested allowedPaths exceeds the repository Profile');
    assert(withinLimit, 'Gate 0.1: requested maxChangedFiles exceeds the repository Profile');
    assert(protectionPermitted, 'Gate 0.1: allowProtectedFiles requires Profile allowProtectedFilesOverride');
  }
  const holds = GATE_HOLDS.filter((_, index) => ![withinFence, withinLimit, protectionPermitted][index]);
  return {scope:{allowedPaths:withinFence ? requested : defaultAllowedPaths,
    maxChangedFiles:Math.min(limit, maxChangedFiles), protectedFiles,
    allowProtectedFiles:allowProtectedFiles && protectionPermitted}, ...(holds.length ? {gate01Hold:holds} : {})};
}

export function selectRepository(requirement, bridge) {
  assert(RECORD(requirement) && Object.hasOwn(requirement,'taskId') && Object.hasOwn(requirement,'intent') &&
    Object.hasOwn(requirement,'repo') !== Object.hasOwn(requirement,'repoId') &&
    Object.keys(requirement).every(key => ['taskId','intent','repo','repoId',...SCOPE_KEYS].includes(key)),
  'invalid requirement document');
  const requested = Object.hasOwn(requirement,'repo') ? requirement.repo : requirement.repoId;
  const byPath = Object.hasOwn(requirement,'repo') && absolutePath(requested);
  assert(byPath || typeof requested === 'string' && REPO_ID.test(requested), 'invalid repository path or repoId');
  if (bridge.repos !== undefined) {
    const profile = newProfiles(bridge).find(row => byPath ? samePath(row.path,requested) : row.repoId === requested);
    assert(profile, 'requirement repository outside the approved inventory');
    const {tests, defaultAllowedPaths, protectedFiles, maxChangedFiles, allowProtectedFilesOverride, ...repository} = profile;
    return {repo:profile.path, tests, profile:{...repository, ...effectiveScope(profile,requirement)}};
  }
  assert(byPath && Array.isArray(bridge.allowedRepos) && bridge.allowedRepos.some(repo =>
    absolutePath(repo) && samePath(repo,requested)), 'requirement repository outside the approved inventory');
  const profile = {defaultAllowedPaths:['.'], protectedFiles:[], maxChangedFiles:20};
  return {repo:path.resolve(requested), tests:legacyTests(requested,bridge), profile:{repoId:null,
    path:path.resolve(requested), allowedBaseBranches:null, ...effectiveScope(profile,requirement),
    delivery:localDelivery(), p0:{}}};
}

export function freezeRepository(profile, project, intake) {
  assert(RECORD(profile) && absolutePath(profile.path) && samePath(profile.path,project.repo) &&
    /^[a-f0-9]{40}$/u.test(project.baseRef) && project.baseRef === intake?.baseSha,
  'repository profile must bind the frozen repository and baseline');
  const {repoId, baseBranch, allowedBaseBranches, scope, p0} = profile;
  if (repoId === null) {
    assert(allowedBaseBranches === null && (baseBranch === null || typeof baseBranch === 'string'),
      'invalid legacy repository profile');
  } else {
    assert(typeof repoId === 'string' && REPO_ID.test(repoId) && baseBranches(allowedBaseBranches).includes(baseBranch),
      'base branch is outside the approved repository profile');
  }
  assert(RECORD(scope) && typeof scope.allowProtectedFiles === 'boolean' && RECORD(p0), 'invalid frozen repository profile');
  const transfer=p0Transfer(p0);
  const review=profile.review===undefined?{}:{review:reviewLimits(profile.review)};
  const gates=gateOptions(profile), hold=profile.gate01Hold;
  assert(repoId!==null || Object.keys(gates).length===0, 'automatic gates require a named repository profile');
  assert(hold===undefined || (gates.autoApproveGate01 && Array.isArray(hold) && hold.length>0 &&
    new Set(hold).size===hold.length && hold.every(reason=>GATE_HOLDS.includes(reason))), 'invalid Gate 0.1 hold');
  return {repoId, path:project.repo, baseBranch, allowedBaseBranches, scope:{
    allowedPaths:pathRules(scope.allowedPaths,'allowedPaths',{root:true,empty:true}),
    protectedFiles:pathRules(scope.protectedFiles,'protectedFiles',{empty:true}),
    maxChangedFiles:changeLimit(scope.maxChangedFiles), allowProtectedFiles:scope.allowProtectedFiles,
  }, delivery:localDelivery(profile.delivery), p0:Object.keys(p0).length?transfer:{}, ...review, ...repoFeatures(profile),
    ...gates, ...(hold ? {gate01Hold:hold} : {})};
}
