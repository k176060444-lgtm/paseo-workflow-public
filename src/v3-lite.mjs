import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { LOCAL_ROLES, assert, checkedId } from './policy.mjs';

export const V3_ROOT = fileURLToPath(new URL('../', import.meta.url));
export const requestIdPattern = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const modelPattern = /^(?:opencode\/router|codex)\/group\/[A-Za-z0-9][A-Za-z0-9_.-]{0,96}$/;
const prohibited = /antigravity/i;

export function inside(root, candidate) {
  const rel = path.relative(root, candidate);
  return rel === '' || (!path.isAbsolute(rel) && rel !== '..' && !rel.startsWith('..' + path.sep));
}

export function samePath(left, right) {
  return path.relative(path.resolve(left), path.resolve(right)) === '';
}

export function assertOwnedPath(candidate, subdir) {
  assert(typeof candidate === 'string' && path.isAbsolute(candidate), 'V3 requires an explicit absolute path');
  const root = path.join(V3_ROOT, subdir);
  assert(inside(root, candidate), `V3 path outside ${subdir}`);
  const resolvedRoot = fs.realpathSync(root);
  assert(samePath(resolvedRoot, root), `V3 ${subdir} is redirected`);
  const present = fs.existsSync(candidate) ? candidate : path.dirname(candidate);
  assert(inside(resolvedRoot, fs.realpathSync(present)), `V3 ${subdir} resolved outside its root`);
  return path.resolve(candidate);
}

export function readJson(file, maxBytes = 1048576) {
  const info = fs.lstatSync(file);
  assert(info.isFile() && !info.isSymbolicLink() && info.size <= maxBytes, 'invalid JSON input file');
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

export function validateModels(models) {
  assert(models && typeof models === 'object' && !Array.isArray(models) &&
    Object.keys(models).length === LOCAL_ROLES.length, 'V3 requires exactly nine local role models');
  for (const role of LOCAL_ROLES) {
    const model = models[role];
    assert(typeof model === 'string' && modelPattern.test(model) && !prohibited.test(model),
      `invalid or prohibited V3 model for ${role}`);
  }
  return models;
}

export function validateRequest(request) {
  assert(request?.schema === 1 && requestIdPattern.test(request.requestId ?? ''), 'invalid V3 request id or schema');
  checkedId(request.taskId);
  assert(typeof request.repo === 'string' && path.isAbsolute(request.repo), 'V3 repo must be an absolute path');
  assert(typeof request.intent === 'string' && request.intent.trim().length > 10 && request.intent.length <= 50000,
    'V3 intent must be 11–50000 characters');
  validateModels(request.models);
  const approval = request.approval;
  const nonempty = value => typeof value === 'string' && value.length > 0 && value.length <= 512;
  assert(approval?.platform === 'qqbot' && approval.chatType === 'dm' &&
    ['userId', 'chatId', 'sessionKey', 'messageId'].every(key => nonempty(approval[key])) &&
    approval.chatId === approval.userId &&
    approval.text === `确认 V3 ${request.requestId}` &&
    typeof approval.confirmedAt === 'string' && Number.isFinite(Date.parse(approval.confirmedAt)),
    'missing or invalid QQ confirmation for this V3 request');
  return request;
}

export function bindConfirmation(request, task) {
  validateRequest(request);
  assert(request.requestId === task.id && samePath(request.repo, task.frozen.project.repo) &&
    request.intent === task.frozen.intent &&
    LOCAL_ROLES.every(role => request.models[role] === task.frozen.roles[role].model),
    'QQ confirmation does not bind this frozen task');
}

export function checkRoutes(routing, models, {lite=false,deterministicAudit=false}={}) {
  validateModels(models);
  assert(Array.isArray(routing?.groups), 'Router routing group table missing');
  const counts = {};
  const assigned=Object.entries(models).filter(([role])=>!(lite||deterministicAudit)||role!=='pro_audit');
  for (const model of new Set(assigned.map(([,value])=>value))) {
    const id = model.split('/').at(-1);
    const rows = routing.groups.filter(row => row.id === id || row.id === `group/${id}`);
    assert(rows.length === 1, `Router route missing or ambiguous for group/${id}`);
    const group = rows[0];
    assert(group.off !== true && Array.isArray(group.members) && group.members.length > 0,
      `Router route disabled or empty for group/${id}`);
    const members = group.members;
    assert(members.every(member => typeof member === 'string' &&
      member.includes('/') && !prohibited.test(member)), `V3 route contains a prohibited or invalid member for group/${id}`);
    for (const member of members) {
      const provider = routing.providers?.find(entry => entry.id === member.split('/')[0]);
      assert(![provider?.id, provider?.agent, provider?.type, provider?.preset].some(value =>
        typeof value === 'string' && prohibited.test(value)), `V3 route has a prohibited provider for group/${id}`);
      assert(!member.startsWith('group/'), `nested Router group is not part of the V3 route contract for group/${id}`);
    }
    const excluded = new Set(Array.isArray(group.off) ? group.off : []);
    counts[id] = members.filter(member => !excluded.has(member)).length;
    assert(counts[id] > 0, `no enabled Router member for group/${id}`);
  }
  return counts;
}
