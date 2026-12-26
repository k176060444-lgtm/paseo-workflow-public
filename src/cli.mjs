#!/usr/bin/env node
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
import {freezeConfig} from './policy.mjs';
const root=fileURLToPath(new URL('../',import.meta.url));
const [cmd='help',...rest]=process.argv.slice(2);
const usage='Usage: node src/cli.mjs <help|inspect|demo>\ninspect  Validate the included sample matrix; no network or file writes.\ndemo     Run the real controller with synthetic agent replies in temporary local Git worktrees.';
if(rest.length||!['help','--help','-h','inspect','demo'].includes(cmd)){console.error(usage);process.exitCode=2;}
else if(cmd==='inspect'){
  const f=freezeConfig(path.join(root,'examples','role-matrix.json'),path.join(root,'examples','intent.md'));
  console.log(JSON.stringify({mode:'offline-example',roles:Object.keys(f.roles),gateB:Object.keys(f.tests.gateB),remoteNodes:f.p0.nodes.length},null,2));
}else if(cmd==='demo'){
  const env={};for(const n of ['PATH','Path','SystemRoot','SYSTEMROOT','WINDIR','COMSPEC','PATHEXT','HOME','USERPROFILE','TMPDIR','TMP','TEMP','LANG'])if(process.env[n]!==undefined)env[n]=process.env[n];
  env.GIT_TERMINAL_PROMPT='0';
  const r=spawnSync(process.execPath,['--test','--test-name-pattern=Lite offline business seats and deterministic audits close',path.join(root,'tests','v3_lite_plan_review.test.mjs')],{cwd:root,env,stdio:'inherit'});
  if(r.error)console.error(r.error.message);process.exitCode=r.status??1;
}else console.log(usage);
