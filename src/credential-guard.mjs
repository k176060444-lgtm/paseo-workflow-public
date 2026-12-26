import assert from 'node:assert/strict';

const rules = {
  OPENAI_API_KEY: /\bsk-[A-Za-z0-9_-]{16,}/u,
  GITHUB_TOKEN: /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})/u,
  AUTHORIZATION_BEARER: /\b(?:authorization["']?[ \t]*[:=][ \t]*["']?)?bearer[ \t]+[A-Za-z0-9_+./=-]{16,}/iu,
  AWS_ACCESS_KEY: /\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b/u,
  PEM_PRIVATE_KEY: /-----BEGIN (?:[A-Z0-9]+ ){0,4}PRIVATE KEY-----/u,
  SECRET_ASSIGNMENT: /\b(?:[A-Za-z][A-Za-z0-9]*[_-])*?(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?key|password|token|secret)["']?[ \t]{0,32}[:=][ \t]{0,32}["']?(?![\w.-]*(?:example|placeholder|redacted|your[_-]|changeme))[A-Za-z0-9_+./=-]{16,}/iu,
};
const sensitivePath = /(?:^|\/)(?:\.env(?:\.[^/]*)?|\.ssh|\.aws|\.git-credentials|id_(?:rsa|ed25519)|[^/]+\.(?:pem|key|p12|pfx))(?:\/|$)/iu;
export const credentialRules = text => Object.keys(rules).filter(rule=>rules[rule].test(text));

export function redactCredentials(text) {
  // A key block can span lines. Drop the remainder if a capture ends mid-block.
  const begin = rules.PEM_PRIVATE_KEY.source;
  const block = new RegExp(`${begin}[\\s\\S]*?(?:-----END (?:[A-Z0-9]+ ){0,4}PRIVATE KEY-----|$)`, 'gu');
  text = text.replace(block, '[REDACTED]');
  for (const pattern of Object.values(rules)) {
    text = text.replace(new RegExp(pattern.source, pattern.flags + 'g'), '[REDACTED]');
  }
  return text;
}

export const credentialPath = file => sensitivePath.test(file.normalize('NFKC').trim());
export const safeCredentialPath = file => credentialRules(file).length?'[REDACTED_PATH]':file;

export class P0OutboundBlocked extends Error {
  constructor(code, findings=[]) {
    super(code==='P0_OUTBOUND_POLICY_BLOCKED' ? 'frozen repository policy blocks P0 outbound transfer' :
      'P0 outbound credential scan found sensitive content or paths');
    this.code=code;
    this.findings=findings;
  }
}

export function createCredentialScan() {
  const hits=new Map();
  const record=(file,rules)=>{
    if(!rules.length)return;
    const path=safeCredentialPath(file);
    const seen=hits.get(path)??new Set();
    for(const rule of rules)seen.add(rule);
    hits.set(path,seen);
  };
  return {
    text:(file,text)=>record(file,credentialRules(text)),
    path:file=>record(file,[...credentialRules(file),...(credentialPath(file)?['SENSITIVE_PATH']:[])]),
    objects:(files,rules)=>{for(const file of files)record(file,rules);},
    verify(){
      if(hits.size)throw new P0OutboundBlocked('P0_OUTBOUND_CREDENTIAL_BLOCKED',
        [...hits].sort(([a],[b])=>a<b?-1:a>b?1:0).map(([path,rules])=>({path,rules:[...rules].sort()})));
    },
  };
}

export function addObject(objects,id,file){
  const paths=objects.get(id)??new Set();
  paths.add(file);
  objects.set(id,paths);
}

export function scanDiffObjects(raw,objects,scan,{historical=false}={}){
  const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw);
  if(!text)return;
  const fields=text.split('\0');
  assert(fields.pop()===''&&fields.length%2===0,'incomplete P0 raw diff');
  for(let i=0;i<fields.length;i+=2){
    const row=/^:(\d{6}) (\d{6}) ([0-9a-f]{40}) ([0-9a-f]{40}) [A-Z]$/u.exec(fields[i]);
    const file=fields[i+1];
    assert(row&&file,'invalid P0 raw diff entry');
    if(historical)scan.path(file);
    else scan.text(file,file);
    // Scan both source and destination blobs, including deletions and binary
    // files. This covers every content line the original patch can expose.
    if(/^(?:100|120)/u.test(row[1]))addObject(objects,row[3],file);
    if(/^(?:100|120)/u.test(row[2]))addObject(objects,row[4],file);
  }
}

// Parse the binary cat-file protocol by byte count. Only a bounded overlap
// survives each chunk, so even compressed or excluded large blobs are scanned.
export function scanObjectStream(objects,scan) {
  const expected=[...objects];
  let index=0, remaining=-1, header=Buffer.alloc(0), tail='', found;
  const consume=chunk=>{
    let offset=0;
    while(offset<chunk.length){
      if(remaining===-1){
        const end=chunk.indexOf(10,offset);
        const part=chunk.subarray(offset,end<0?chunk.length:end);
        assert(header.length+part.length<128,'invalid Git object scan header');
        header=Buffer.concat([header,part]);
        if(end<0)return;
        const row=/^([0-9a-f]{40}) (?:blob|tree|commit|tag) (\d+)$/u.exec(header.toString('ascii'));
        remaining=Number(row?.[2]);
        assert(row&&row[1]===expected[index]?.[0]&&Number.isSafeInteger(remaining),'invalid Git object scan response');
        offset=end+1; header=Buffer.alloc(0); tail=''; found=new Set();
      }else if(remaining===0){
        assert(chunk[offset++]===10,'invalid Git object scan delimiter');
        scan.objects(expected[index++][1],[...found]);
        remaining=-1;
      }else{
        const size=Math.min(remaining,chunk.length-offset);
        const text=tail+chunk.toString('latin1',offset,offset+size);
        for(const rule of credentialRules(text))found.add(rule);
        tail=text.slice(-1024);
        remaining-=size; offset+=size;
      }
    }
  };
  return {consume,finish:()=>assert(index===expected.length&&remaining===-1&&!header.length,'incomplete Git object scan')};
}
