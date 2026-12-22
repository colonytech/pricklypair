#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import {writeFileSync,chmodSync} from 'node:fs';
import {generateKeyPairSync} from 'node:crypto';
import {keygen,signAction,grant,ensureAgentTables,listGrants,actionPayload} from '../src/delegation.mjs';
import {initVault,putVault,getVault,listVault,removeVault,sealForAgent,openAgentEnvelope} from '../src/vault.mjs';
import { spawn } from 'node:child_process';
import qr from 'qrcode-terminal';
import { resolve } from 'node:path';
import { makeAgentKey, readAgentKey, signAgent, edPublic, createDelegationRequest, checkAction, revokeGrant } from '../src/agent.mjs';
import { random } from '../src/store.mjs';
import { openStore, now, world, invite, initWorld, createSession,
         activeFactors, evalPolicy, validateOrigin } from '../src/store.mjs';
import { createWorker } from '../src/server.mjs';

function args(words) {
  const flags = {}, positional = [];
  for (let i = 0; i < words.length; i++) {
    const word = words[i];
    if (word.startsWith('--')) {
      const key = word.slice(2);
      flags[key] = words[i+1] && !words[i+1].startsWith('--') ? words[++i] : true;
    } else positional.push(word);
  }
  return { flags, positional };
}
const help = `pricklypair · self-hosted physical checkpoint socket

One-time setup:
  pricklypair init [--name "home"] [--origin http://localhost:8787]
  pricklypair worker [--port 8787] [--host localhost]
  pricklypair demo    # optional temporary tunnel
  pricklypair --version

Confirm delivery of a committed receipt digest (experimental zkqx/1 bound):
  pricklypair zkqx prepare                         # recipient, fresh for each exchange
  pricklypair zkqx send SESSION_ID --to SETUP [--ttl 900]
  pricklypair zkqx send --grant GRANT_ID --request REQUEST_ID --to SETUP
  pricklypair zkqx receive 'PICKUP_URL' [--expect RECEIPT_SHA256]
  pricklypair zkqx status DELIVERY_ID
  pricklypair zkqx cancel DELIVERY_ID
  Authenticate the setup and complete pickup link through a trusted channel.

Invite physical checkpoints:
  pricklypair invite [--json]    # one link, choose FIDO / iPhone / dice
  pricklypair invite --kind fido --label "security key"
  pricklypair invite --kind passkey --label "iphone"
  pricklypair invite --kind dice --label "recovery dice"
  pricklypair checkpoints [--json]
  pricklypair approve CHECKPOINT_ID
  pricklypair revoke CHECKPOINT_ID

Authorize an operation:
  pricklypair request --effect '{"operation":"login","target":"remote-device"}' [--json]
  pricklypair sessions
  pricklypair policy get
  pricklypair policy set ./policy.json

Agent authority (self-hosted proof of possession):
  pricklypair agent keygen --prefix ~/.config/pricklypair/agent
  pricklypair agent grant --public-key KEY --scope ./scope.json --ttl 86400 --uses 100
  pricklypair agent request --private ./agent.signing.pem --public-key KEY --scope ./scope.json
  pricklypair agent redeem REQUEST_ID --private ./agent.signing.pem
  pricklypair agent invoke GRANT_ID --private ./agent.signing.pem --action read --resource example
  pricklypair agent grants
  pricklypair agent revoke GRANT_ID

Encrypted local vault (no third-party password manager):
  pricklypair vault init
  printf '{"username":"me","password":"example"}' | pricklypair vault put example --stdin
  pricklypair vault list
  pricklypair vault get example --reveal
  pricklypair vault export example --recipient X25519_PUBLIC_KEY
  pricklypair agent decrypt ./sealed.json --private ./agent.encryption.pem

Delegate bounded authority to an agent:
  pricklypair agent-keygen --file ./my-agent.pem
  pricklypair delegate --public-key "$(cat ./my-agent.pem.pub)" --rule ./rules.json --ttl 2592000 --max-uses 200
  pricklypair agent-activate --key ./my-agent.pem --session https://WORKER/s/SESSION
  pricklypair agent-act --key ./my-agent.pem --origin https://WORKER --grant GRANT_ID --action ./action.json
  pricklypair grants
  pricklypair grant-revoke GRANT_ID

The agent holds its own signing key and only the delegated policy, not your master key.
Responses authorize specific operations; external services require separate adapters.

Configure HTTPS origin for iPhone or a remote FIDO key:
  pricklypair config origin https://YOUR-HTTPS-WORKER

The link is a 15-minute one-use *enrollment invitation*, not a signature.
The recipient registers locally; the operator activates the checkpoint using
pricklypair approve. All keys and policies live on your own worker.
No hosted user account or signup required.

Install with Node 24 and npm install -g pricklypair@0.3.0
Self-hosting guide: https://git.colony.technology/pricklypair/src/branch/main/docs/self-host.md
`;
async function remoteJson(origin, path, payload = null) {
  const url = validateOrigin(origin).origin + path;
  const response = await fetch(url, { method:payload===null?'GET':'POST',
    headers:payload===null ? undefined : {'Content-Type':'application/json'},
    body:payload===null?undefined:JSON.stringify(payload), cache:'no-store' });
  const output=await response.json();
  if (!response.ok) throw Error(output.error || 'Remote worker denied the request');
  return output;
}
async function vaultPhrase() {
  if (process.env.PRICKLYPAIR_VAULT_PHRASE) return process.env.PRICKLYPAIR_VAULT_PHRASE;
  if (!process.stdin.isTTY) throw Error('Vault unlock requires an interactive terminal or PRICKLYPAIR_VAULT_PHRASE; keep phrases out of shell history.');
  process.stdout.write('Vault recovery phrase: ');
  return await new Promise((resolve,reject)=>{
    let value='';
    const prior=process.stdin.isRaw;
    process.stdin.setRawMode(true);
    process.stdin.resume();
    const read=chunk=>{
      const c=chunk.toString('utf8');
      if (c==='\u0003') { cleanup(); reject(Error('Cancelled')); return; }
      if (c==='\r'||c==='\n') { process.stdout.write('\n'); cleanup(); resolve(value); return; }
      if (c==='\u007f') {value=value.slice(0,-1); return;}
      if (!/^[\x00-\x1f]/.test(c)) value+=c;
    };
    const cleanup=()=>{process.stdin.off('data',read);process.stdin.setRawMode(prior);process.stdin.pause();};
    process.stdin.on('data',read);
  });
}
async function readInputJson() {
  if (process.stdin.isTTY) throw Error('Pipe JSON into stdin; secrets do not belong in shell command arguments');
  let data='';
  for await (const chunk of process.stdin){
    data+=chunk; if(data.length>65536)throw Error('JSON input exceeds 64KiB');
  }
  return JSON.parse(data);
}
function readScope(path) { if(!path)throw Error('Provide --scope path to a JSON policy');return JSON.parse(readFileSync(resolve(path),'utf8')); }
async function workerApi(path,input,origin) {
  const host=origin || world(openStore()).origin;
  const response=await fetch(host+path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(input)});
  const data=await response.json();
  if(!response.ok)throw Error(data.error||'Worker rejected the operation');
  return data;
}
function argPos(args,index,name) { if(!args[index])throw Error('Missing '+name);return args[index]; }
async function main() {
  const [command = 'help', ...rest] = process.argv.slice(2);
  if (['help','--help','-h'].includes(command)) return console.log(help);
  if (command === '--version' || command === '-v')
    return console.log(JSON.parse(readFileSync(new URL('../package.json',import.meta.url))).version);
  const { flags, positional } = args(rest);
  const db = openStore();
  if (command === 'zkqx') {
    const { deliveryCommand } = await import('../src/delivery.mjs');
    try {
      const result = await deliveryCommand(db, positional, flags);
      console.log(typeof result === 'string' ? result : JSON.stringify(result,null,2));
    } finally { db.close(); }
  } else if (command === 'init') {
    const w = initWorld(db, String(flags.name || 'my pricklypair'), String(flags.origin || 'http://localhost:8787'));
    console.log(`World initialized: ${w.id}\nOrigin: ${w.origin}\nNext: pricklypair worker\nThen: pricklypair invite --kind fido --label "my key"`);
  } else if (command === 'config') {
    const [field, value] = positional;
    if (field !== 'origin' || !value) throw Error('Usage: pricklypair config origin https://your-domain');
    const normalized = validateOrigin(value).origin;
    db.prepare('UPDATE worlds SET origin=? WHERE id=?').run(normalized, world(db).id);
    console.log('Origin set: ' + normalized);
  } else if (command === 'worker' || command === 'serve') {
    const w = world(db);
    const host = String(flags.host || 'localhost');
    const port = Number(flags.port || new URL(w.origin).port || 8787);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw Error('Invalid port');
    if (!['127.0.0.1','localhost','0.0.0.0','::1'].includes(host))
      throw Error('Explicitly set a valid bind address');
    createWorker({ db, host, port });
    console.log(`pricklypair worker online\n  Local: http://localhost:${port}\n  Public WebAuthn origin: ${w.origin}\n  Database: local operator filesystem\n  Signup: none\n  Operator administration: CLI only\n  Stop: Ctrl+C`);
    if (host === '0.0.0.0') console.warn('WARNING: worker is externally reachable; use a trusted TLS reverse proxy and firewall.');
  } else if (command === 'demo') {
    const w = world(db);
    const port = Number(flags.port || 8787);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw Error('Invalid demo port');
    const server = createWorker({ db, host: '127.0.0.1', port });
    const child = spawn('cloudflared', ['tunnel', '--no-autoupdate',
      '--url', 'http://127.0.0.1:' + port], { stdio: ['ignore','pipe','pipe'] });
    let output = '', ready = false;
    function inspect(chunk) {
      output = (output + chunk.toString()).slice(-10_000);
      if (ready) return;
      const match = output.match(/https:\/\/[a-z0-9-]+\.trycloudflare\.com/i);
      if (!match) return;
      ready = true;
      const origin = match[0];
      validateOrigin(origin);
      db.prepare('UPDATE worlds SET origin=? WHERE id=?').run(origin, w.id);
      const invitation = invite(db, { kind: 'any', label: 'first checkpoint', ttl: 900 });
      console.log('\npricklypair · temporary HTTPS demonstration');
      console.log('Your customer-run worker: http://127.0.0.1:' + port);
      console.log('Temporary public WebAuthn origin: ' + origin);
      console.log('First universal checkpoint invite (expires in 15 minutes):\n' + invitation.url);
      console.log('After enrollment, in another terminal:\n  pricklypair checkpoints\n  pricklypair approve CHECKPOINT_ID');
      console.log('Then invite an iPhone passkey or dice checkpoint.');
      console.log('No accounts. Cloudflare relays demo traffic. Stop with Ctrl+C.');
      console.log('The next tunnel uses a new hostname. Use a permanent HTTPS domain for durable passkeys.');
      if (process.stdout.isTTY) qr.generate(invitation.url, { small: true });
    }
    child.stderr.on('data', inspect);
    child.stdout.on('data', inspect);
    child.on('error', error => { console.error('Cannot start cloudflared: ' + error.message); server.close(); process.exitCode = 1; });
    child.on('exit', code => {
      if (!ready) console.error('Cloudflared stopped before creating an HTTPS origin. Install cloudflared or use a custom HTTPS domain.');
      server.close();
      if (code !== 0) process.exitCode = 1;
    });
    process.on('SIGINT', () => { child.kill('SIGTERM'); server.close(); });
    console.log('Opening a temporary HTTPS tunnel from your own Mac to your local worker...');
  } else if (command === 'invite') {
    const result = invite(db, {
      kind: String(flags.kind || 'any'), label: String(flags.label || flags.kind || 'checkpoint'),
      ttl: Number(flags.ttl || 900)
    });
    if (flags.json) return console.log(JSON.stringify(result));
    console.log(`Send this ${result.kind} link to the device owner:\n${result.url}\nExpires: ${result.ttl} seconds\nAfter enrollment: pricklypair checkpoints\nThen: pricklypair approve CHECKPOINT_ID\n\nThis one-time enrollment link is sensitive until used. Public world coordinates are separate.`);
    if (process.stdout.isTTY) qr.generate(result.url, { small: true });
  } else if (command === 'checkpoints') {
    const w = world(db);
    const rows = db.prepare('SELECT * FROM checkpoints WHERE world_id=? ORDER BY created').all(w.id);
    if (flags.json) return console.log(JSON.stringify(rows.map(({id,status,kind,label})=>({id,status,kind,label}))));
    if (!rows.length) console.log('No enrolled checkpoints. Run pricklypair invite.');
    for (const row of rows) console.log([row.id, row.status.padEnd(8), row.kind.padEnd(7),
      row.label, row.backed_up ? '[synced credential]' : ''].join('  '));
  } else if (command === 'approve' || command === 'revoke') {
    const id = positional[0];
    if (!id) throw Error(`Usage: pricklypair ${command} CHECKPOINT_ID`);
    const w = world(db);
    const row = db.prepare('SELECT * FROM checkpoints WHERE id=? AND world_id=?').get(id,w.id);
    if (!row) throw Error('No checkpoint with that ID');
    if (command === 'approve' && row.status !== 'pending') throw Error('Approval requires pending checkpoint');
    if (command === 'revoke' && row.status === 'revoked') throw Error('Already revoked');
    db.prepare('UPDATE checkpoints SET status=?, approved=? WHERE id=?').run(
      command === 'approve' ? 'active' : 'revoked', command === 'approve' ? now() : null, id);
    console.log(`${command === 'approve' ? 'Activated' : 'Revoked'} ${row.kind} checkpoint ${id} (${row.label})`);
  } else if (command === 'request') {
    if (!flags.effect) throw Error('Usage: pricklypair request --effect JSON [--audience NAME]');
    const effect = JSON.parse(String(flags.effect));
    const entry = createSession(db, effect, String(flags.audience || 'pricklypair-demo'), Number(flags.ttl || 300));
    if (flags.json) return console.log(JSON.stringify(entry));
    console.log(`Send this authorization link to the checkpoint holders:\n${entry.url}\nEffect SHA-256: ${entry.effect_sha256}\nExpiry epoch: ${entry.expires}\nCheck state: pricklypair sessions`);
  } else if (command === 'agent') {
    ensureAgentTables(db);
    const sub=positional[0];
    if(sub==='keygen') {
      const prefix=resolve(String(flags.prefix||'./pricklypair-agent'));
      const keys=keygen(prefix);
      console.log(JSON.stringify(keys,null,2));
    } else if(sub==='grant') {
      const public_key=String(flags['public-key']||'');
      const scope=readScope(flags.scope);
      const result=grant(db,{public_key,scope,audience:String(flags.audience||'pricklypair'),
        ttl:Number(flags.ttl||86400),max_uses:Number(flags.uses||100)});
      console.log(JSON.stringify(result,null,2));
    } else if(sub==='grants') {
      console.log(JSON.stringify(listGrants(db),null,2));
    } else if(sub==='revoke') {
      const id=argPos(positional,1,'delegation ID');
      const result=db.prepare('UPDATE delegations SET revoked=1 WHERE id=? AND revoked=0').run(id);
      if(!result.changes)throw Error('Unknown or previously revoked delegation');
      console.log('Revoked delegation '+id);
    } else if(sub==='request') {
      const public_key=String(flags['public-key']||'');
      const scope=readScope(flags.scope);
      const audience=String(flags.audience||'pricklypair');
      const ttl=Number(flags.ttl||86400),max_uses=Number(flags.uses||100);
      const nonce=random(24),issued_at=now();
      const payload={public_key,scope,audience,ttl,max_uses,nonce,issued_at};
      const signature=signAction(String(flags.private||''),{kind:'request-delegation',...payload});
      const response=await workerApi('/api/agents/request',{...payload,signature},
        flags.worker?String(flags.worker):undefined);
      console.log(JSON.stringify(response,null,2));
    } else if(sub==='redeem') {
      const request_id=argPos(positional,1,'request ID');
      const session_id=String(flags.session||'');
      if(!session_id)throw Error('Pass --session SESSION_ID from the agent request receipt');
      const nonce=random(24),issued_at=now();
      const signature=signAction(String(flags.private||''),
        {kind:'redeem-delegation',request_id,session_id,nonce,issued_at});
      const result=await workerApi('/api/agents/redeem',
        {request_id,nonce,issued_at,signature},flags.worker?String(flags.worker):undefined);
      console.log(JSON.stringify(result,null,2));
    } else if(sub==='invoke') {
      const delegation_id=argPos(positional,1,'grant ID');
      const action=String(flags.action||''),resource=String(flags.resource||'');
      if(!action||!resource)throw Error('Provide --action and --resource');
      const payload=actionPayload({delegation_id,action,resource,
        nonce:random(24),issued_at:now(),amount_cents:Number(flags.amount||0),
        audience:String(flags.audience||'pricklypair')});
      const signature=signAction(String(flags.private||''),payload);
      const result=await workerApi('/api/agents/invoke',{payload,signature},
        flags.worker?String(flags.worker):undefined);
      console.log(JSON.stringify(result,null,2));
    } else if(sub==='decrypt') {
      const file=argPos(positional,1,'encrypted export file');
      const key=readFileSync(resolve(String(flags.private||'')));
      const value=openAgentEnvelope(JSON.parse(readFileSync(resolve(file),'utf8')),key);
      console.log(JSON.stringify(value,null,2));
    } else throw Error('Usage: pricklypair agent keygen|grant|grants|request|redeem|invoke|revoke|decrypt');
  } else if (command === 'vault') {
    const sub=positional[0],phrase=await vaultPhrase();
    if(sub==='init') {
      console.log(JSON.stringify(initVault(db,phrase),null,2));
    } else if(sub==='put') {
      const id=argPos(positional,1,'vault item ID');
      if(!flags.stdin)throw Error('Usage: pricklypair vault put ID --stdin');
      const value=await readInputJson();
      console.log(JSON.stringify(putVault(db,phrase,id,value,{replace:!!flags.replace}),null,2));
    } else if(sub==='list') {
      console.log(JSON.stringify(listVault(db,phrase),null,2));
    } else if(sub==='get') {
      const id=argPos(positional,1,'vault item ID');
      if(!flags.reveal) throw Error('Use --reveal to explicitly print the decrypted secret to the local terminal');
      console.log(JSON.stringify(getVault(db,phrase,id),null,2));
    } else if(sub==='remove') {
      const id=argPos(positional,1,'vault item ID');
      console.log(JSON.stringify({removed:removeVault(db,phrase,id)},null,2));
    } else if(sub==='export') {
      const id=argPos(positional,1,'vault item ID');
      const recipient=String(flags.recipient||'');
      const value=getVault(db,phrase,id);
      const envelope=sealForAgent(value,recipient);
      console.log(JSON.stringify(envelope,null,2));
    } else throw Error('Usage: pricklypair vault init|put|list|get|remove|export');
  } else if (command === 'sessions') {
    const rows = db.prepare('SELECT id,status,effect_hash,expires FROM sessions ORDER BY created DESC LIMIT 30').all();
    if (!rows.length) console.log('No sessions yet. Run pricklypair request --effect JSON.');
    for (const s of rows) console.log(`${s.id}  ${s.status}  expires=${s.expires}  effect=${s.effect_hash.slice(0,16)}`);
  } else if (command === 'agent-keygen') {
    const filename = flags.file;
    if (typeof filename !== 'string' || !filename) throw Error('Usage: pricklypair agent-keygen --file ./agent.pem');
    const result = makeAgentKey(resolve(filename));
    console.log('Agent key created (private file mode 0600):\n' +
      JSON.stringify(result,null,2) + '\nNever send agent.pem. Share agent.pem.pub only.');
  } else if (command === 'delegate') {
    const publicKey = String(flags['public-key'] || '').trim();
    const rulefile = String(flags.rule || '');
    if (!publicKey || !rulefile) throw Error('Usage: pricklypair delegate --public-key PUBLIC_KEY --rule FILE [--ttl 86400] [--max-uses 100]');
    edPublic(publicKey);
    const rule=JSON.parse(readFileSync(resolve(rulefile),'utf8'));
    const request=createDelegationRequest(db, {
      agent_pubkey:publicKey, rule, ttl_seconds:Number(flags.ttl || 86400),
      max_uses:Number(flags['max-uses'] || 100)
    });
    console.log('Physical checkpoint approval required for this delegation:');
    console.log(request.url);
    console.log('Once authorized, the agent runs: pricklypair agent-activate --key AGENT_PEM --session SESSION_URL');
    console.log('Delegation scope is bound to its Ed25519 public key. The URL alone grants no delegated authority.');
  } else if (command === 'agent-activate') {
    const file = flags.key, sessionUrl = flags.session;
    if (!file || !sessionUrl) throw Error('Usage: pricklypair agent-activate --key AGENT_PEM --session HTTPS_SESSION_URL');
    const key=readAgentKey(resolve(String(file)));
    const url=new URL(String(sessionUrl));
    validateOrigin(url.origin);
    const match=url.pathname.match(/^\/s\/([A-Za-z0-9_-]{32})$/);
    if (!match) throw Error('Expected exact session URL /s/SESSION_ID');
    const info=await remoteJson(url.origin,'/api/health');
    const signed={domain:'pricklypair.agent.activate.v1',world:info.world,
      session_id:match[1],agent_pubkey:key.public_key};
    const result=await remoteJson(url.origin,'/api/agent/activate',{
      session_id:match[1],signature:signAgent(key.privateKey,signed)
    });
    console.log(JSON.stringify(result,null,2));
  } else if (command === 'agent-act') {
    const file=flags.key, origin=flags.origin, grant=flags.grant, actionfile=flags.action;
    if (!file || !origin || !grant || !actionfile)
      throw Error('Usage: pricklypair agent-act --key AGENT_PEM --origin HTTPS_WORKER --grant ID --action JSON_FILE');
    const key=readAgentKey(resolve(String(file)));
    const action=JSON.parse(readFileSync(resolve(String(actionfile)),'utf8'));
    checkAction(action);
    const info=await remoteJson(String(origin),'/api/health');
    const request={grant_id:String(grant),action,request_id:random(24),expires:now()+45};
    const payload={domain:'pricklypair.agent.action.v1',world:info.world,...request};
    const signature=signAgent(key.privateKey,payload);
    const result=await remoteJson(String(origin),'/api/agent/action',{request,signature});
    console.log(JSON.stringify(result,null,2));
  } else if (command === 'grants') {
    const rows=db.prepare('SELECT id,agent_spki,rule,created,expires,max_uses,uses,revoked FROM grants ORDER BY created DESC').all();
    if(!rows.length)console.log('No delegated agents');
    for(const g of rows)console.log(JSON.stringify({id:g.id,agent:g.agent_spki.slice(0,28),
      created:g.created,expires:g.expires,uses:g.uses,max_uses:g.max_uses,
      status:g.revoked?'revoked':g.uses>=g.max_uses?'exhausted':now()>=g.expires?'expired':'active',
      rule:JSON.parse(g.rule)}));
  } else if (command === 'grant-revoke') {
    const id=positional[0];
    if (!id) throw Error('Usage: pricklypair grant-revoke GRANT_ID');
    console.log(JSON.stringify(revokeGrant(db,id)));
  } else if (command === 'policy') {
    const sub = positional[0] || 'get';
    const w = world(db);
    if (sub === 'get') console.log(JSON.stringify(JSON.parse(w.policy), null, 2));
    else if (sub === 'set') {
      const file = positional[1];
      if (!file) throw Error('Usage: pricklypair policy set ./policy.json');
      const policy = JSON.parse(readFileSync(resolve(file), 'utf8'));
      // Evaluate against no approvals to validate syntax before updating.
      evalPolicy(policy, new Set(), activeFactors(db,w));
      db.prepare('UPDATE worlds SET policy=? WHERE id=?').run(JSON.stringify(policy), w.id);
      console.log('Policy set. Newly created sessions use this policy.');
    } else throw Error('Usage: pricklypair policy get|set FILE');
  } else throw Error('Unknown command: ' + command + '\n\n' + help);
}
main().catch(error => { console.error('pricklypair: ' + error.message); process.exitCode = 1; });
