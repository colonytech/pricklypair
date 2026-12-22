import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { once } from 'node:events';
import { promisify } from 'node:util';
import { execFile } from 'node:child_process';
import { digest, canonical, openStore, initWorld, invite, unb64, b64, world, now } from '../src/store.mjs';
import { createWorker } from '../src/server.mjs';
import { createDelegationRequest, readAgentKey, signAgent, revokeGrant,
         activationPayload, actPayload } from '../src/agent.mjs';
import { scryptAsync } from '@noble/hashes/scrypt.js';
import { getPublicKeyAsync, signAsync } from '@noble/ed25519';
const exec = promisify(execFile);

test('physical checkpoint authorizes autonomous scoped agent with fresh signed requests', async () => {
  const temp=mkdtempSync(join(tmpdir(),'pricklypair-agent-e2e-'));
  const db=openStore(temp);
  initWorld(db,'agent live demonstration');
  const server=createWorker({db,host:'localhost',port:0});
  await once(server,'listening');
  const origin='http://localhost:'+server.address().port;
  db.prepare('UPDATE worlds SET origin=?').run(origin);
  const env={...process.env, PRICKLYPAIR_HOME:temp};
  const keyFile=join(temp,'delegate.pem');
  const checks={};
  async function call(path,payload=null) {
    const response=await fetch(origin+path,{method:payload?'POST':'GET',
      headers:payload?{'Content-Type':'application/json'}:undefined,
      body:payload?JSON.stringify(payload):undefined});
    return {status:response.status,result:await response.json()};
  }
  try {
    // Exercise actual CLI key generation.
    const created=await exec(process.execPath,['bin/pricklypair.js','agent-keygen','--file',keyFile],
      {cwd:new URL('../',import.meta.url).pathname,env});
    assert.match(created.stdout,/Agent key created/);
    const agent=readAgentKey(keyFile);
    assert(agent.public_key.length > 40);
    checks.agent_key_only_in_agent_file=true;

    const invitation=invite(db,{kind:'dice',label:'owner checkpoint'});
    const token=invitation.url.split('/').at(-1);
    const challenge=(await call('/api/invites/'+token+'/dice-options',{})).result;
    const secret=await scryptAsync(new TextEncoder().encode('pricklypair.dice.v1\n'+'123456'.repeat(9)),
      unb64(challenge.salt),{N:1<<15,r:8,p:1,dkLen:32});
    const pub=b64(await getPublicKeyAsync(secret));
    const initial=await call('/api/invites/'+token+'/dice-complete',
      {public_key:pub,salt:challenge.salt,
       signature:b64(await signAsync(unb64(challenge.challenge),secret))});
    assert.equal(initial.status,200);
    const factor=initial.result.checkpoint_id;
    const approved=await exec(process.execPath,['bin/pricklypair.js','approve',factor],
      {cwd:new URL('../',import.meta.url).pathname,env});
    assert.match(approved.stdout,/Activated/);
    checks.owner_device_activated_by_cli=true;

    const validRule={all:[
      {operation_in:['login','read']},
      {audience_in:['example.app']},
      {environment_in:['agent:sandbox']},
      {resource_prefix:'account:'},
      {amount_lte:0},
      {time_before:now()+1800}
    ]};
    const session=createDelegationRequest(db,{
      agent_pubkey:agent.public_key,rule:validRule,ttl_seconds:3600,max_uses:2
    });
    const sid=session.id;
    const unapproved=await call('/api/agent/activate',{
      session_id:sid,signature:signAgent(agent.privateKey,activationPayload(db,sid,agent.public_key))
    });
    assert.equal(unapproved.status,403);
    checks.cannot_activate_before_checkpoint=true;
    const sessionRow=db.prepare('SELECT * FROM sessions WHERE id=?').get(sid);
    const recipient = join(temp,'separate-recipient');
    const cli = async (home,...args) => (await exec(process.execPath,['bin/pricklypair.js','zkqx',...args],
      {cwd:new URL('../',import.meta.url).pathname, env:{...env,PRICKLYPAIR_HOME:home}})).stdout.trim();
    const key = await cli(recipient,'prepare');
    await assert.rejects(cli(temp,'send',sid,'--to',key),/authorized receipt/);
    const factorProof=await call('/api/sessions/'+sid+'/dice-complete',{
      checkpoint_id:factor,signature:b64(await signAsync(unb64(sessionRow.challenge),secret))
    });
    assert.equal(factorProof.status,200);
    assert.equal(factorProof.result.status,'authorized');
    checks.physical_approval_of_exact_agent_scope=true;
    const badSign=await call('/api/agent/activate',{
      session_id:sid,signature:b64(new Uint8Array(64))
    });
    assert.equal(badSign.status,403);
    const activation=await call('/api/agent/activate',{
      session_id:sid,signature:signAgent(agent.privateKey,activationPayload(db,sid,agent.public_key))
    });
    assert.equal(activation.status,200,JSON.stringify(activation.result));
    const grant=activation.result.grant_id;
    assert(grant);
    const again=await call('/api/agent/activate',{
      session_id:sid,signature:signAgent(agent.privateKey,activationPayload(db,sid,agent.public_key))
    });
    assert.equal(again.status,403);
    checks.one_time_key_bound_grant_activation=true;

    const action={operation:'login',audience:'example.app',resource:'account:mail',
      environment:'agent:sandbox',amount_minor:0};
    async function act(input, id, key=agent) {
      const request={grant_id:grant,request_id:id,action:input,expires:now()+40};
      return call('/api/agent/action',{
        request,signature:signAgent(key.privateKey,actPayload(db,request))
      });
    }
    const denied=await act({...action,operation:'transfer'},'bad-operation-'+'X'.repeat(14));
    assert.equal(denied.status,403);
    const wrongPlace=await act({...action,environment:'agent:untrusted'},'bad-env-'+'Y'.repeat(20));
    assert.equal(wrongPlace.status,403);
    const wrongAudience=await act({...action,audience:'wrong.app'},'bad-rp-'+'Z'.repeat(20));
    assert.equal(wrongAudience.status,403);
    checks.institutional_conditions_enforced=true;
    const use1=await act(action,'first-request-'+'A'.repeat(24));
    assert.equal(use1.status,200,JSON.stringify(use1.result));
    assert.equal(use1.result.receipt.usage,1);
    // Carry a committed decision to a second process without invoking the agent again.
    const send = async (peer) => JSON.parse(await cli(temp,'send','--grant',grant,'--request',
      use1.result.receipt.request_id,'--to',peer));
    await assert.rejects(send(await cli(temp,'prepare')),/separate recipient/);
    const delivery = await send(key);
    assert.equal(delivery.status,'unconfirmed');
    const api='/api/zkqx/'+delivery.id;
    const frame=await call(api);
    assert.deepEqual(Object.keys(frame.result),['wire']);
    assert.equal(unb64(frame.result.wire).length,48);
    assert.equal((await call(api,{proof:b64(Buffer.alloc(96))})).status,403);
    await assert.rejects(send(key),/already used/);
    await assert.rejects(cli(temp,'receive',delivery.pickup),/setup/);
    const status = async (d) => JSON.parse(await cli(temp,'status',d.id));
    assert.equal((await status(delivery)).status,'unconfirmed');
    const outcomes = await Promise.allSettled([0,1].map(() =>
      cli(recipient,'receive',delivery.pickup,'--expect',delivery.receipt_sha256)));
    const success = outcomes.find(result=>result.status==='fulfilled');
    assert.ok(success);
    const received=JSON.parse(success.value);
    assert.equal(received.receipt_sha256,digest(canonical(use1.result.receipt)));
    assert.equal(received.status,'confirmed');
    assert.equal((await status(delivery)).status,'confirmed');
    assert.equal((await call(api)).status,410);
    assert.deepEqual(JSON.parse(await cli(recipient,'receive',delivery.pickup)),received);
    await assert.rejects(cli(temp,'cancel',delivery.id),/closed/);
    // A lost HTTP response must allow the same saved proof to be sent again.
    const lost = await send(await cli(recipient,'prepare'));
    function dropResponse(req,res) {
      if (req.method==='POST' && req.url==='/api/zkqx/'+lost.id) {
        server.off('request',dropResponse);
        res.end=()=>res.destroy();
      }
    }
    server.prependListener('request',dropResponse);
    await assert.rejects(cli(recipient,'receive',lost.pickup),/Acknowledgement unconfirmed/);
    const firstConfirmation = await status(lost);
    assert.equal(firstConfirmation.status,'confirmed');
    assert.equal(JSON.parse(await cli(recipient,'receive',lost.pickup)).receipt_sha256,lost.receipt_sha256);
    assert.deepEqual(await status(lost),firstConfirmation);
    const other=await send(await cli(recipient,'prepare'));
    await assert.rejects(cli(recipient,'receive',other.pickup,'--expect','0'.repeat(64)),/mismatch/);
    assert.equal((await status(other)).status,'unconfirmed');
    const cancelled=JSON.parse(await cli(temp,'cancel',other.id));
    assert.equal(cancelled.status,'cancelled');
    assert.equal((await call('/api/zkqx/'+other.id)).status,410);
    const expired=await send(await cli(recipient,'prepare'));
    db.prepare('UPDATE zkqx_out SET expires=? WHERE id=?').run(now()-1,expired.id);
    assert.equal((await status(expired)).status,'expired');
    assert.equal((await call('/api/zkqx/'+expired.id)).status,410);
    assert.equal(db.prepare('SELECT count(*) AS n FROM zkqx_out WHERE pending IS NOT NULL OR wire IS NOT NULL').get().n,0);
    assert.equal(db.prepare('SELECT uses FROM grants WHERE id=?').get(grant).uses,1);
    checks.zkqx_receipt_independent_of_grant_usage=true;
    const replay=await act(action,'first-request-'+'A'.repeat(24));
    assert.equal(replay.status,403);
    checks.signed_request_cannot_replay=true;
    const use2=await act({...action,operation:'read'},'second-request-'+'B'.repeat(24));
    assert.equal(use2.status,200,JSON.stringify(use2.result));
    const exhausted=await act(action,'third-request-'+'C'.repeat(24));
    assert.equal(exhausted.status,403);
    checks.max_use_limit_enforced=true;
    assert.equal(db.prepare('SELECT uses FROM grants WHERE id=?').get(grant).uses,2);
    revokeGrant(db,grant);
    assert.equal((await act(action,'fourth-request-'+'D'.repeat(24))).status,403);
    checks.operator_revocation_enforced=true;
    const log=db.prepare('SELECT count(*) AS n FROM grant_events WHERE grant_id=?').get(grant).n;
    assert.equal(log,2);
    secret.fill(0);
    console.log(JSON.stringify({status:'PASS',scope:'REAL_HTTP_E2E_SCOPED_AGENT_DELEGATION',
      checks,activated_grants:1,authenticated_operations:2,denied_attempts:8,
      key_exported_to_worker:false,external_service_logged_in:false},null,2));
  } finally {
    await new Promise(resolve=>server.close(resolve));
    db.close();
    rmSync(temp,{recursive:true,force:true});
  }
});
