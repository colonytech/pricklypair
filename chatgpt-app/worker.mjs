import OAuthProvider, { AuthorizationError, CimdFetchError } from '@cloudflare/workers-oauth-provider';
import { createMcpHandler, getMcpAuthContext } from 'agents/mcp/server';
import { McpServer } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { terminal, line, escape, scriptSource } from './shell.mjs';
import { newIdentity, requestGrant, redeemGrant, invokeGrant, listOwnedGrants, revokeOwnedGrant, normalizeOrigin, b64 } from './delegation.mjs';

const scope='pricklypair';
const json=(x)=>({content:[{type:'text',text:JSON.stringify(x)}]});
const html=terminal;
const input=(name,value)=>'<input type="hidden" name="'+name+'" value="'+escape(value)+'">';
function result(worker,fn) {
  return async (args)=>{
    try { return json({worker, ...(await fn(args))}); }
    catch(e) { return {isError:true,content:[{type:'text',text:'pricklypair worker '+worker+': '+String(e.message||e)}]}; }
  };
}
function serverFactory() {
  const auth=getMcpAuthContext();
  const props=auth?.props;
  if (!props?.origin || !props?.private_key || !props?.public_key)
    throw Error('An approved pricklypair OAuth connection is required');
  const worker=props.origin;
  const identity={private_key:props.private_key,public_key:props.public_key};
  const server=new McpServer({name:'pricklypair',version:'0.1.0'});
  server.registerTool('request_permission',{
    title:'Request pricklypair permission',
    description:'Ask a self-hosted pricklypair worker for a checkpoint-approved grant for one exact operation and resource. Returns the approval URL; no operation is authorized until a person approves and the request is redeemed.',
    inputSchema:{
      operation:z.string().min(1).max(160),
      resource:z.string().min(1).max(160),
      amount_cents:z.number().int().min(0).default(0),
      max_uses:z.number().int().min(1).max(1000).default(1),
      ttl_seconds:z.number().int().min(60).max(86400).default(3600)
    },
    annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:false,openWorldHint:true}
  },result(worker,async ({operation,resource,amount_cents,max_uses,ttl_seconds})=>{
    const request=await requestGrant(worker,identity,{actions:[operation],resources:[resource],
      max_amount_cents:amount_cents,max_uses,ttl:ttl_seconds});
    return {status:'pending_physical_approval',operation,resource,request_id:request.request_id,
      session_id:request.session_id,approval_url:request.authorization_url,expires:request.expires,
      note:'A person must open the approval URL at their own worker and authorize with a checkpoint.'};
  }));
  server.registerTool('check_request',{
    title:'Redeem approved pricklypair request',
    description:'Check whether a previously requested grant has received physical checkpoint approval. Redeems it once and returns a grant ID only after authorization.',
    inputSchema:{request_id:z.string().min(8),session_id:z.string().min(8)},
    annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:false,openWorldHint:true}
  },result(worker,async ({request_id,session_id})=>{
    let grant;
    try { grant=await redeemGrant(worker,identity,request_id,session_id); }
    catch(e) {
      if (/not authorized/i.test(String(e.message)))
        return {status:'pending_physical_approval',request_id,session_id};
      throw e;
    }
    return {status:'approved',grant_id:grant.id,scope:grant.scope,expires:grant.expires,
      max_uses:grant.max_uses,approved_via:grant.approved_via};
  }));
  server.registerTool('act',{
    title:'Invoke a pricklypair grant',
    description:'Submit an exact signed operation to the person’s own pricklypair worker. The worker enforces grant scope, expiry, replay protection, remaining uses and revocation. Returns a local authorization decision, not execution at an external service.',
    inputSchema:{
      grant_id:z.string().min(8),
      operation:z.string().min(1).max(160),
      resource:z.string().min(1).max(160),
      amount_cents:z.number().int().min(0).default(0)
    },
    annotations:{readOnlyHint:false,destructiveHint:true,idempotentHint:false,openWorldHint:true}
  },result(worker,async ({grant_id,operation,resource,amount_cents})=>{
    const receipt=await invokeGrant(worker,identity,grant_id,
      {action:operation,resource,amount_cents});
    return {status:receipt.status,receipt,note:'Authorization receipt only; no third-party service has executed this action.'};
  }));
  server.registerTool('list_grants',{
    title:'List my pricklypair grants',
    description:'List only the delegations physically approved for this connected agent signing key at the linked worker. No other agent grants are visible.',
    inputSchema:{},
    annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:true}
  },result(worker,async ()=>await listOwnedGrants(worker,identity)));
  server.registerTool('revoke_grant',{
    title:'Revoke my pricklypair grant',
    description:'Permanently revoke one delegation issued to this connected agent signing key at the linked worker.',
    inputSchema:{grant_id:z.string().min(8)},
    annotations:{readOnlyHint:false,destructiveHint:true,idempotentHint:false,openWorldHint:true}
  },result(worker,async ({grant_id})=>await revokeOwnedGrant(worker,identity,grant_id)));
  return server;
}
const handleMcp=createMcpHandler(serverFactory);

const progress=(handle,authorization_url,extra='')=>html(
  line('pricklypair / waiting on worker checkpoint')+
  line('The exact connection request is pending on your own worker.')+
  (extra?line(extra):'')+
  '<div class="line"><a href="'+escape(authorization_url)+'" rel="noopener noreferrer" target="_blank">> open the operation for approval</a></div>'+
  '<form method="post" action="/authorize">'+input('handle',handle)+input('step','check')+
  '<button type="submit">> check approval</button></form>'+
  line('Use your existing enrolled FIDO key, passkey, or dice checkpoint.')+
  line('Your factor stays on your own worker.')
);
const defaultHandler={
  async fetch(request,env) {
    const path=new URL(request.url).pathname;
    if (path==='/terminal.js' && request.method==='GET') {
      return new Response(scriptSource,{headers:{'Content-Type':'application/javascript; charset=utf-8',
        'Cache-Control':'public, max-age=3600', 'X-Content-Type-Options':'nosniff'}});
    }
    if (path==='/space-mono-latin-400.woff2' && request.method==='GET') {
      const response=await fetch('https://colony.technology/space-mono-latin-400.woff2');
      if (!response.ok) return new Response('Font unavailable',{status:502});
      return new Response(response.body,{headers:{'Content-Type':'font/woff2','Cache-Control':'public, max-age=86400','X-Content-Type-Options':'nosniff'}});
    }
    if (path==='/.well-known/openai-apps-challenge' && env.OPENAI_CHALLENGE_TOKEN)
      return new Response(env.OPENAI_CHALLENGE_TOKEN,{headers:{'Content-Type':'text/plain; charset=utf-8'}});
    if (path==='/' && request.method==='GET')
      return html(line('pricklypair | ᑕ.')+line('MCP /mcp')+line('OAuth /authorize /oauth/token /oauth/register'));
    if (path!=='/authorize')
      return new Response('Not found',{status:404});
    const oauth=env.OAUTH_PROVIDER;
    try {
      if (request.method==='GET') {
        const parsed=await oauth.parseAuthRequest(request);
        const details=await oauth.describeConsent(parsed);
        const consent=await oauth.beginConsent(parsed);
        return html(
          line('pricklypair / connect')+
          line('client / '+details.clientName)+
          line('return / '+details.redirectHost)+
          line('scope / '+details.scope.join(' '))+
          '<div class="spacer"></div>'+
          line('Connect your existing self-hosted pricklypair worker.')+
          line('A new agent signing identity will be created for this connection.')+
          line('Authorize that identity with a checkpoint already enrolled on your worker.')+
          '<form method="post" action="/authorize">'+input('step','start')+
          input('handle',consent.handle)+
          '<label>worker origin<input name="worker_origin" placeholder="https://worker.example.com" required type="url" autocomplete="url"></label>'+
          '<button type="submit">> request connection</button></form>'+
          '<form method="post" action="/authorize">'+input('step','deny')+
          input('handle',consent.handle)+'<button type="submit">> decline</button></form>'+
          line('Only the worker origin and this agent key are stored for the connection.')+
          line('No FIDO, passkey, dice, or vault secrets are collected.'),
          Object.fromEntries(consent.headers));
      }
      if (request.method!=='POST') return new Response('Method not allowed',{status:405});
      const form=await request.formData();
      const handle=String(form.get('handle')||'');
      const step=String(form.get('step')||'');
      if (step==='deny') {
        const denied=await oauth.denyConsent(request,handle);
        return new Response(null,{status:302,headers:denied.headers});
      }
      if (step==='start') {
        const origin=normalizeOrigin(String(form.get('worker_origin')||''));
        const identity=await newIdentity();
        const requested=await requestGrant(origin,identity,
          {actions:['connect'],resources:['pricklypair:chatgpt'],ttl:86400,max_uses:1});
        const link=String(requested.authorization_url||'');
        if (!link.startsWith(origin+'/s/')) throw Error('Worker returned an invalid approval origin');
        await env.OAUTH_KV.put('pair:'+handle,JSON.stringify({
          origin,identity,request_id:requested.request_id,session_id:requested.session_id,
          authorization_url:link}),{expirationTtl:600});
        return progress(handle,link);
      }
      if (step==='check') {
        const pair=JSON.parse(await env.OAUTH_KV.get('pair:'+handle)||'null');
        if (!pair) return html(line('pricklypair / pairing expired')+line('Open the connection again in ChatGPT.'));
        let grant;
        try { grant=await redeemGrant(pair.origin,pair.identity,pair.request_id,pair.session_id); }
        catch(e) { return progress(handle,pair.authorization_url,String(e.message||e)); }
        if (!grant?.id || grant.approved_via!=='physical_checkpoint')
          throw Error('Physical checkpoint approval required');
        const approved=await oauth.approveConsent(request,handle,{scope:[scope]});
        const completed=await oauth.completeAuthorization({
          request:approved.request,
          userId:'p_'+b64(new Uint8Array(await crypto.subtle.digest('SHA-256',
            new TextEncoder().encode(pair.origin+'#'+pair.identity.public_key)))),
          metadata:{},
          scope:approved.request.scope,
          props:{origin:pair.origin,private_key:pair.identity.private_key,
            public_key:pair.identity.public_key}
        });
        await env.OAUTH_KV.delete('pair:'+handle);
        approved.headers.set('Location',completed.redirectTo);
        return new Response(null,{status:302,headers:approved.headers});
      }
      return new Response('Invalid pairing step',{status:400});
    } catch(error) {
      if (error instanceof AuthorizationError && error.redirectTo)
        return Response.redirect(error.redirectTo,302);
      if (error instanceof AuthorizationError || error instanceof CimdFetchError)
        return html(line('pricklypair / connection error')+line(error.description||'The OAuth client could not be verified.'));
      return html(line('pricklypair / connection error')+line(error.message||'Unknown error'));
    }
  }
};
export default new OAuthProvider({
  apiRoute:'/mcp',
  apiHandler:{fetch(request,env,ctx) {
    if (!ctx.auth.scope.includes(scope)) return new Response('Insufficient scope',{status:403});
    return handleMcp(request,env,ctx);
  }},
  defaultHandler,
  authorizeEndpoint:'/authorize',
  tokenEndpoint:'/oauth/token',
  clientRegistrationEndpoint:'/oauth/register',
  scopesSupported:[scope,'offline_access'],
  requiredScopes:[scope],
  resourceMetadata:{
    resource:'https://pricklypair.colony.technology/mcp',
    authorization_servers:['https://pricklypair.colony.technology']
  },
  clientIdMetadataDocumentEnabled:true
});
