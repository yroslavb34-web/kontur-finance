import { memoryRedis } from './memory-redis.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createGateway } from '../lib/gateway.js';
import { createBucket, createRedis } from '../lib/storage.js';
import { issueSession, validSession, sessionCookie } from '../lib/auth.js';

const config = {
  APP_PASSWORD:'test-only-password-12345', CONFIG_ENCRYPTION_KEY:Buffer.alloc(32,9).toString('base64'),
  CRON_SECRET:'test-only-cron-secret-123456789', UPSTASH_REDIS_REST_URL:'https://test.upstash.io',
  UPSTASH_REDIS_REST_TOKEN:'test-only-redis-token', APP_ORIGIN:'https://panel.example'
};
const request=(path,options={})=>new Request('https://panel.example'+path,options);
function session(configValue=config){return sessionCookie(issueSession(configValue)).split(';')[0]}
function authed(path,options={}){return request(path,{...options,headers:{cookie:session(),...options.headers}})}

test('unauthenticated requests and spoofed platform identity cannot read the app',async()=>{
 const redis=memoryRedis(),handle=createGateway(config,{redisFactory:()=>redis});
 assert.equal((await handle(request('/'))).status,303);
 const api=await handle(request('/api/data',{headers:{'oai-authenticated-user-id':'owner','oai-authenticated-user-email':'fake@example.com'}}));
 assert.equal(api.status,401);assert.equal(api.headers.get('cache-control'),'private, no-store');assert.equal(api.headers.get('referrer-policy'),'same-origin');
});
test('login validates password, blocks cross-origin posts and issues an HttpOnly Secure session',async()=>{
 const handle=createGateway(config,{redisFactory:()=>memoryRedis()});
 const options={method:'POST',headers:{origin:'https://panel.example','content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({password:config.APP_PASSWORD}).toString()};
 assert.equal((await handle(request('/login',{...options,headers:{...options.headers,origin:'https://other.example'}}))).status,403);
 assert.equal((await handle(request('/login',{...options,body:'password=wrong'}))).status,401);
 const response=await handle(request('/login',options));assert.equal(response.status,303);assert.match(response.headers.get('set-cookie'),/HttpOnly/);assert.match(response.headers.get('set-cookie'),/Secure/);assert.match(response.headers.get('set-cookie'),/SameSite=Strict/);
});
test('sessions reject tampering, expiry and password changes',()=>{
 const token=issueSession(config,1000000000);const req=request('/',{headers:{cookie:'kontur_session='+token}});
 assert.equal(validSession(req,config,1000000001),true);
 assert.equal(validSession(req,{...config,APP_PASSWORD:'different-password'},1000000001),false);
 assert.equal(validSession(req,config,1000000000+8*86400000),false);
 assert.equal(validSession(request('/',{headers:{cookie:'kontur_session='+token+'x'}}),config,1000000001),false);
});
test('concurrent settings writes do not overwrite each other',async()=>{
 const redis=memoryRedis(),a=createBucket(redis),b=createBucket(redis);await a.get('credentials/test');await b.get('credentials/test');await a.put('credentials/test','first');await assert.rejects(()=>b.put('credentials/test','second'),error=>error.code==='WRITE_CONFLICT');assert.equal(await redis.command(['GET',redis.key('object:credentials/test')]),'first');
});
test('settings remain encrypted and survive a new serverless instance',async()=>{
 const redis=memoryRedis(),handle=createGateway(config,{redisFactory:()=>redis});
 const response=await handle(authed('/api/settings',{method:'POST',headers:{origin:'https://panel.example','content-type':'application/json'},body:JSON.stringify({Z1_KEY:'do-not-return-this-api-key'})}));assert.equal(response.status,200);
 const next=createGateway(config,{redisFactory:()=>redis});const result=await next(authed('/api/settings'));assert.deepEqual(await result.json(),{configured:{yandex:false,z1:true}});
 assert.ok(!JSON.stringify([...redis.data.values()]).includes('do-not-return-this-api-key'));
});
test('cron requires its secret, writes a durable snapshot and cache prevents duplicate source reads',async()=>{
 const redis=memoryRedis(),handle=createGateway({...config,Z1_KEY:'test-z1'},{redisFactory:()=>redis});
 assert.equal((await handle(request('/api/cron'))).status,401);
 const original=globalThis.fetch;let calls=0;
 globalThis.fetch=async(url,options)=>{assert.equal(String(url),'https://z1y1x1.ru/api/v2');calls++;const action=new URLSearchParams(options.body).get('action');if(action==='balance')return Response.json({balance:10});if(action==='pf_monitors')return Response.json({monitors:[{monitor:1,reserve:20}]});return Response.json({orders:[{id:1,monitor:action==='pf_orders'?1:null,charge:action==='pf_orders'?30:40,created_at:'2026-11-30',currency:'RUB'}]})};
 try{
 const result=await handle(request('/api/cron',{headers:{authorization:'Bearer '+config.CRON_SECRET}}));assert.equal(result.status,200);assert.equal((await result.json()).ok,true);
 assert.ok(redis.data.has(redis.key('snapshot')));assert.equal(calls,4);
 const next=createGateway({...config,Z1_KEY:'test-z1'},{redisFactory:()=>redis});const response=await next(authed('/api/data'));assert.equal(response.status,200);const payload=await response.json();assert.equal(payload.reconciliation.accountedFunds,100);assert.equal(calls,4);
 assert.ok(!redis.data.has(redis.key('sync-lock')));
 }finally{globalThis.fetch=original}
});
test('root rewrite reaches the same protected application without exposing source',async()=>{
 const handle=createGateway(config,{redisFactory:()=>memoryRedis()});
 const response=await handle(authed('/api/index?__route=/'));assert.equal(response.status,200);const text=await response.text();assert.ok(text.includes('Доходы − расходы'));assert.ok(text.includes('action="/logout"'));assert.ok(!text.includes('ChatGPT'));
 assert.equal((await handle(authed('/api/index?__route=//attacker.example'))).status,421);
 assert.equal((await handle(new Request('https://attacker.example/',{headers:{cookie:session()}}))).status,421);
});
test('production and preview stores are separated',()=>{
 const production=createRedis(config),preview=createRedis({...config,VERCEL_ENV:'preview',VERCEL_GIT_COMMIT_REF:'feature'});
 assert.notEqual(production.key('snapshot'),preview.key('snapshot'));
});
test('setup and logout behavior fail closed',async()=>{
 const invalid=createGateway({...config,APP_PASSWORD:'replace_me'},{redisFactory:()=>memoryRedis()});assert.equal((await invalid(request('/'))).status,503);
 const handle=createGateway(config,{redisFactory:()=>memoryRedis()});assert.equal((await handle(authed('/logout'))).status,405);const result=await handle(authed('/logout',{method:'POST',headers:{origin:'https://panel.example'}}));assert.equal(result.status,303);assert.match(result.headers.get('set-cookie'),/Max-Age=0/);
});
