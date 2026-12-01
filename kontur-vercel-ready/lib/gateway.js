import { createHash, randomUUID } from 'node:crypto';
import worker, { readSecrets, readFunding, sealSecrets, openSecrets } from './worker.js';
import { createRedis, createBucket, RELEASE_LOCK, RATE_LIMIT } from './storage.js';
import { LOGIN_HTML, equalSecret, validSession, issueSession, sessionCookie, clearedCookie, validateConfig } from './auth.js';

const OWNER = 'vercel-owner';
const CACHE_MS = 300000;
const json = (value,status=200) => new Response(JSON.stringify(value),{status,headers:{'Content-Type':'application/json; charset=utf-8'}});
const html = (value,status=200) => new Response(value,{status,headers:{'Content-Type':'text/html; charset=utf-8'}});
const redirect = (path,cookie) => new Response(null,{status:303,headers:{Location:path,...(cookie?{'Set-Cookie':cookie}:{})}});
const hash = text => createHash('sha256').update(text).digest('hex');

function protect(response) {
  const headers = new Headers(response.headers);
  headers.set('Cache-Control','private, no-store');
  headers.set('Vercel-CDN-Cache-Control','no-store');
  headers.set('X-Content-Type-Options','nosniff');
  headers.set('Referrer-Policy','same-origin');
  headers.set('X-Frame-Options','DENY');
  headers.set('Permissions-Policy','camera=(), microphone=(), geolocation=()');
  return new Response(response.body,{status:response.status,headers});
}
function trustedURL(request, config) {
  const url = new URL(request.url);
  const allowed = new Set();
  for(const name of ['APP_ORIGIN','VERCEL_PROJECT_PRODUCTION_URL','VERCEL_URL']) {
    if(config[name]) {
      const origin = new URL(config[name].includes('://')?config[name]:'https://'+config[name]);
      allowed.add(origin.origin);
    }
  }
  if(!config.VERCEL && ['localhost','127.0.0.1'].includes(url.hostname)) allowed.add(url.origin);
  if(!allowed.has(url.origin)) throw new Error('UNTRUSTED_ORIGIN');
  const route = url.searchParams.get('__route');
  if(route != null) {
    if(!/^\/(?:[A-Za-z0-9._/-]*)$/.test(route) || route.includes('..') || route.startsWith('//')) throw new Error('INVALID_PATH');
    url.pathname = route;
    url.searchParams.delete('__route');
  }
  return url;
}
function runtimeEnv(config,redis) {
  return {
    CONFIG_ENCRYPTION_KEY: config.CONFIG_ENCRYPTION_KEY,
    YANDEX_TOKEN: config.YANDEX_TOKEN,
    Z1_KEY: config.Z1_KEY,
    YANDEX_REVENUE_FIELD: config.YANDEX_REVENUE_FIELD,
    BUCKET: createBucket(redis)
  };
}
function internalRequest(url, method='GET', body, originalHeaders) {
  const headers = new Headers(originalHeaders);
  // User supplied platform identity headers are never used for authorization.
  for(const key of [...headers.keys()]) if(key.startsWith('oai-') || ['cookie','authorization','host','content-length','x-forwarded-host','x-forwarded-proto'].includes(key)) headers.delete(key);
  headers.set('oai-authenticated-user-id',OWNER);
  return new Request(url,{method,headers,...(body===undefined?{}:{body})});
}
async function readSnapshot(redis,env) {
  const text = await redis.command(['GET',redis.key('snapshot')]);
  if(text == null) return null;
  return openSecrets(JSON.parse(text),env,OWNER+':snapshot');
}
async function writeSnapshot(redis,env,value) {
  const record = await sealSecrets(value,env,OWNER+':snapshot');
  await redis.command(['SET',redis.key('snapshot'),JSON.stringify(record)]);
}
async function sync(url,config,redis,env) {
  const id = randomUUID();
  const locked = await redis.command(['SET',redis.key('sync-lock'),id,'NX','EX',75]);
  if(locked !== 'OK') {
    const error = new Error('Синхронизация уже идёт. Повторите через несколько секунд.');
    error.status = 409;
    throw error;
  }
  try {
    const before = (await readSecrets(env,OWNER)).revision;
    const endpoint = new URL('/api/data?refresh=1',url.origin);
    const response = await worker.fetch(internalRequest(endpoint),env);
    if(!response.ok) throw new Error('Не удалось получить статистику. Проверьте подключение источников.');
    const data = await response.json();
    const after = (await readSecrets(env,OWNER)).revision;
    if(before !== after) throw new Error('Настройки изменились во время синхронизации. Нажмите «Обновить» ещё раз.');
    await writeSnapshot(redis,env,{revision:after,savedAt:Date.now(),data});
    return data;
  } finally {
    await redis.command(['EVAL',RELEASE_LOCK,1,redis.key('sync-lock'),id]).catch(()=>{});
  }
}

// Dependency injection is used only by tests. Production uses the actual Redis
// REST service and the authenticated financial connector above.
export function createGateway(config,options={}) {
  const redisFactory = options.redisFactory || (()=>createRedis(config));
  return async request => {
    let url;
    try { url = trustedURL(request,config); }
    catch { return protect(json({error:'Недопустимый адрес сайта. Проверьте APP_ORIGIN.'},421)); }
    const secure = url.protocol === 'https:';
    if(url.pathname==='/robots.txt' && request.method==='GET') return protect(new Response('User-agent: *\nDisallow: /\n',{headers:{'Content-Type':'text/plain; charset=utf-8'}}));
    const setupError = validateConfig(config);
    if(url.pathname === '/health' && request.method === 'GET') return protect(json({ok:!setupError},setupError?503:200));
    if(setupError) return protect(html('<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Настройка · Контур</title><body style="font:18px system-ui;max-width:680px;margin:80px auto;padding:24px"><h1>Завершите настройку хостинга</h1><p>'+setupError+'</p><p>Инструкция находится в START-HERE-RU.md. После изменения переменных Vercel выполните Redeploy.</p></body></html>',503));
    if(url.pathname === '/login' && request.method === 'GET') return protect(html(LOGIN_HTML));
    try {
      const redis = redisFactory();
      const env = runtimeEnv(config,redis);
      if(url.pathname === '/api/cron') {
        if(request.method!=='GET') return protect(json({error:'Метод не поддерживается'},405));
        if(!config.CRON_SECRET || config.CRON_SECRET.length<16 || !equalSecret(request.headers.get('authorization'),'Bearer '+config.CRON_SECRET)) return protect(json({error:'Unauthorized'},401));
        const data = await sync(url,config,redis,env);
        return protect(json({ok:true,at:data.at,sourceErrors:Object.keys(data.errors||{}),configured:data.configured}));
      }
      if(url.pathname === '/login') {
        if(request.method!=='POST') return protect(json({error:'Метод не поддерживается'},405));
        if(request.headers.get('origin')!==url.origin) return protect(json({error:'Недопустимый источник запроса'},403));
        if(!(request.headers.get('content-type')||'').startsWith('application/x-www-form-urlencoded')) return protect(json({error:'Неподдерживаемый формат формы'},415));
        const address = request.headers.get('x-vercel-forwarded-for') || 'local';
        const count = await redis.command(['EVAL',RATE_LIMIT,1,redis.key('login:'+hash(address)),300]);
        const total = await redis.command(['EVAL',RATE_LIMIT,1,redis.key('login:all'),300]);
        if(count>10 || total>50) return protect(html(LOGIN_HTML.replace('<!--ERROR-->','<p class="error">Слишком много попыток. Повторите через 5 минут.</p>'),429));
        const text = await request.text();
        if(text.length>4096) return protect(json({error:'Слишком большой запрос'},413));
        const password = new URLSearchParams(text).get('password') || '';
        if(!equalSecret(password,config.APP_PASSWORD)) return protect(html(LOGIN_HTML.replace('<!--ERROR-->','<p class="error">Неверный пароль.</p>'),401));
        return protect(redirect('/',sessionCookie(issueSession(config),secure)));
      }
      if(!validSession(request,config)) return protect(url.pathname.startsWith('/api/')?json({error:'Войдите на сайт, чтобы открыть панель.'},401):redirect('/login'));
      if(url.pathname === '/logout') {
        if(request.method!=='POST') return protect(json({error:'Метод не поддерживается'},405));
        if(request.headers.get('origin')!==url.origin) return protect(json({error:'Недопустимый источник запроса'},403));
        return protect(redirect('/login',clearedCookie(secure)));
      }
      if(!['GET','POST'].includes(request.method)) return protect(json({error:'Метод не поддерживается'},405));
      if(request.method==='POST' && request.headers.get('origin')!==url.origin) return protect(json({error:'Недопустимый источник запроса'},403));
      if(url.pathname === '/api/data') {
        if(request.method!=='GET') return protect(json({error:'Метод не поддерживается'},405));
        const snapshot = await readSnapshot(redis,env);
        const revision = (await readSecrets(env,OWNER)).revision;
        const fresh = snapshot && snapshot.revision===revision && Date.now()-snapshot.savedAt<CACHE_MS;
        const data = fresh&&!url.searchParams.has('refresh')?snapshot.data:await sync(url,config,redis,env);
        return protect(json({...data,funding:await readFunding(env,OWNER)}));
      }
      let body;
      if(request.method==='POST') {
        if(Number(request.headers.get('content-length'))>16000) return protect(json({error:'Слишком большой запрос'},413));
        body = await request.text();
        if(Buffer.byteLength(body,'utf8')>16000) return protect(json({error:'Слишком большой запрос'},413));
      }
      const response = await worker.fetch(internalRequest(url,request.method,body,request.headers),env);
      if(url.pathname==='/api/settings' && request.method==='POST' && response.ok) await redis.command(['DEL',redis.key('snapshot')]);
      return protect(response);
    } catch(error) {
      return protect(json({error:error.status===409?error.message:'Не удалось обработать запрос. Проверьте настройки хранилища и повторите позже.'},error.status===409?409:503));
    }
  };
}
