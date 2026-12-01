import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
export const COOKIE = 'kontur_session';
const SESSION_SECONDS = 7 * 24 * 60 * 60;
const digest = value => createHash('sha256').update(String(value)).digest();
export function equalSecret(a, b) { return timingSafeEqual(digest(a ?? ''), digest(b ?? '')); }
function signingKey(config) {
  return createHmac('sha256', config.CONFIG_ENCRYPTION_KEY).update('kontur-session-v1:' + config.APP_PASSWORD).digest();
}
export function issueSession(config, now = Date.now()) {
  const payload = Math.floor(now / 1000) + SESSION_SECONDS + '.' + randomBytes(24).toString('base64url');
  return payload + '.' + createHmac('sha256', signingKey(config)).update(payload).digest('base64url');
}
export function validSession(request, config, now = Date.now()) {
  const cookies = request.headers.get('cookie') || '';
  const token = cookies.split(';').map(x=>x.trim()).find(x=>x.startsWith(COOKIE+'='))?.slice(COOKIE.length+1);
  if (!token || token.length > 240) return false;
  const parts = token.split('.');
  if (parts.length !== 3 || !/^\d+$/.test(parts[0]) || !/^[\w-]{20,}$/.test(parts[1])) return false;
  const expires = Number(parts[0]);
  if (expires <= Math.floor(now/1000) || expires > Math.floor(now/1000) + SESSION_SECONDS + 60) return false;
  const signature = createHmac('sha256', signingKey(config)).update(parts[0]+'.'+parts[1]).digest('base64url');
  return equalSecret(signature, parts[2]);
}
export function sessionCookie(token, secure = true) {
  return COOKIE + '=' + token + '; HttpOnly; SameSite=Strict; Path=/; Max-Age=' + SESSION_SECONDS + (secure ? '; Secure' : '');
}
export function clearedCookie(secure = true) {
  return COOKIE + '=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0' + (secure ? '; Secure' : '');
}
export function validateConfig(config) {
  if (!config.APP_PASSWORD || config.APP_PASSWORD.length < 12 || config.APP_PASSWORD.startsWith('replace_')) return 'Задайте APP_PASSWORD: пароль входа длиной не менее 12 символов.';
  const value = config.CONFIG_ENCRYPTION_KEY || '';
  if (!/^[A-Za-z0-9+/]{43}=$/.test(value) || Buffer.from(value,'base64').length !== 32) return 'Задайте CONFIG_ENCRYPTION_KEY: 32 случайных байта в Base64.';
  if (!config.UPSTASH_REDIS_REST_URL || !config.UPSTASH_REDIS_REST_TOKEN || config.UPSTASH_REDIS_REST_TOKEN.startsWith('replace_')) return 'Подключите Upstash Redis и задайте REST URL и read/write token.';
  if (!config.CRON_SECRET || config.CRON_SECRET.length < 16 || config.CRON_SECRET.startsWith('replace_')) return 'Задайте CRON_SECRET: случайный секрет длиной не менее 16 символов.';
  return null;
}
export const LOGIN_HTML = `<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="theme-color" content="#0c100f"><title>Вход · Контур</title><style>:root{color-scheme:dark}*{box-sizing:border-box}body{margin:0;min-height:100dvh;background:#0c100f;color:#f0f3ed;font:16px -apple-system,BlinkMacSystemFont,Arial,sans-serif;display:grid;place-items:center;padding:24px}.card{width:100%;max-width:420px;padding:32px;background:#141917;border:1px solid #29302b;border-radius:20px}.brand{color:#b9f574;font-size:30px;font-weight:700}h1{font-size:24px;margin-top:30px}p,label{color:#a7b3a5;line-height:1.6}label{display:block;margin-bottom:8px}input,button{width:100%;font:inherit;padding:15px;border-radius:10px;border:1px solid #35442d}input{background:#0c100f;color:#fff}button{background:#b9f574;color:#152017;font-weight:700;margin-top:18px;cursor:pointer}input:focus-visible,button:focus-visible{outline:2px solid #b9f574;outline-offset:3px}.error{color:#f3b59b;font-size:14px}</style></head><body><main class="card"><div class="brand">контур</div><h1>Вход в личную панель</h1><p>Доходы, расходы и результат ваших каналов.</p><form method="post" action="/login"><label for="password">Пароль сайта</label><input id="password" name="password" type="password" autocomplete="current-password" required minlength="12" autofocus><button type="submit">Войти</button></form><!--ERROR--></main></body></html>`;
