import { createHash } from 'node:crypto';

const CAS = `-- kontur:cas
local current = redis.call('GET', KEYS[1])
if (ARGV[1] == '0' and not current) or (ARGV[1] == '1' and current == ARGV[2]) then
  redis.call('SET', KEYS[1], ARGV[3])
  return 1
end
return 0`;
export const RELEASE_LOCK = `-- kontur:release
if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end
return 0`;
export const RATE_LIMIT = `-- kontur:rate
local count = redis.call('INCR', KEYS[1])
if count == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return count`;

export function createRedis(config, fetcher = fetch) {
  const endpoint = config.UPSTASH_REDIS_REST_URL;
  if (!endpoint || !config.UPSTASH_REDIS_REST_TOKEN) throw new Error('Redis is not configured');
  const parsed = new URL(endpoint);
  if (parsed.protocol !== 'https:' || !parsed.hostname.endsWith('.upstash.io') || parsed.username || parsed.password || parsed.search || parsed.hash) throw new Error('Invalid Upstash REST URL');
  let prefix = config.STORAGE_PREFIX || 'kontur:v1';
  if (config.VERCEL_ENV === 'preview') prefix += ':preview:' + createHash('sha256').update(config.VERCEL_GIT_COMMIT_REF || config.VERCEL_URL || 'preview').digest('hex').slice(0,20);
  return {
    key: name => prefix + ':' + name,
    async command(command) {
      let response;
      try {
        response = await fetcher(endpoint, { method:'POST', headers:{ Authorization:'Bearer ' + config.UPSTASH_REDIS_REST_TOKEN, 'Content-Type':'application/json' }, body:JSON.stringify(command), signal:AbortSignal.timeout(10000), cache:'no-store' });
      } catch { throw new Error('Хранилище временно недоступно. Повторите позже.'); }
      if (!response.ok) throw new Error('Хранилище вернуло ошибку HTTP ' + response.status);
      const payload = await response.json();
      if (payload.error) throw new Error('Не удалось выполнить операцию с хранилищем.');
      return payload.result;
    }
  };
}

// A fresh adapter is created per request. Compare-and-set protects settings and
// the funding journal from concurrent writes in different function instances.
export function createBucket(redis) {
  const expected = new Map();
  return {
    async get(name) {
      const key = redis.key('object:' + name);
      const raw = await redis.command(['GET', key]);
      expected.set(key, raw);
      if (raw == null) return null;
      return { json: async () => JSON.parse(raw) };
    },
    async put(name, value) {
      const key = redis.key('object:' + name);
      if (!expected.has(key)) expected.set(key, await redis.command(['GET', key]));
      const old = expected.get(key);
      const written = await redis.command(['EVAL', CAS, 1, key, old == null ? '0' : '1', old ?? '', value]);
      if (written !== 1) {
        const error = new Error('Данные изменились в другом запросе. Обновите страницу.');
        error.code = 'WRITE_CONFLICT';
        throw error;
      }
      expected.set(key, value);
    }
  };
}
