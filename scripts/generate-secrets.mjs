import { randomBytes } from 'node:crypto';
console.log('Скопируйте эти два значения в Vercel → Settings → Environment Variables.');
console.log('Не публикуйте их и не меняйте ключ шифрования после ввода API-ключей.\n');
console.log('CONFIG_ENCRYPTION_KEY=' + randomBytes(32).toString('base64'));
console.log('CRON_SECRET=' + randomBytes(32).toString('base64url'));
console.log('\nAPP_PASSWORD задайте отдельно: свой пароль сайта длиной не менее 12 символов.');
