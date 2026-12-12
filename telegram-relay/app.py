"""Single-owner HTTP bridge to Telegram's user API. No Bot API or scraping."""
import asyncio
import hmac
import json
import os
import secrets
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.fernet import Fernet
from fastapi import FastAPI, HTTPException, Request
from telethon import TelegramClient, errors, utils
from telethon.sessions import StringSession

TOKEN = os.environ.get('RELAY_TOKEN', '')
KEY = os.environ.get('RELAY_ENCRYPTION_KEY', '')
STATE = Path(os.environ.get('RELAY_STATE_DIR', './state'))
STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
if len(TOKEN) < 32 or not KEY:
    raise RuntimeError('Set RELAY_TOKEN (32+ characters) and RELAY_ENCRYPTION_KEY (Fernet key)')
CIPHER = Fernet(KEY.encode())
LOCK = asyncio.Lock()
PENDING = {}
CLIENT = None
STARTS = []


def load_record():
    path = STATE / 'session.enc'
    return json.loads(CIPHER.decrypt(path.read_bytes())) if path.exists() else None


def save_record(record):
    path = STATE / 'session.enc.tmp'
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(CIPHER.encrypt(json.dumps(record).encode()))
    path.replace(STATE / 'session.enc')


async def connected():
    global CLIENT
    if CLIENT is None:
        record = load_record()
        if not record:
            raise HTTPException(409, 'Сначала войдите в Telegram через настройки приложения.')
        CLIENT = TelegramClient(StringSession(record['session']), record['apiId'], record['apiHash'], connection_retries=1, request_retries=0, flood_sleep_threshold=0)
        await CLIENT.connect()
    if not CLIENT.is_connected():
        await CLIENT.connect()
    if not await CLIENT.is_user_authorized():
        raise HTTPException(409, 'Сессия Telegram отозвана. Войдите заново.')
    return CLIENT


@asynccontextmanager
async def lifespan(app):
    yield
    if CLIENT is not None:
        await CLIENT.disconnect()
    for item in PENDING.values():
        await item['client'].disconnect()


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


@app.middleware('http')
async def guard(request: Request, call_next):
    from fastapi.responses import JSONResponse
    if not hmac.compare_digest(request.headers.get('authorization', ''), 'Bearer ' + TOKEN):
        return JSONResponse({'detail': 'Unauthorized'}, status_code=401)
    if request.method != 'POST':
        return JSONResponse({'detail': 'POST required'}, status_code=405)
    body = await request.body()
    if len(body) > 16000:
        return JSONResponse({'detail': 'Request too large'}, status_code=413)
    try:
        response = await asyncio.wait_for(call_next(request), timeout=24)
    except asyncio.TimeoutError:
        return JSONResponse({'detail': 'Telegram не ответил вовремя. Повторите обновление.'}, status_code=504)
    response.headers['Cache-Control'] = 'no-store'
    return response


@app.exception_handler(errors.RPCError)
async def rpc_error(request, error):
    from fastapi.responses import JSONResponse
    if isinstance(error, errors.FloodWaitError):
        message = f'Telegram ограничил запросы. Повторите через {error.seconds} сек.'
    elif isinstance(error, (errors.PhoneCodeInvalidError, errors.PhoneCodeExpiredError)):
        message = 'Неверный или просроченный код Telegram. Проверьте код или запросите новый.'
    elif isinstance(error, errors.PasswordHashInvalidError):
        message = 'Неверный пароль двухэтапной проверки.'
    else:
        message = 'Telegram отклонил запрос. Проверьте данные входа и доступ аккаунта к каналу.'
    return JSONResponse({'detail': message}, status_code=400)


@app.exception_handler(ValueError)
async def value_error(request, error):
    from fastapi.responses import JSONResponse
    return JSONResponse({'detail': 'Канал не найден. Проверьте адрес и доступ аккаунта к каналу.'}, status_code=400)


@app.post('/auth/start')
async def auth_start(data: dict):
    global STARTS
    async with LOCK:
        STARTS = [t for t in STARTS if t > time.time() - 600]
        if len(STARTS) >= 3:
            raise HTTPException(429, 'Код уже запрашивался несколько раз. Повторите через 10 минут.')
        try:
            api_id = int(data.get('apiId', 0))
        except (ValueError, TypeError):
            raise HTTPException(400, 'Проверьте api_id')
        api_hash, phone = data.get('apiHash', ''), data.get('phone', '')
        import re
        if not isinstance(api_hash, str) or not isinstance(phone, str):
            raise HTTPException(400, 'Проверьте api_hash и телефон')
        if api_id <= 0 or not re.fullmatch(r'[a-fA-F0-9]{32}', api_hash) or not re.fullmatch(r'\+[0-9]{7,16}', phone):
            raise HTTPException(400, 'Проверьте api_id, api_hash и телефон в формате +79991234567')
        for item in list(PENDING.values()):
            await item['client'].disconnect()
        PENDING.clear()
        client = TelegramClient(StringSession(), api_id, api_hash, connection_retries=1, request_retries=0, flood_sleep_threshold=0)
        try:
            await client.connect()
            STARTS.append(time.time())
            sent = await client.send_code_request(phone)
        except BaseException:
            await client.disconnect()
            raise
        login_id = secrets.token_urlsafe(24)
        PENDING[login_id] = {'client': client, 'apiId': api_id, 'apiHash': api_hash, 'phone': phone, 'hash': sent.phone_code_hash, 'expires': time.time()+600, 'attempts': 0, 'needPassword': False}
        return {'loginId': login_id, 'codeSent': True}


@app.post('/auth/complete')
async def auth_complete(data: dict):
    global CLIENT
    async with LOCK:
        item = PENDING.get(data.get('loginId', ''))
        if not item or item['expires'] < time.time() or item['attempts'] >= 5:
            raise HTTPException(400, 'Запрос входа истёк. Запросите новый код.')
        item['attempts'] += 1
        client = item['client']
        try:
            if item['needPassword']:
                await client.sign_in(password=str(data.get('password', '')))
            else:
                await client.sign_in(phone=item['phone'], code=str(data.get('code', '')).replace(' ', ''), phone_code_hash=item['hash'])
        except errors.SessionPasswordNeededError:
            item['needPassword'] = True
            return {'needPassword': True}
        if not await client.is_user_authorized():
            raise HTTPException(400, 'Вход не завершён')
        save_record({'apiId': item['apiId'], 'apiHash': item['apiHash'], 'session': client.session.save()})
        if CLIENT is not None:
            await CLIENT.disconnect()
        CLIENT = client
        PENDING.clear()
        return {'authorized': True}


@app.post('/status')
async def status():
    async with LOCK:
        await connected()
        return {'authorized': True}


@app.post('/channels')
async def admin_channels():
    async with LOCK:
        client = await connected()
        me = await client.get_me()
        channels, scanned, partial = [], 0, False
        async for dialog in client.iter_dialogs(limit=501):
            scanned += 1
            if scanned > 500:
                partial = True
                break
            entity = dialog.entity
            if not getattr(entity, 'broadcast', False):
                continue
            if not (getattr(entity, 'creator', False) or getattr(entity, 'admin_rights', None)):
                continue
            permissions = await client.get_permissions(entity, 'me')
            if not (permissions.is_admin or permissions.is_creator):
                continue
            aliases = [u.username for u in getattr(entity, 'usernames', []) or [] if getattr(u, 'active', False)]
            username = getattr(entity, 'username', None)
            if username and username not in aliases:
                aliases.append(username)
            channels.append({'id': str(utils.get_peer_id(entity)), 'title': entity.title, 'username': username, 'usernames': aliases, 'isAdmin': True})
        return {'accountId': str(me.id), 'channels': channels, 'partial': partial}


@app.post('/snapshot')
async def snapshot(data: dict):
    async with LOCK:
        client = await connected()
        channel = data.get('channel')
        if not isinstance(channel, str) or len(channel) > 120:
            raise HTTPException(400, 'Проверьте канал')
        if channel.lstrip('-').isdigit():
            channel = int(channel)
        try:
            entity = await client.get_entity(channel)
        except ValueError:
            if not isinstance(channel, int):
                raise
            await client.get_dialogs(limit=500)
            entity = await client.get_entity(channel)
        if not getattr(entity, 'broadcast', False):
            raise HTTPException(400, 'Нужен Telegram-канал с просмотрами постов, а не группа.')
        permissions = await client.get_permissions(entity, 'me')
        if not (permissions.is_admin or permissions.is_creator):
            raise HTTPException(403, 'У аккаунта Telegram нет прав администратора этого канала.')
        me = await client.get_me()
        limit = max(1, min(10000, int(data.get('limit', 10000))))
        cutoff = datetime.now(timezone.utc) - timedelta(days=30)
        posts, scanned, partial = [], 0, False
        async for message in client.iter_messages(entity, limit=limit):
            if message.date < cutoff:
                break
            scanned += 1
            if message.views is not None:
                posts.append({'id': message.id, 'publishedAt': message.date.isoformat(), 'text': (message.message or '')[:4000], 'views': message.views, 'media': type(message.media).__name__ if getattr(message, 'media', None) else None})
            if scanned == limit:
                partial = True
        # Reading history does not call readHistory or increment view counters.
        return {'posts': posts, 'partial': partial, 'lookbackDays': 30, 'isAdmin': True, 'channelId': str(utils.get_peer_id(entity)), 'accountId': str(me.id)}
