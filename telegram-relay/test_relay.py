import os, tempfile, unittest
from datetime import datetime, timezone
from unittest.mock import patch
from types import SimpleNamespace
from cryptography.fernet import Fernet
os.environ['RELAY_TOKEN']='test-secret-'*4
os.environ['RELAY_ENCRYPTION_KEY']=Fernet.generate_key().decode()
os.environ['RELAY_STATE_DIR']=tempfile.mkdtemp(prefix='kontur-relay-test-')
import app
from telethon.tl import types
from fastapi.testclient import TestClient
class FakeClient:
    def __init__(self,*args,**kwargs):
        self.session=SimpleNamespace(save=lambda:'SECRET_SESSION')
        self.authorized=False
        self.connected=False
    async def connect(self): self.connected=True
    async def disconnect(self): self.connected=False
    def is_connected(self): return self.connected
    async def is_user_authorized(self): return self.authorized
    async def send_code_request(self,phone): return SimpleNamespace(phone_code_hash='code-hash')
    async def sign_in(self,**kwargs):
        if 'password' not in kwargs: raise app.errors.SessionPasswordNeededError(request=None)
        self.authorized=True
    async def get_entity(self,channel): return types.Channel(id=1234567890,title='Example',photo=types.ChatPhotoEmpty(),date=datetime.now(timezone.utc),broadcast=True,creator=True)
    async def get_permissions(self,entity,who): return SimpleNamespace(is_admin=True,is_creator=False)
    async def get_me(self): return SimpleNamespace(id=42)
    async def iter_dialogs(self,**kwargs): yield SimpleNamespace(entity=await self.get_entity('@example'))
    async def iter_messages(self,entity,**kwargs):
        yield SimpleNamespace(id=1,date=datetime.now(timezone.utc),message='Test post',views=100)
class RelayTests(unittest.TestCase):
    def setUp(self):
        app.CLIENT=None
        app.PENDING.clear();app.STARTS.clear()
        self.client=TestClient(app.app)
        self.headers={'Authorization':'Bearer '+os.environ['RELAY_TOKEN']}
    def post(self,path,body): return self.client.post(path,json=body,headers=self.headers)
    def test_authentication(self):
        self.assertEqual(self.client.post('/status',json={}).status_code,401)
        self.assertEqual(self.client.get('/status',headers=self.headers).status_code,405)
    def test_login_password_encrypted_session_and_views(self):
        with patch.object(app,'TelegramClient',FakeClient):
            response=self.post('/auth/start',{'apiId':123,'apiHash':'a'*32,'phone':'+79991234567'})
            self.assertEqual(response.status_code,200,response.text)
            login_id=response.json()['loginId']
            response=self.post('/auth/complete',{'loginId':login_id,'code':'12345'})
            self.assertEqual(response.json(),{'needPassword':True})
            response=self.post('/auth/complete',{'loginId':login_id,'password':'test-2fa'})
            self.assertEqual(response.json(),{'authorized':True})
            self.assertNotIn(b'SECRET_SESSION',(app.STATE/'session.enc').read_bytes())
            self.assertEqual(app.load_record()['session'],'SECRET_SESSION')
            self.assertEqual(self.post('/snapshot',{'channel':'@example'}).json()['posts'][0]['views'],100)
    def test_only_admin_channels_are_returned(self):
        client=FakeClient();client.authorized=True;app.CLIENT=client
        result=self.post('/channels',{}).json()
        self.assertEqual(result['channels'][0]['id'],'-1001234567890')
        self.assertTrue(result['channels'][0]['isAdmin'])
    def test_revoked_admin_cannot_read_posts(self):
        client=FakeClient();client.authorized=True;app.CLIENT=client
        async def denied(entity,who): return SimpleNamespace(is_admin=False,is_creator=False)
        client.get_permissions=denied
        self.assertEqual(self.post('/snapshot',{'channel':'@example'}).status_code,403)
        self.assertEqual(self.post('/channels',{}).json()['channels'],[])
    def test_invalid_credentials_do_not_send_code(self):
        with patch.object(app,'TelegramClient',side_effect=AssertionError('Must not connect')):
            self.assertEqual(self.post('/auth/start',{'apiId':'invalid'}).status_code,400)
    def test_missing_login(self):
        self.assertEqual(self.post('/auth/complete',{'loginId':'unknown','code':'123'}).status_code,400)
if __name__=='__main__': unittest.main()
