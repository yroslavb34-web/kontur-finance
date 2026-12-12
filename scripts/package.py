"""Package the deployable project and Telegram service without local state."""
from pathlib import Path
import hashlib
import zipfile
root=Path(__file__).resolve().parents[1]
target=root.parent/'kontur-vercel-ready.zip'
files=['package.json','package-lock.json','vercel.json','.gitignore','.vercelignore','.env.example','README.md','START-HERE-RU.md','DEPLOYMENT-CHECK.md']
for folder in ['api','lib','scripts','tests','deploy','public','tools','telegram-relay']:
    files.extend(str(p.relative_to(root)) for p in (root/folder).rglob('*') if p.is_file() and not any(part in {'.venv','__pycache__','state','node_modules','.local','.git','.vercel'} or part.endswith('.pyc') or (part.startswith('.env') and part!='.env.example') for part in p.relative_to(root).parts))
with zipfile.ZipFile(target,'w',zipfile.ZIP_DEFLATED) as archive:
    for name in sorted(files): archive.write(root/name,name)
with zipfile.ZipFile(target) as archive:
    assert archive.testzip() is None
    assert 'telegram-relay/app.py' in archive.namelist()
    assert 'Telegram api_id' in archive.read('lib/worker.js').decode()
digest=hashlib.sha256(target.read_bytes()).hexdigest()
Path(str(target)+'.sha256').write_text(digest+'  '+target.name+'\n')
print(f'Archive verified: {len(files)} files, {target.stat().st_size} bytes')
