"""Demo isolation integration tests run in separate Python processes."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

class DemoIsolationTests(unittest.TestCase):
    def run_script(self, source, demo, normal_path):
        env = dict(os.environ, HONEYNET_DEMO="1" if demo else "0",
                   HONEYPOT_DB_PATH=str(normal_path), HONEYPOT_DATA_DIR=str(normal_path.parent),
                   HONEYPOT_LOGS_DIR=str(normal_path.parent), HONEYPOT_MODEL_PATH=str(normal_path.parent / "real-model"),
                   HONEYPOT_HMAC_KEY_PATH=str(normal_path.parent / "real-key"), COWRIE_LOG_PATH=str(normal_path.parent / "real-log"))
        proc = subprocess.run([sys.executable, "-c", source], env=env, capture_output=True, text=True, timeout=90)
        self.assertEqual(proc.returncode, 0, proc.stderr[-4000:])

    def test_demo_seed_and_normal_path_untouched(self):
        with tempfile.TemporaryDirectory() as directory:
            normal = Path(directory) / "normal.db"
            normal.write_bytes(b"operational sentinel")
            self.run_script("""
from config import DB_PATH, DEMO_ROOT, DATA_DIR, MODEL_PATH, HMAC_KEY_PATH, COWRIE_LOG_PATH
from src.demo_data import seed_demo, demo_accounts
from database import get_connection
from src.api import app
from fastapi.testclient import TestClient
import os
from pathlib import Path
assert DB_PATH != Path(os.environ['HONEYPOT_DB_PATH'])
assert all(p.is_relative_to(DEMO_ROOT) for p in (DB_PATH, DATA_DIR, MODEL_PATH, HMAC_KEY_PATH, COWRIE_LOG_PATH))
seed_demo()
seed_demo()
with get_connection(DB_PATH) as conn:
    assert conn.execute('SELECT COUNT(*) FROM operators').fetchone()[0] == 3
    assert conn.execute('SELECT COUNT(*) FROM sessions').fetchone()[0] == 12
# Use a loopback test client host if the installed Starlette version supports it.
client = TestClient(app, base_url='http://127.0.0.1:8003', client=('127.0.0.1', 50000))
assert client.get('/api/health').json()['demo_mode'] is True
for account in demo_accounts():
    res = client.post('/api/auth/login', json={'username': account['username'], 'password': account['password']})
    assert res.status_code == 200, res.status_code
    assert 'set-cookie' not in res.headers
    token = res.json()['token']
    assert client.get('/api/auth/me', headers={'Authorization': 'Bearer ' + token}).status_code == 200
    assert client.get('/api/auth/me', headers={'Cookie': 'soc_session=' + token}).status_code == 401
assert client.get('/api/health', headers={'Host':'public.example'}).status_code == 403
""", True, normal)
            self.assertEqual(normal.read_bytes(), b"operational sentinel")
    
    def test_normal_mode_rejects_reserved_users_and_seed(self):
        with tempfile.TemporaryDirectory() as directory:
            normal = Path(directory) / "normal.db"
            self.run_script("""
from config import DB_PATH, DEMO_MODE
from database import init_runtime, get_connection, auth_db_path
from src.auth import create_operator, create_session, hash_password, validate_session
from src.demo_data import seed_demo, demo_accounts
from src.api import app
from fastapi.testclient import TestClient
assert not DEMO_MODE and demo_accounts() == []
init_runtime()
try:
    seed_demo()
except RuntimeError:
    pass
else:
    raise AssertionError('normal seed must fail')
for username in ('demo_viewer', 'demo_analyst', 'demo_admin'):
    try:
        create_operator(username, 'public-example-only', db_path=DB_PATH)
    except ValueError:
        pass
    else:
        raise AssertionError('reserved provisioning must fail')
client = TestClient(app)
assert client.get('/api/health').json()['demo_accounts'] == []
for username in ('demo_viewer', 'demo_analyst', 'demo_admin'):
    assert client.post('/api/auth/login', json={'username': username, 'password':'public-example-only'}).status_code == 401
with get_connection(auth_db_path(DB_PATH)) as conn:
    assert conn.execute('SELECT COUNT(*) FROM operators').fetchone()[0] == 0
    op = conn.execute("INSERT INTO operators(username,password_hash,role) VALUES(?,?,?)", ('demo_admin', hash_password('public-example-only'), 'admin')).lastrowid
    conn.commit()
assert validate_session(create_session(op, db_path=DB_PATH), db_path=DB_PATH) is None
assert client.post('/api/auth/login', json={'username':'demo_admin', 'password':'public-example-only'}).status_code == 401
""", False, normal)

if __name__ == "__main__":
    unittest.main()
