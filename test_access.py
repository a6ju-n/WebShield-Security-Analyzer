import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from database import db


class AccessTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.enterContext(patch.object(db, "DB_PATH", str(Path(temp.name) / "test.db")))
        from app import app
        db.init_db()
        app.testing = True
        self.client = app.test_client()

    def submit(self, path, page=None, **data):
        html = self.client.get(page or path).data
        token = re.search(rb'name="csrf_token" value="([^"]+)"', html)[1].decode()
        return self.client.post(path, data=dict(data, csrf_token=token))

    def test_temporary_account(self):
        from werkzeug.security import generate_password_hash
        credentials = dict(username="temporary", password="test password")
        db.create_user("temporary", generate_password_hash(credentials["password"]), None,
                       expires_at=1000)
        with patch("app.time", return_value=999):
            self.assertEqual(self.submit("/login", **credentials).location, "/scan")
            self.assertEqual(self.client.get("/scan").status_code, 200)
        with patch("app.time", return_value=1000):
            self.assertEqual(self.client.get("/scan").location, "/login")
            self.assertIn(b"expired", self.submit("/login", **credentials).data)

    @patch("scanner.domain.requests.get")
    def test_domain_lookup(self, get):
        import requests
        for invalid in ["localhost", "127.0.0.1", "https://[", "https://user@example.com"]:
            self.assertIn(b'role="alert"', self.submit("/domain", domain=invalid).data)
        get.assert_not_called()
        record = {"ldhName": "EXAMPLE.CO.UK", "events": [
            {"eventAction": "expiration", "eventDate": "2099-05-06T01:00:00+01:00"}],
            "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [
                ["fn", {}, "text", "Test Registrar"]]]}]}
        get.return_value.json.return_value = record
        page = self.submit("/domain", domain="https://www.example.co.uk/private?code=secret")
        self.assertEqual(get.call_args.args[0], "https://rdap.org/domain/example.co.uk")
        for text in [b"2099-05-06 00:00 UTC", b"Test Registrar", b"parent domain", b"Not published"]:
            self.assertIn(text, page.data)
        get.return_value.status_code = 404
        self.assertIn(b"No public registration", self.submit("/domain", domain="example.com").data)
        get.side_effect = requests.Timeout()
        self.assertIn(b"unavailable", self.submit("/domain", domain="example.com").data)

    def test_public_access(self):
        self.assertIn(b'phishUrl', self.client.get('/').data)
        result = self.client.post('/api/phishing-check', json={'url':'https://example.com'})
        self.assertIn('indicators', result.json)
        for invalid in ['https://[', 42, '']:
            self.assertEqual(self.client.post('/api/phishing-check', json={'url': invalid}).status_code, 400)
        for path in ['/scan','/history','/dashboard','/report/1','/report/1/download']:
            self.assertEqual(self.client.get(path).location, '/login')
        for path in ['/scan','/history/clear','/history/1/delete']:
            self.assertEqual(self.client.post(path).location, '/login')

    def test_phone_registration(self):
        self.assertIn(b'type="tel"', self.client.get('/register').data)
        self.assertNotIn(b'type="tel"', self.client.get('/login').data)
        credentials = dict(username="testuser", password="a test password", confirm_password="a test password")
        for phone in ["", "1234", "1234567abc", "1" * 16]:
            response = self.submit('/register', phone=phone, **credentials)
            self.assertIn(b'Enter a phone number', response.data)
            self.assertIsNone(db.find_user("testuser"))
        self.submit('/register', phone="+1 (202) 555-0100", **credentials)
        self.assertEqual(db.find_user("testuser")["phone"], "+12025550100")

    def test_password_confirmation(self):
        register = self.client.get('/register').data
        login = self.client.get('/login').data
        for page in (register, login):
            self.assertIn(b'id="showPassword"', page)
        self.assertIn(b'name="confirm_password"', register)
        self.assertNotIn(b'name="confirm_password"', login)
        account = dict(username="newuser", phone="2025550103")
        for password, confirmation in [('abcdefg', 'abcdefg'), ('abcdefgh', 'abcdefgi'), ('abcdefgh', '')]:
            response = self.submit('/register', **account, password=password, confirm_password=confirmation)
            self.assertIn(b'role="alert"', response.data)
            self.assertIsNone(db.find_user("newuser"))
        response = self.submit('/register', **account, password="abcdefgh", confirm_password="abcdefgh")
        self.assertEqual(response.location, '/scan')

    def test_legacy_login(self):
        from werkzeug.security import generate_password_hash
        with db._connect() as conn:
            conn.execute("ALTER TABLE users DROP COLUMN phone")
            conn.execute("INSERT INTO users(username, password_hash) VALUES (?, ?)",
                         ("legacy", generate_password_hash("existing password")))
        db.init_db()
        self.assertIsNone(db.find_user("legacy")["phone"])
        response = self.submit('/login', username='legacy', password='existing password')
        self.assertEqual(response.location, '/scan')

    def test_accounts(self):
        credentials = dict(username="alice", password="a test password")
        self.assertEqual(self.submit('/register', phone='2025550101', **credentials,
                                     confirm_password=credentials['password']).location, '/scan')
        self.assertEqual(self.client.post('/scan').status_code, 400)
        self.assertEqual(self.submit('/scan', url='example.com').status_code, 400)
        result = dict(url='https://example.com', final_url='https://example.com',
                      hostname='example.com', score=95, risk='Low', status_code=200,
                      phishing=dict(score=0, level='Low', indicators=[]), passed=1,
                      warnings=0, failed=0, checks=[], ssl={}, headers={}, redirect_chain=[])
        with patch('app.run_scan', return_value=result), patch('app.lookup_domain', return_value={"error": "Unavailable"}):
            self.assertEqual(self.submit('/scan', url=result['url'], consent='1').location, '/report/1')
        self.assertIn(b'Domain details', self.client.get('/report/1').data)
        self.assertIn(b'example.com', self.client.get('/dashboard').data)
        self.submit('/logout', '/')
        self.assertEqual(self.client.get('/scan').location, '/login')
        self.assertIn(b'Incorrect', self.submit('/login', username='alice', password='wrong').data)
        self.submit('/register', username='bob', phone='2025550102', password='another password',
                    confirm_password='another password')
        self.assertNotIn(b'example.com', self.client.get('/history').data)
        for path in ['/report/1','/report/1/download']:
            self.assertEqual(self.client.get(path).status_code, 404)
        self.submit('/history/1/delete', '/history')
        self.submit('/history/clear', '/history')
        self.submit('/logout', '/')
        self.assertEqual(self.submit('/login', **credentials).location, '/scan')
        self.assertEqual(self.client.get('/report/1/download').json['url'], result['url'])
        self.assertIn('domain', self.client.get('/report/1/download').json)
