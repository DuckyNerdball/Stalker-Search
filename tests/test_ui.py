"""Local HTTP regression checks. Run cargo build, then python -m unittest discover -s tests."""
import http.client
import json
import re
from pathlib import Path
import socket
import subprocess
import time
import unittest


class UiServerTests(unittest.TestCase):
    def setUp(self):
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            self.port = reservation.getsockname()[1]
        binary = Path(__file__).resolve().parents[1] / 'target/debug/stalker-search'
        self.server = subprocess.Popen(
            [str(binary), 'ui', '--no-open', '--port', str(self.port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(self.stop_server)
        for _ in range(100):
            try:
                _, html = self.request('GET', '/')
                self.token = re.search(r'name="stalker-session-token" content="([a-f0-9]+)"', html).group(1)
                return
            except OSError:
                if self.server.poll() is not None:
                    self.fail('UI server exited during startup')
                time.sleep(.05)
        self.fail('UI server did not start')

    def stop_server(self):
        if self.server.poll() is None:
            self.server.terminate()
        self.server.wait(timeout=5)

    def request(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        try:
            auth = {'X-Stalker-Token': self.token} if hasattr(self, 'token') else {}
            auth.update(headers or {})
            connection.request(method, path, body, auth)
            response = connection.getresponse()
            return response.status, response.read().decode()
        finally:
            connection.close()

    def test_busy_bridge_does_not_leave_scan_active(self):
        with socket.socket() as blocker:
            blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            blocker.bind(('127.0.0.1', 60067))
            blocker.listen()
            for _ in range(2):
                status, body = self.request('POST', '/api/scan', json.dumps({
                    'name': 'Synthetic Test Person', 'browser_mode': 'open_google'}))
                self.assertEqual(status, 400)
                self.assertIn('Failed to bind', body)
                _, body = self.request('GET', '/api/status')
                self.assertFalse(json.loads(body)['active'])

    def test_foreign_origin_and_missing_token_cannot_stop_or_quit(self):
        for path in ['/api/stop', '/api/quit', '/api/clean', '/api/ui_closed']:
            status, _ = self.request('POST', path, '', {'Origin': 'https://untrusted.example'})
            self.assertEqual(status, 403)
            status, _ = self.request('POST', path, '', {'X-Stalker-Token': ''})
            self.assertEqual(status, 403)
        self.assertIsNone(self.server.poll())
        self.assertEqual(self.request('POST', '/api/stop')[0], 200)

    def test_session_discovery_requires_companion_header_and_trusted_origin(self):
        self.assertEqual(self.request('GET', '/api/session', headers={'X-Stalker-Token': ''})[0], 403)
        self.assertEqual(self.request('GET', '/api/session', headers={
            'X-Stalker-Companion': '1', 'Origin': 'https://untrusted.example'})[0], 403)
        status, body = self.request('GET', '/api/session', headers={'X-Stalker-Companion': '1'})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)['token'], self.token)
        self.assertEqual(self.request('GET', '/', headers={'Host': 'attacker.example'})[0], 403)



if __name__ == '__main__':
    unittest.main()
