"""Local HTTP regression checks. Run cargo build, then python -m unittest discover -s tests."""
import http.client
import json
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
                self.request('GET', '/api/status')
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
            connection.request(method, path, body, headers or {})
            response = connection.getresponse()
            return response.status, response.read().decode()
        finally:
            connection.close()

    def test_busy_bridge_does_not_leave_scan_active(self):
        with socket.socket() as blocker:
            blocker.bind(('127.0.0.1', 60067))
            blocker.listen()
            for _ in range(2):
                status, body = self.request('POST', '/api/scan', json.dumps({
                    'name': 'Synthetic Test Person', 'browser_mode': 'open_google'}))
                self.assertEqual(status, 400)
                self.assertIn('Failed to bind', body)
                _, body = self.request('GET', '/api/status')
                self.assertFalse(json.loads(body)['active'])


if __name__ == '__main__':
    unittest.main()
