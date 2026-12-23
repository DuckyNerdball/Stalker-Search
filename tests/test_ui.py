"""Local HTTP regression checks. Run cargo build, then python -m unittest discover -s tests."""
import concurrent.futures
import http.client
import http.server
import json
import os
import re
from pathlib import Path
import socket
import subprocess
import time
import tempfile
import threading
import urllib.parse
import unittest


class UiServerTests(unittest.TestCase):
    def setUp(self):
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            self.port = reservation.getsockname()[1]
        self.start_server()

    def start_server(self, env=None):
        binary = Path(os.environ.get('STALKER_TEST_BINARY',
            str(Path(__file__).resolve().parents[1] / 'target/debug/stalker-search')))
        self.server = subprocess.Popen(
            [str(binary), 'ui', '--no-open', '--port', str(self.port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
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
        connection = http.client.HTTPConnection('127.0.0.1', self.port, timeout=10)
        try:
            auth = {'X-Stalker-Token': self.token} if hasattr(self, 'token') else {}
            auth.update(headers or {})
            connection.request(method, path, body, auth)
            response = connection.getresponse()
            return response.status, response.read().decode()
        finally:
            connection.close()

    def test_pairing_requires_dashboard_and_explicit_replacement(self):
        with tempfile.TemporaryDirectory() as folder:
            self.stop_server()
            env = dict(os.environ, STALKER_SEARCH_CONFIG=str(Path(folder) / 'config.toml'))
            self.start_server(env)
            key = Path(folder) / 'companion.key'
            headers = {'Origin': f'http://127.0.0.1:{self.port}'}
            for invalid in [{}, {'Origin': 'moz-extension://example'},
                            {**headers, 'X-Stalker-Token': 'invalid'}]:
                self.assertEqual(self.request('POST', '/api/pair', 'create', invalid)[0], 403)
            self.assertEqual(self.request('GET', '/api/pair', headers=headers)[0], 403)
            self.assertFalse(key.exists())
            status, body = self.request('POST', '/api/pair', 'create', headers)
            self.assertEqual(status, 200)
            original = json.loads(body)['code']
            self.assertRegex(original, r'^[0-9a-f]{64}$')
            self.assertEqual(key.read_text(), original)
            self.stop_server()
            self.start_server(env)
            html = self.request('GET', '/')[1]
            self.assertNotIn(original, html)
            self.assertIn('let hasKey = true;', html)
            self.assertEqual(self.request('POST', '/api/pair', 'create', headers)[0], 409)
            self.assertEqual(key.read_text(), original)
            status, body = self.request('POST', '/api/pair', 'replace', headers)
            self.assertEqual(status, 200)
            self.assertNotEqual(key.read_text(), original)
            self.assertEqual(key.read_text(), json.loads(body)['code'])
            self.stop_server()

    def test_rejects_invalid_inputs_before_scanning(self):
        for field, value, message in [('strict_context', True, 'context keyword'),
                                      ('aliases', 'Jane" OR example', 'quotes')]:
            status, body = self.request('POST', '/api/scan', json.dumps({
                'name': 'Fixture', field: value, 'browser_mode': 'none'}))
            self.assertEqual(status, 400)
            self.assertIn(message, body)

    def test_invalid_config_fails_closed(self):
        binary = self.server.args[0]
        with tempfile.TemporaryDirectory() as folder:
            malformed = Path(folder) / 'config.toml'
            malformed.write_text('default_engine = [')
            for path in [malformed, Path(folder)]:
                env = dict(os.environ, STALKER_SEARCH_CONFIG=str(path))
                self.stop_server()
                self.start_server(env)
                status, body = self.request('POST', '/api/scan', json.dumps({'name': 'Fixture'}))
                self.assertEqual(status, 400)
                self.assertIn('Failed to read' if path.is_dir() else 'Invalid TOML', body)
                result = subprocess.run([binary, 'scan', '--name', 'Fixture'], env=env,
                                        capture_output=True, text=True, timeout=3)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('Failed to read' if path.is_dir() else 'Invalid TOML', result.stderr)

    def test_cli_strict_context_requires_keyword(self):
        result = subprocess.run([self.server.args[0], 'scan', '--name', 'Fixture', '--strict-context'],
                                capture_output=True, text=True, timeout=3)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('context keyword', result.stderr)

    def test_slow_connections_are_bounded_and_released(self):
        clients = []
        try:
            for _ in range(40):
                client = socket.create_connection(('127.0.0.1', self.port), timeout=1)
                clients.append(client)
                try:
                    client.sendall(b'GET / HTTP/1.1\r\n')
                except OSError:
                    pass
            closed = 0
            for client in reversed(clients):
                client.settimeout(.05)
                try:
                    closed += client.recv(1) == b''
                except ConnectionResetError:
                    closed += 1
                except TimeoutError:
                    break
            self.assertGreaterEqual(closed, 8)
        finally:
            for client in clients:
                client.close()
        for _ in range(20):
            try:
                self.assertEqual(self.request('GET', '/')[0], 200)
                return
            except OSError:
                time.sleep(.02)
        self.fail('UI did not release connection slots')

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

    def test_stop_retains_completed_provider_results(self):
        self.stop_server()
        served = threading.Event()
        release_pending = threading.Event()

        class DelayedProxy(http.server.BaseHTTPRequestHandler):
            def do_CONNECT(self):
                release_pending.wait(5)
                try:
                    self.send_error(503, 'Fixture unavailable')
                except OSError:
                    pass

            do_GET = do_CONNECT
            do_POST = do_CONNECT

            def log_message(self, *args):
                pass

        class SearchFixture(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                is_reddit = query.get('q', [''])[0].startswith('site:reddit.com ')
                results = [{
                    'title': 'Synthetic Test Person',
                    'url': 'https://www.reddit.com/r/example/comments/fixture',
                    'content': 'Synthetic Test Person public fixture',
                }] if is_reddit else []
                body = json.dumps({'results': results}).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                if is_reddit:
                    served.set()

            def log_message(self, *args):
                pass

        proxy = http.server.ThreadingHTTPServer(('127.0.0.1', 0), DelayedProxy)
        search = http.server.ThreadingHTTPServer(('127.0.0.1', 0), SearchFixture)
        for server in [proxy, search]:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory(prefix='stalker-ui-test-') as temporary:
                config = Path(temporary) / 'config.toml'
                search_url = f'http://127.0.0.1:{search.server_port}'
                config.write_text(f'default_engine = "searxng"\n[searxng]\nbase_url = "{search_url}"\n')
                proxy_url = f'http://127.0.0.1:{proxy.server_port}'
                env = dict(os.environ, STALKER_SEARCH_CONFIG=str(config),
                           STALKER_SEARXNG_URL=search_url)
                for name in ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY',
                             'http_proxy', 'https_proxy', 'all_proxy']:
                    env[name] = proxy_url
                env['NO_PROXY'] = env['no_proxy'] = '127.0.0.1,localhost'
                self.start_server(env)
                with concurrent.futures.ThreadPoolExecutor() as pool:
                    scan = pool.submit(self.request, 'POST', '/api/scan', json.dumps({
                        'name': 'Synthetic Test Person', 'browser_mode': 'none',
                        'pages': 1, 'email_scope': 'target_only'}))
                    self.assertTrue(served.wait(8), 'Indexed provider did not complete')
                    time.sleep(.15)
                    self.assertEqual(self.request('POST', '/api/stop')[0], 200)
                    status, body = scan.result(timeout=5)
                    self.assertEqual(status, 200)
                    report = json.loads(body)
                    self.assertTrue(report['stopped'])
                    self.assertGreaterEqual(report['raw_hits_count'], 1)
                    self.assertTrue(any('reddit.com' in f['domain'] for f in report['findings']))
                    self.assertFalse(json.loads(self.request('GET', '/api/status')[1])['active'])
        finally:
            release_pending.set()
            self.stop_server()
            for server in [proxy, search]:
                server.shutdown()
                server.server_close()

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
