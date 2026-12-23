"""Optional Firefox smoke test: cargo build, then run with Python + selenium installed.

Uses a fresh browser profile and a local HTTPS fixture proxy. No Google requests
are forwarded to the internet. Requires Firefox, OpenSSL, and a WebDriver driver.
"""
import os
import shutil
import queue
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
from pathlib import Path

from selenium import webdriver
from selenium.webdriver.firefox.options import Options
from selenium.webdriver.support.ui import WebDriverWait

ROOT = Path(__file__).resolve().parents[1]
HTML = b'''<!doctype html><title>Search fixture</title><div id="search"><div id="rso">
<div><a href="https://example.test/profile"><h3>Synthetic Test Person</h3></a>
<p>Synthetic Test Person public profile fixture.</p></div></div></div>'''


def stop(process):
    if process.poll() is None:
        process.terminate()
    process.wait(timeout=5)


def main():
    with tempfile.TemporaryDirectory(prefix='companion-smoke-') as temporary:
        temporary = Path(temporary)
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-keyout', str(temporary/'key.pem'), '-out', str(temporary/'cert.pem'),
                        '-days', '1', '-subj', '/CN=www.google.com',
                        '-addext', 'subjectAltName=DNS:www.google.com'], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(temporary/'cert.pem', temporary/'key.pem')

        class Proxy(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    request = b''
                    while b'\r\n\r\n' not in request:
                        part = self.request.recv(4096)
                        if not part:
                            return
                        request += part
                    if not request.startswith(b'CONNECT www.google.com:443 '):
                        self.request.sendall(b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n')
                        return
                    self.request.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
                    with tls.wrap_socket(self.request, server_side=True) as stream:
                        request = b''
                        while b'\r\n\r\n' not in request:
                            part = stream.recv(4096)
                            if not part:
                                return
                            request += part
                        stream.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: '
                                       + str(len(HTML)).encode() + b'\r\n\r\n' + HTML)
                except (OSError, ssl.SSLError):
                    pass

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = True

        proxy = Server(('127.0.0.1', 0), Proxy)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            port = reservation.getsockname()[1]
        env = dict(os.environ, STALKER_SEARCH_CONFIG=str(temporary/'config.toml'))
        subprocess.run([str(ROOT/'target/debug/stalker-search'), 'pair'], env=env,
                       check=True, stdout=subprocess.DEVNULL)
        key = (temporary/'companion.key').read_text()
        addon_dir = shutil.copytree(ROOT/'companion_extension', temporary/'addon')
        background = addon_dir/'background.js'
        background.write_text("browser.storage.local.set({pairingKey: '" + key + "'});\n" + background.read_text())
        ui = subprocess.Popen([str(ROOT/'target/debug/stalker-search'), 'ui', '--no-open', '--port', str(port)], env=env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cli = None
        driver = None
        try:
            options = Options()
            options.add_argument('-headless')
            options.accept_insecure_certs = True
            options.set_preference('network.proxy.type', 1)
            for protocol in ['http', 'ssl']:
                options.set_preference(f'network.proxy.{protocol}', '127.0.0.1')
                options.set_preference(f'network.proxy.{protocol}_port', proxy.server_address[1])
            options.set_preference('network.proxy.no_proxies_on', 'localhost,127.0.0.1')
            options.set_preference('datareporting.healthreport.uploadEnabled', False)
            driver = webdriver.Firefox(options=options)
            addon = driver.install_addon(str(addon_dir), temporary=True)
            driver.get(f'http://127.0.0.1:{port}/')
            dashboard = driver.current_window_handle
            wait = WebDriverWait(driver, 15)
            wait.until(lambda d: d.execute_script('return document.documentElement.dataset.stalkerCompanion') == 'active')
            status = driver.execute_async_script("const done=arguments[0]; apiFetch('/api/status').then(r=>r.json()).then(done);")
            assert status['companion_connected']
            print('PASS: authenticated heartbeat on custom UI port', flush=True)

            cli = subprocess.Popen([str(ROOT/'target/debug/stalker-search'), 'scan', '--name',
                                    'Synthetic Test Person', '--listen', '--listen-timeout', '120'], env=env,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            lines = queue.Queue()
            threading.Thread(target=lambda: [lines.put(line) for line in cli.stdout], daemon=True).start()
            scan_url = None
            while scan_url is None:
                line = lines.get(timeout=10).strip()
                if line.startswith('https://www.google.com/search?'):
                    scan_url = line
            driver.switch_to.new_window('tab')
            ordinary = driver.current_window_handle
            driver.get('https://www.google.com/search?q=ordinary&udm=14')
            driver.switch_to.new_window('tab')
            owned = driver.current_window_handle
            driver.get(scan_url)
            wait.until(lambda d: owned not in d.window_handles)
            assert ordinary in driver.window_handles
            driver.switch_to.window(ordinary)
            assert not driver.find_elements('id', 'stalker-companion-banner')
            print('PASS: owned scan tab syncs and closes; ordinary search stays untouched', flush=True)
            found_feed = False
            while not found_feed:
                found_feed = 'received 1 Google results' in lines.get(timeout=10)
            print('PASS: Rust bridge received the fixture result', flush=True)
            stop(cli)
            cli = None
            driver.switch_to.window(dashboard)
            stopped = driver.execute_async_script("const done=arguments[0]; apiFetch('/api/stop',{method:'POST'}).then(r=>r.status).then(done);")
            assert stopped == 200
            driver.uninstall_addon(addon)
            wait.until(lambda d: d.execute_script('return document.documentElement.dataset.stalkerCompanion') is None)
            print('PASS: Stop works and companion status expires after extension removal', flush=True)
        finally:
            if cli:
                stop(cli)
            if driver:
                driver.quit()
            stop(ui)
            proxy.shutdown()
            proxy.server_close()


if __name__ == '__main__':
    main()
