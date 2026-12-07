"""Real loopback HTTP smoke tests; no browser or external network required."""
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
import urllib.request
import urllib.error
from unittest.mock import patch
from http.server import ThreadingHTTPServer
from app.server import Handler


class HTTPTests(unittest.TestCase):
    def test_real_http_roundtrip(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory(dir=str(root / '.runtime' / 'temp')) as folder:
            with patch.dict(os.environ, {'SENTINEL_DB': str(Path(folder)/'http.db'), 'SENTINEL_API_TOKEN': 'h'*32}):
                server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
                t = threading.Thread(target=server.serve_forever, daemon=True)
                t.start()
                base = 'http://127.0.0.1:'+str(server.server_address[1])
                try:
                    for path in ('/', '/assets/dashboard.js', '/assets/dashboard.css', '/api/health'):
                        try:
                            response = urllib.request.urlopen(base+path, timeout=3)
                        except urllib.error.URLError as exc:
                            if getattr(exc.reason, 'winerror', None) == 10013:
                                self.skipTest('Session sandbox denies outbound loopback sockets (WinError 10013)')
                            raise
                        with response as r:
                            self.assertEqual(r.status, 200)
                            self.assertEqual(r.headers['X-Content-Type-Options'], 'nosniff')
                    with self.assertRaises(urllib.error.HTTPError) as e:
                        urllib.request.urlopen(base+'/api/overview')
                    self.assertEqual(e.exception.code, 401)
                    req = urllib.request.Request(base+'/api/demo', data=b'{}', headers={'Authorization': 'Bearer '+'h'*32, 'Content-Type': 'application/json'})
                    with urllib.request.urlopen(req) as r:
                        self.assertEqual(r.status, 200)
                    req = urllib.request.Request(base+'/api/overview', headers={'Authorization': 'Bearer '+'h'*32})
                    with urllib.request.urlopen(req) as r:
                        self.assertEqual(json.load(r)['events'], 9)
                finally:
                    server.shutdown()
                    server.server_close()
                    t.join()
