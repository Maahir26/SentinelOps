"""Dependency-free loopback lab server. Never bind to a network interface."""
import argparse
import json
import logging
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from app.service import APIError, dispatch

SECURITY = {
    'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'",
}


class Handler(BaseHTTPRequestHandler):
    server_version = 'SentinelOps/2'

    def handle_request(self):
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if self.headers.get('Transfer-Encoding') or length < 0 or length > 512000:
                raise APIError(413, 'Invalid or oversized request')
            self.connection.settimeout(10)
            status, kind, body = dispatch(self.command, self.path, {k.lower(): v for k, v in self.headers.items()}, self.rfile.read(length))
        except APIError as exc:
            status, kind, body = exc.status, 'application/json', json.dumps({'detail': exc.message}).encode()
        except ValueError:
            status, kind, body = 400, 'application/json', b'{"detail":"Invalid request"}'
        except Exception:
            logging.exception('Request failed')
            status, kind, body = 500, 'application/json', b'{"detail":"Internal error"}'
        self.send_response(status)
        self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(body)))
        for key, value in SECURITY.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PATCH = handle_request

    def log_message(self, fmt, *args):
        logging.info(fmt, *args)


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--port', type=int, default=8000)
    args = p.parse_args()
    if len(os.getenv('SENTINEL_API_TOKEN', '')) < 24:
        p.error('Set SENTINEL_API_TOKEN to at least 24 characters')
    logging.basicConfig(level=logging.INFO)
    with ThreadingHTTPServer(('127.0.0.1', args.port), Handler) as server:
        logging.info('SentinelOps http://127.0.0.1:%s (loopback only)', args.port)
        server.serve_forever()
