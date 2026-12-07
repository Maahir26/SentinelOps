"""Shared routing for the FastAPI and dependency-free loopback servers."""
import json
import os
import re
import secrets
import uuid
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from app.core import Store, RULES, normalize_sysmon, normalize_wazuh

ROOT = Path(__file__).resolve().parent.parent


class APIError(Exception):
    def __init__(self, status, message):
        self.status, self.message = status, message


def dispatch(method, target, headers, body=b''):
    path = urlsplit(target).path
    query = parse_qs(urlsplit(target).query)
    host = headers.get('host', '').lower()
    if host.split(':')[0] not in ('localhost', '127.0.0.1', 'testserver'):
        raise APIError(400, 'Loopback host required')
    if len(body) > 512000:
        raise APIError(413, 'Payload too large')
    if method == 'GET' and path in ('/', '/assets/dashboard.js', '/assets/dashboard.css'):
        file = ROOT / 'app' / ('index.html' if path == '/' else path.rsplit('/', 1)[1])
        kind = {'html': 'text/html; charset=utf-8', 'js': 'text/javascript', 'css': 'text/css'}[file.suffix[1:]]
        return 200, kind, file.read_bytes()
    if method == 'GET' and path == '/api/health':
        return result({'status': 'ok', 'version': '2.0.0', 'mode': 'local-lab'})
    token = os.getenv('SENTINEL_API_TOKEN', '')
    if len(token) < 24:
        raise APIError(503, 'Configure SENTINEL_API_TOKEN with at least 24 characters')
    if not secrets.compare_digest(headers.get('authorization', ''), 'Bearer ' + token):
        raise APIError(401, 'Bearer token required')
    origin = headers.get('origin')
    if origin and origin not in ('http://' + host, 'https://' + host):
        raise APIError(403, 'Cross-origin request denied')
    try:
        d = json.loads(body.decode('utf-8')) if body else {}
        if not isinstance(d, dict):
            raise ValueError('JSON object required')
        store = Store(os.getenv('SENTINEL_DB', str(ROOT / 'data' / 'sentinel.db')))
        if method == 'GET' and path == '/api/overview':
            return result(store.overview())
        if method == 'GET' and path == '/api/rules':
            return result([dict(zip(('id', 'title', 'severity', 'technique'), r)) for r in RULES])
        if method == 'GET' and path == '/api/events':
            return result(store.events(int(query.get('limit', [100])[0]), query.get('source', [None])[0]))
        if method == 'POST' and path == '/api/events':
            if d.get('source', 'simulation') not in ('simulation', 'replay'):
                raise ValueError('Use integration endpoints for collector telemetry')
            return result(store.ingest(d))
        if method == 'GET' and path == '/api/intelligence':
            return result(store.indicators())
        if method == 'POST' and path == '/api/intelligence':
            return result(store.add_indicator(d['type'], d['value'], d['provider'], d.get('description', ''), d['expires']))
        if method == 'POST' and path in ('/api/integrations/sysmon', '/api/integrations/wazuh'):
            replay = d.get('replay', True)
            if not isinstance(replay, bool):
                raise ValueError('replay must be boolean')
            event = normalize_sysmon(d['xml'], replay) if path.endswith('sysmon') else normalize_wazuh(d['alert'], replay)
            return result(store.ingest(event))
        match = re.fullmatch(r'/api/alerts/(\d+)(/export)?', path)
        if match:
            aid = int(match[1])
            if method == 'GET':
                try:
                    return result(store.case(aid))
                except KeyError:
                    raise APIError(404, 'Case not found')
            if method == 'PATCH' and not match[2]:
                try:
                    return result(store.update_case(aid, d['status'], d.get('owner', ''), d.get('note', ''), d.get('resolution', '')))
                except KeyError:
                    raise APIError(404, 'Case not found')
        if method == 'POST' and path == '/api/demo':
            account = 'demo-' + uuid.uuid4().hex[:8]
            for kind in ['login_failed'] * 5 + ['login_success', 'privilege_change', 'suspicious_script', 'file_change']:
                store.ingest({'host': 'LAB-WIN01', 'account': account, 'kind': kind, 'source': 'simulation',
                              'payload': {'image': 'powershell.exe', 'command_line': 'powershell.exe -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAFMAZQBuAHQAaQBuAGUAbABPAHAAcwAnAA=='} if kind == 'suspicious_script' else {}})
            return result({'message': 'Nine simulated events generated. No commands executed.'})
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError) as exc:
        raise APIError(422, 'Invalid input: ' + str(exc))
    raise APIError(404, 'Endpoint not found')


def result(value):
    return 200, 'application/json', json.dumps(value, ensure_ascii=True).encode()
