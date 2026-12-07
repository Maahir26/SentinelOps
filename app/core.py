"""Local SOC engine. No third-party packages; all queries use bound parameters."""
import hashlib
import ipaddress
import json
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
import xml.etree.ElementTree as ET
from contextlib import contextmanager


def now():
    return datetime.now(timezone.utc)


def iso(value=None, future=False):
    if value:
        value = text(value, 80).replace('Z', '+00:00')
        # Windows emits seven fractional digits; Python 3.8 accepts three/six.
        value = re.sub(r'\.(\d+)', lambda m: '.' + (m[1] + '000000')[:6], value)
        value = re.sub(r'([+-]\d{2})(\d{2})$', r'\1:\2', value)
    dt = datetime.fromisoformat(value) if value else now()
    if dt.tzinfo is None:
        raise ValueError('Timezone required')
    if not future and dt > now() + timedelta(minutes=5):
        raise ValueError('Timestamp too far in future')
    return dt.astimezone(timezone.utc).isoformat()


RULES = [
    ('AUTH-001', 'Repeated failed authentication', 'High', 'T1110'),
    ('IAM-001', 'Privilege change requires review', 'Medium', 'T1098'),
    ('EXEC-001', 'Encoded PowerShell command', 'High', 'T1059.001'),
    ('FILE-001', 'Monitored file changed', 'Low', 'Unmapped'),
    ('INTEL-001', 'Threat indicator match', 'High', 'Unmapped'),
    ('WAZUH-001', 'Wazuh alert forwarded', 'Medium', 'Unmapped'),
]
KINDS = ('login_failed', 'login_success', 'privilege_change', 'suspicious_script', 'process_create', 'network_connect', 'file_change', 'wazuh_alert')
SOURCES = ('simulation', 'replay', 'sysmon', 'wazuh')


def text(value, maximum=120, empty=False):
    if not isinstance(value, str) or len(value) > maximum or (not empty and not value.strip()):
        raise ValueError('Invalid text field')
    return value


class Store:
    def __init__(self, path):
        self.path = str(path)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as c:
            c.executescript('''
            CREATE TABLE IF NOT EXISTS telemetry (
              id INTEGER PRIMARY KEY, ts TEXT NOT NULL, received TEXT NOT NULL,
              host TEXT NOT NULL, account TEXT NOT NULL, kind TEXT NOT NULL,
              source TEXT NOT NULL, external_id TEXT, payload TEXT NOT NULL,
              UNIQUE(source,host,external_id));
            CREATE INDEX IF NOT EXISTS correlation ON telemetry(host,account,source,kind,ts);
            CREATE TABLE IF NOT EXISTS cases (
              id INTEGER PRIMARY KEY, event_id INTEGER NOT NULL REFERENCES telemetry(id),
              rule_id TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
              technique TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Open',
              owner TEXT NOT NULL DEFAULT '', resolution TEXT NOT NULL DEFAULT '',
              updated TEXT NOT NULL, UNIQUE(event_id,rule_id));
            CREATE TABLE IF NOT EXISTS history (
              id INTEGER PRIMARY KEY, case_id INTEGER NOT NULL REFERENCES cases(id),
              ts TEXT NOT NULL, action TEXT NOT NULL, details TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS indicators (
              type TEXT NOT NULL, value TEXT NOT NULL, provider TEXT NOT NULL,
              description TEXT NOT NULL, expires TEXT NOT NULL, added TEXT NOT NULL,
              PRIMARY KEY(type,value));
            ''')

    @contextmanager
    def connect(self):
        c = sqlite3.connect(self.path, timeout=15)
        c.row_factory = sqlite3.Row
        c.execute('PRAGMA foreign_keys=ON')
        try:
            with c:
                yield c
        finally:
            c.close()

    def add_indicator(self, kind, value, provider, description, expires):
        value = text(value, 253).strip().lower().rstrip('.')
        text(provider)
        text(description, 1000, True)
        if kind == 'ip':
            value = str(ipaddress.ip_address(value))
        elif kind == 'sha256':
            if not re.fullmatch(r'[0-9a-f]{64}', value):
                raise ValueError('Invalid SHA256')
        elif kind == 'domain':
            if not re.fullmatch(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', value):
                raise ValueError('Invalid domain')
        else:
            raise ValueError('Unsupported indicator type')
        expiry = iso(expires, future=True)
        if expiry <= now().isoformat():
            raise ValueError('Indicator expired')
        with self.connect() as c:
            c.execute('INSERT OR REPLACE INTO indicators VALUES(?,?,?,?,?,?)',
                      (kind, value, provider, description, expiry, now().isoformat()))
        return {'value': value}

    def ingest(self, e):
        ts = iso(e.get('ts'))
        source = e.get('source', 'simulation')
        host, account, kind = text(e['host']), text(e['account']), e['kind']
        if source not in SOURCES or kind not in KINDS:
            raise ValueError('Invalid kind or source')
        external = e.get('external_id')
        if external is not None:
            text(external, 250)
        payload = e.get('payload', {})
        if not isinstance(payload, dict) or len(json.dumps(payload)) > 300000:
            raise ValueError('Invalid or oversized payload')
        with self.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            # Assign ingestion timestamps after serialization, avoiding timestamp/order
            # inversions between concurrent requests without an event timestamp.
            if not e.get('ts'):
                ts = iso()
            cur = c.execute('INSERT OR IGNORE INTO telemetry(ts,received,host,account,kind,source,external_id,payload) VALUES(?,?,?,?,?,?,?,?)',
                            (ts, now().isoformat(), host, account, kind, source, external, json.dumps(payload)))
            if not cur.rowcount:
                eid = c.execute('SELECT id FROM telemetry WHERE source=? AND host=? AND external_id=?', (source, host, external)).fetchone()[0]
                return {'event_id': eid, 'alerts_created': 0, 'duplicate': True}
            eid, hits = cur.lastrowid, []
            if kind == 'login_failed':
                start = (datetime.fromisoformat(ts) - timedelta(minutes=5)).isoformat()
                scope = (host, account, source, start, ts)
                count = c.execute("SELECT count(*) FROM telemetry WHERE host=? AND account=? AND source=? AND kind='login_failed' AND ts BETWEEN ? AND ?", scope).fetchone()[0]
                previous = c.execute("SELECT 1 FROM cases a JOIN telemetry e ON e.id=a.event_id WHERE a.rule_id='AUTH-001' AND e.host=? AND e.account=? AND e.source=? AND e.ts BETWEEN ? AND ?", scope).fetchone()
                if count >= 5 and not previous:
                    hits.append(RULES[0])
            if kind == 'privilege_change':
                hits.append(RULES[1])
            cmd = str(payload.get('command_line', ''))
            image = str(payload.get('image', '')).lower().replace('\\', '/').split('/')[-1]
            if kind in ('process_create', 'suspicious_script') and image in ('powershell.exe', 'pwsh.exe', 'powershell', 'pwsh') and re.search(r'(?i)(?:^|\s)-(?:enc|encodedcommand|e)\s+\S+', cmd):
                hits.append(RULES[2])
            if kind == 'file_change':
                hits.append(RULES[3])
            matches = []
            for field, itype in [('destination_ip', 'ip'), ('destination_hostname', 'domain'), ('sha256', 'sha256')]:
                val = str(payload.get(field, '')).strip().lower().rstrip('.')
                if itype == 'ip' and val:
                    try:
                        val = str(ipaddress.ip_address(val))
                    except ValueError:
                        continue
                match = c.execute('SELECT * FROM indicators WHERE type=? AND value=? AND expires>?', (itype, val, now().isoformat())).fetchone()
                if match:
                    matches.append(dict(match))
            if matches:
                hits.append(RULES[4])
            if kind == 'wazuh_alert' and int(payload.get('level', 0)) >= 7:
                hits.append(('WAZUH-001', str(payload.get('description', 'Wazuh alert forwarded'))[:250], 'High' if int(payload['level']) >= 12 else 'Medium', str(payload.get('technique', 'Unmapped'))[:120]))
            for rid, title, severity, technique in hits:
                aid = c.execute('INSERT INTO cases(event_id,rule_id,title,severity,technique,updated) VALUES(?,?,?,?,?,?)', (eid, rid, title, severity, technique, now().isoformat())).lastrowid
                evidence = {'event_id': eid, 'source': source, 'indicator_matches': matches if rid == 'INTEL-001' else []}
                c.execute('INSERT INTO history(case_id,ts,action,details) VALUES(?,?,?,?)', (aid, now().isoformat(), 'created', json.dumps(evidence)))
            return {'event_id': eid, 'alerts_created': len(hits), 'duplicate': False}

    def overview(self):
        with self.connect() as c:
            alerts = [dict(r) for r in c.execute('SELECT a.*,e.host,e.account,e.source,e.ts FROM cases a JOIN telemetry e ON e.id=a.event_id ORDER BY a.id DESC LIMIT 200')]
            counts = {r['status']: r['n'] for r in c.execute('SELECT status,count(*) n FROM cases GROUP BY status')}
            return {'events': c.execute('SELECT count(*) FROM telemetry').fetchone()[0], 'alerts': alerts,
                    'total_alerts': sum(counts.values()), 'status_counts': counts,
                    'sources': [dict(r) for r in c.execute('SELECT source,count(*) count,max(received) last_seen FROM telemetry GROUP BY source')],
                    'severity_counts': [dict(r) for r in c.execute('SELECT severity,count(*) count FROM cases GROUP BY severity')],
                    'hosts': c.execute('SELECT count(DISTINCT host) FROM telemetry').fetchone()[0],
                    'active_indicators': c.execute('SELECT count(*) FROM indicators WHERE expires>?', (now().isoformat(),)).fetchone()[0]}

    def events(self, limit=100, source=None):
        if not 1 <= limit <= 500:
            raise ValueError('Limit must be 1..500')
        with self.connect() as c:
            rows = c.execute('SELECT * FROM telemetry WHERE (? IS NULL OR source=?) ORDER BY id DESC LIMIT ?', (source, source, limit))
            return [{**dict(r), 'payload': json.loads(r['payload'])} for r in rows]

    def indicators(self):
        with self.connect() as c:
            return [dict(r) for r in c.execute('SELECT * FROM indicators ORDER BY added DESC LIMIT 500')]

    def case(self, aid):
        with self.connect() as c:
            r = c.execute('SELECT * FROM cases WHERE id=?', (aid,)).fetchone()
            if not r:
                raise KeyError(aid)
            e = dict(c.execute('SELECT * FROM telemetry WHERE id=?', (r['event_id'],)).fetchone())
            e['payload'] = json.loads(e['payload'])
            return {**dict(r), 'event': e, 'history': [dict(h) for h in c.execute('SELECT * FROM history WHERE case_id=? ORDER BY id', (aid,))]}

    def update_case(self, aid, status, owner='', note='', resolution=''):
        if status not in ('Open', 'Investigating', 'Resolved'):
            raise ValueError('Invalid status')
        text(owner, 120, True)
        text(note, 4000, True)
        text(resolution, 4000, True)
        if status == 'Resolved' and not resolution.strip():
            raise ValueError('Resolution required')
        with self.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            old = c.execute('SELECT * FROM cases WHERE id=?', (aid,)).fetchone()
            if not old:
                raise KeyError(aid)
            c.execute('UPDATE cases SET status=?,owner=?,resolution=?,updated=? WHERE id=?', (status, owner, resolution, now().isoformat(), aid))
            details = json.dumps({'before': dict(old), 'status': status, 'owner': owner, 'note': note, 'resolution': resolution})
            c.execute('INSERT INTO history(case_id,ts,action,details) VALUES(?,?,?,?)', (aid, now().isoformat(), 'triage', details))
        return self.case(aid)


def normalize_sysmon(xml, replay=True):
    text(xml, 256000)
    if '<!DOCTYPE' in xml.upper() or '<!ENTITY' in xml.upper():
        raise ValueError('Unsafe XML')
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise ValueError(str(exc))
    ns = {'e': 'http://schemas.microsoft.com/win/2004/08/events/event'}
    system = root.find('e:System', ns)
    if system is None:
        raise ValueError('Missing Windows event system')
    provider = system.find('e:Provider', ns)
    if provider is None or provider.get('Name') != 'Microsoft-Windows-Sysmon':
        raise ValueError('Expected Sysmon provider')
    eventid = int(system.findtext('e:EventID', '', ns))
    kinds = {1: 'process_create', 3: 'network_connect', 11: 'file_change'}
    if eventid not in kinds:
        raise ValueError('Unsupported Sysmon event ID')
    fields = {n.attrib['Name']: n.text or '' for n in root.findall('e:EventData/e:Data', ns)}
    hashes = dict(pair.split('=', 1) for pair in fields.get('Hashes', '').split(',') if '=' in pair)
    record = system.findtext('e:EventRecordID', '', ns)
    created = system.find('e:TimeCreated', ns)
    if created is None or not created.get('SystemTime') or not record:
        raise ValueError('Timestamp and record ID required')
    ts = iso(created.get('SystemTime'))
    return {'host': system.findtext('e:Computer', 'unknown', ns), 'account': fields.get('User', 'unknown'),
            'kind': kinds[eventid], 'source': 'replay' if replay else 'sysmon', 'ts': ts,
            'external_id': 'sysmon:{}:{}'.format(record, ts),
            'payload': {'event_id': eventid, 'image': fields.get('Image', ''), 'command_line': fields.get('CommandLine', ''),
                        'destination_ip': fields.get('DestinationIp', ''), 'destination_hostname': fields.get('DestinationHostname', ''),
                        'sha256': hashes.get('SHA256', ''), 'target_filename': fields.get('TargetFilename', ''), 'raw_xml': xml}}


def normalize_wazuh(raw, replay=True):
    rule, agent, data = raw.get('rule', {}), raw.get('agent', {}), raw.get('data', {})
    if not raw.get('timestamp'):
        raise ValueError('Wazuh timestamp required')
    ts = iso(raw['timestamp'])
    mitre = rule.get('mitre', {}).get('id', [])
    level = int(rule.get('level', 0))
    if not 0 <= level <= 16:
        raise ValueError('Invalid Wazuh level')
    return {'host': str(agent.get('name', 'wazuh-manager'))[:120], 'account': str(data.get('srcuser', 'unknown'))[:120],
            'kind': 'wazuh_alert', 'source': 'replay' if replay else 'wazuh', 'ts': ts,
            'external_id': str(raw.get('id') or hashlib.sha256(json.dumps(raw, sort_keys=True).encode()).hexdigest()),
            'payload': {'level': level, 'description': str(rule.get('description', 'Wazuh alert')),
                        'technique': ', '.join(mitre) if isinstance(mitre, list) else 'Unmapped',
                        'destination_ip': data.get('dstip', ''), 'raw': raw}}
