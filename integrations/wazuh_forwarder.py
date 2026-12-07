"""Forward an existing Wazuh 4.x alerts.json file over loopback, with checkpoints.
Run in the same OS as the API or transfer the JSONL into A: for replay.
No automatic deletion; failures leave checkpoint unchanged and dedup handles retries.
"""
import argparse
import json
import os
from pathlib import Path
import urllib.request


def forward(path, state, url, token, live=False):
    if not url.startswith(('http://127.0.0.1:', 'http://localhost:')):
        raise ValueError('Loopback URL required; use an authenticated tunnel for remote collectors')
    source, checkpoint = Path(path), Path(state)
    stat = source.stat()
    identity = '{}:{}'.format(stat.st_dev, stat.st_ino)
    saved = json.loads(checkpoint.read_text()) if checkpoint.exists() else {}
    offset = saved.get('offset', 0) if saved.get('identity') == identity else 0
    if offset > stat.st_size:
        offset = 0
    sent = 0
    checkpoint.parent.mkdir(parents=True, exist_ok=True)
    with source.open('rb') as f:
        f.seek(offset)
        while True:
            line = f.readline()
            if not line or not line.endswith(b'\n'):
                break
            alert = json.loads(line)
            body = json.dumps({'alert': alert, 'replay': not live}).encode()
            req = urllib.request.Request(url+'/api/integrations/wazuh', data=body, headers={'Authorization': 'Bearer '+token, 'Content-Type': 'application/json'})
            with urllib.request.urlopen(req, timeout=15) as r:
                if r.status != 200:
                    raise RuntimeError('Ingestion failed')
            temp = checkpoint.with_suffix('.tmp')
            temp.write_text(json.dumps({'identity': identity, 'offset': f.tell()}))
            os.replace(str(temp), str(checkpoint))
            sent += 1
    return sent


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('file')
    p.add_argument('--state', default='data/wazuh-checkpoint.json')
    p.add_argument('--url', default='http://127.0.0.1:8000')
    p.add_argument('--live', action='store_true', help='Only for alerts collected directly from a deployed manager')
    args = p.parse_args()
    print(json.dumps({'forwarded': forward(args.file, args.state, args.url, os.environ['SENTINEL_API_TOKEN'], args.live)}))
