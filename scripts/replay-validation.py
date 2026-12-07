"""Replay fixtures through the authenticated shared router; no live events asserted."""
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
from datetime import datetime, timedelta, timezone
ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT))
from app.service import dispatch

runtime=ROOT/'.runtime'/'temp'
runtime.mkdir(parents=True,exist_ok=True)
folder=tempfile.mkdtemp(prefix='replay-',dir=str(runtime))
os.environ['SENTINEL_DB']=str(Path(folder)/'replay.db')
os.environ['SENTINEL_API_TOKEN']=secrets.token_hex(32)
h={'host':'127.0.0.1:8000','authorization':'Bearer '+os.environ['SENTINEL_API_TOKEN']}
def request(method,path,body=None):
    status,kind,data=dispatch(method,path,h,json.dumps(body).encode() if body else b'')
    assert status==200
    return json.loads(data)

request('POST','/api/intelligence',{'type':'ip','value':'203.0.113.99','provider':'TEST FIXTURE / RFC 5737','description':'Documentation IP; not a malicious indicator','expires':(datetime.now(timezone.utc)+timedelta(days=1)).isoformat()})
a=request('POST','/api/integrations/sysmon',{'xml':(ROOT/'tests'/'fixtures'/'sysmon-process.xml').read_text(encoding='utf-8-sig'),'replay':True})
b=request('POST','/api/integrations/wazuh',{'alert':json.loads((ROOT/'tests'/'fixtures'/'wazuh-alert.json').read_text(encoding='utf-8-sig')),'replay':True})
assert a['alerts_created']==1 and b['alerts_created']==2
case=request('GET','/api/alerts/1')
request('PATCH','/api/alerts/1',{'status':'Investigating','owner':'Lab analyst','note':'Reviewed fixture XML and encoded-command indicator.'})
case=request('PATCH','/api/alerts/1',{'status':'Resolved','owner':'Lab analyst','resolution':'Expected synthetic replay; no compromise or live endpoint validation claimed.'})
(ROOT/'evidence'/'replay-case.json').write_text(json.dumps(case,indent=2),encoding='utf-8')
summary={'mode':'synthetic fixture replay through shared router, not HTTP','events':request('GET','/api/overview')['events'],'cases':request('GET','/api/overview')['total_alerts'],'live_endpoint_verified':False,'sources':['replay'],'case_export':'evidence/replay-case.json'}
(ROOT/'evidence'/'replay-summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
print(json.dumps(summary,indent=2))
