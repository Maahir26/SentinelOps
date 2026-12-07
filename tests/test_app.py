"""FastAPI transport smoke test; explicitly skipped until dependencies are installed."""
import importlib.util
import os
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

@unittest.skipUnless(importlib.util.find_spec('fastapi') and importlib.util.find_spec('httpx'), 'FastAPI/httpx dependencies are not installed')
class FastAPITests(unittest.TestCase):
    def test_fastapi_workflow(self):
        from fastapi.testclient import TestClient
        from app.main import app
        root=Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory(dir=str(root/'.runtime'/'temp')) as folder:
            with patch.dict(os.environ, {'SENTINEL_DB':str(Path(folder)/'api.db'),'SENTINEL_API_TOKEN':'f'*32}):
                with TestClient(app) as c:
                    h={'Authorization':'Bearer '+'f'*32}
                    self.assertEqual(c.get('/').status_code,200)
                    self.assertEqual(c.get('/api/overview').status_code,401)
                    self.assertEqual(c.post('/api/demo',json={},headers=h).status_code,200)
                    self.assertEqual(c.get('/api/overview',headers=h).json()['events'],9)
