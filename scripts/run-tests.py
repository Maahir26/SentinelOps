"""Write an honest, machine-readable verification report, including skips."""
import json
import os
from pathlib import Path
import platform
import sys
import unittest
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
(ROOT / '.runtime' / 'temp').mkdir(parents=True, exist_ok=True)
(ROOT / 'evidence').mkdir(exist_ok=True)
os.environ['TEMP'] = os.environ['TMP'] = str(ROOT / '.runtime' / 'temp')
suite = unittest.defaultTestLoader.discover(str(ROOT / 'tests'))
with (ROOT / 'evidence' / 'test-results.txt').open('w', encoding='utf-8') as stream:
    result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
report = {
    'timestamp_utc': datetime.now(timezone.utc).isoformat(), 'python': platform.python_version(),
    'tests_run': result.testsRun,
    'passed': result.testsRun - len(result.failures) - len(result.errors) - len(result.skipped),
    'failures': [{'test': str(t), 'traceback': tb} for t, tb in result.failures],
    'errors': [{'test': str(t), 'traceback': tb} for t, tb in result.errors],
    'skipped': [{'test': str(t), 'reason': reason} for t, reason in result.skipped],
    'successful_executed_tests': result.wasSuccessful(),
    'live_endpoint_validation': False,
    'browser_validation': False,
}
(ROOT / 'evidence' / 'verification.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
print(json.dumps(report, indent=2))
sys.exit(0 if result.wasSuccessful() else 1)
