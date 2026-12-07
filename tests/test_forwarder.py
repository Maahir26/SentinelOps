import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from integrations.wazuh_forwarder import forward


class Response:
    status = 200
    def __enter__(self):
        return self
    def __exit__(self, *args):
        pass


class ForwarderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=str(Path(__file__).resolve().parents[1]/'.runtime'/'temp'))
        self.log = Path(self.temp.name)/'alerts.json'
        self.state = Path(self.temp.name)/'state.json'

    def tearDown(self):
        self.temp.cleanup()

    @patch('integrations.wazuh_forwarder.urllib.request.urlopen', return_value=Response())
    def test_checkpoint_and_replay_label(self, post):
        self.log.write_bytes(b'{"id":"1"}\n{"id":"2"}\n')
        self.assertEqual(forward(self.log, self.state, 'http://127.0.0.1:8000', 'token'), 2)
        self.assertTrue(json.loads(post.call_args[0][0].data)['replay'])
        self.assertEqual(forward(self.log, self.state, 'http://127.0.0.1:8000', 'token'), 0)

    @patch('integrations.wazuh_forwarder.urllib.request.urlopen', side_effect=OSError('Connection failed'))
    def test_failure_does_not_advance(self, post):
        self.log.write_bytes(b'{"id":"1"}\n')
        with self.assertRaises(OSError):
            forward(self.log, self.state, 'http://127.0.0.1:8000', 'token')
        self.assertFalse(self.state.exists())

    @patch('integrations.wazuh_forwarder.urllib.request.urlopen', return_value=Response())
    def test_partial_line_is_retained(self, post):
        self.log.write_bytes(b'{"id":"1"}')
        self.assertEqual(forward(self.log, self.state, 'http://127.0.0.1:8000', 'token'), 0)
        post.assert_not_called()

    def test_nonlocal_destination_rejected(self):
        with self.assertRaises(ValueError):
            forward(self.log, self.state, 'http://external.example:8000', 'token')
