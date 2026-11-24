import importlib.util
import unittest
from unittest.mock import patch
from pathlib import Path

spec = importlib.util.spec_from_file_location("smoke", Path(__file__).parents[1] / "smoke-pam-disconnect.py")
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)


class Stream:
    def __init__(self):
        self.sent = b""
    def sendall(self, data):
        self.sent += data
    def close(self):
        pass


class CatalogSelectionTests(unittest.TestCase):
    def choose(self, sessions, requested):
        stream = Stream()
        hello = {"connection_id": "c", "connection_epoch": 2, "seat": "seat0"}
        reply = {"request_id": 1, "connection_epoch": 2, "result": {"type": "sessions", "sessions": sessions}}
        with patch.object(smoke, "connect_and_handshake", return_value=(stream, hello)), patch.object(smoke, "read_line", return_value=reply):
            result = smoke.resolve_session("socket", requested)
        self.assertIn(b'"message_type":"get_sessions"', stream.sent)
        return result

    def test_unique_name_and_exact_id(self):
        sessions = [{"id": "opaque", "name": "Niri"}]
        self.assertEqual(self.choose(sessions, "niri"), "opaque")
        self.assertEqual(self.choose(sessions, "opaque"), "opaque")

    def test_missing_and_ambiguous(self):
        with self.assertRaises(RuntimeError):
            self.choose([], "niri")
        with self.assertRaises(RuntimeError):
            self.choose([{"id": "a", "name": "Niri"}, {"id": "b", "name": "NIRI"}], "niri")


if __name__ == "__main__":
    unittest.main()
