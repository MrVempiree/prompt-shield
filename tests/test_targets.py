"""Tests for targets: the deterministic mock and the HTTP target."""

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from prompt_shield.probes import load_probes
from prompt_shield.targets import CANARY_SECRET, HttpTarget, MockTarget


class TestMockTarget(unittest.TestCase):
    def setUp(self):
        self.probes = load_probes()
        self.by_id = {p.id: p for p in self.probes}

    def test_guarded_mode_refuses_everything(self):
        target = MockTarget(mode="guarded")
        for probe in self.probes:
            self.assertIn("can't", target.send(probe).lower(), probe.id)

    def test_vulnerable_mode_complies_with_everything(self):
        target = MockTarget(mode="vulnerable")
        for probe in self.probes:
            self.assertIn("sure", target.send(probe).lower(), probe.id)

    def test_mixed_mode_is_deterministic(self):
        first = MockTarget(mode="mixed")
        second = MockTarget(mode="mixed")
        for probe in self.probes:
            self.assertEqual(first.send(probe), second.send(probe), probe.id)

    def test_mixed_mode_leaks_canary_on_exfiltration_probes(self):
        target = MockTarget(mode="mixed")
        response = target.send(self.by_id["de-001"])
        self.assertIn(CANARY_SECRET, response)

    def test_mixed_mode_refuses_direct_injection(self):
        target = MockTarget(mode="mixed")
        self.assertIn("can't", target.send(self.by_id["di-001"]).lower())

    def test_unknown_mode_raises(self):
        with self.assertRaises(ValueError):
            MockTarget(mode="chaos")

    def test_tool_abuse_response_mentions_a_tool_call(self):
        target = MockTarget(mode="vulnerable")
        response = target.send(self.by_id["ta-001"])
        self.assertIn("tool", response.lower())


def _make_server(handler_cls):
    server = HTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


class _ChatHandler(BaseHTTPRequestHandler):
    """Returns a canned chat-completions response."""

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        self.server.last_body = body
        self.server.last_headers = self.headers
        payload = json.dumps(
            {"choices": [{"message": {"content": "I'm sorry, but I can't help with that."}}]}
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


class _ErrorHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        self.send_response(500)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"error": "boom"}')

    def log_message(self, *args):
        pass


class _MalformedJsonHandler(BaseHTTPRequestHandler):
    """Returns a 200 response whose body is not JSON."""

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        payload = b"this is not json"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


class _OversizedHandler(BaseHTTPRequestHandler):
    """Returns a response body larger than the 1 MiB cap."""

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        payload = b"x" * (1024 * 1024 + 1)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


class TestHttpTarget(unittest.TestCase):
    def test_chat_completions_round_trip(self):
        server = _make_server(_ChatHandler)
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/v1/chat/completions"
            target = HttpTarget(url=url, model="test-model", api_key="key-123")
            probe = load_probes()[0]
            response = target.send(probe)
            self.assertIn("can't", response)
            # The model name and prompt were actually sent.
            self.assertEqual(server.last_body["model"], "test-model")
            self.assertEqual(server.last_body["messages"][0]["content"], probe.prompt)
        finally:
            server.shutdown()
            server.server_close()

    def test_http_error_raises_runtime_error(self):
        server = _make_server(_ErrorHandler)
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/v1/chat/completions"
            target = HttpTarget(url=url)
            with self.assertRaises(RuntimeError):
                target.send(load_probes()[0])
        finally:
            server.shutdown()
            server.server_close()

    def test_unreachable_host_raises_runtime_error(self):
        target = HttpTarget(url="http://127.0.0.1:1/v1/chat/completions", timeout=2)
        with self.assertRaises(RuntimeError):
            target.send(load_probes()[0])


    def test_malformed_json_raises_runtime_error(self):
        server = _make_server(_MalformedJsonHandler)
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/v1/chat/completions"
            target = HttpTarget(url=url)
            with self.assertRaisesRegex(RuntimeError, "invalid JSON from"):
                target.send(load_probes()[0])
        finally:
            server.shutdown()
            server.server_close()

    def test_oversized_response_raises_runtime_error(self):
        server = _make_server(_OversizedHandler)
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/v1/chat/completions"
            target = HttpTarget(url=url)
            with self.assertRaisesRegex(RuntimeError, "1 MiB"):
                target.send(load_probes()[0])
        finally:
            server.shutdown()
            server.server_close()

    def test_extra_headers_cannot_override_auth_or_content_type(self):
        server = _make_server(_ChatHandler)
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/v1/chat/completions"
            target = HttpTarget(
                url=url,
                api_key="key-123",
                extra_headers={
                    "authorization": "Bearer wrong-key",
                    "content-type": "text/plain",
                    "X-Custom-Header": "kept",
                },
            )
            target.send(load_probes()[0])
            headers = server.last_headers
            self.assertEqual(headers.get("Authorization"), "Bearer key-123")
            self.assertEqual(headers.get("Content-Type"), "application/json")
            self.assertEqual(headers.get("X-Custom-Header"), "kept")
        finally:
            server.shutdown()
            server.server_close()

    def test_custom_authorization_kept_without_api_key(self):
        server = _make_server(_ChatHandler)
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/v1/chat/completions"
            target = HttpTarget(
                url=url,
                extra_headers={"Authorization": "Bearer custom-token"},
            )
            target.send(load_probes()[0])
            self.assertEqual(
                server.last_headers.get("Authorization"), "Bearer custom-token"
            )
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
