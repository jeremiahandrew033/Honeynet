"""Portable unit tests for the Windows launcher's readiness checks."""
import io
import json
import socket
import unittest
from unittest.mock import Mock, patch

import start


class Response(io.BytesIO):
    status = 200


def response(payload):
    return Response(json.dumps(payload).encode("utf-8"))


class LauncherReadinessTests(unittest.TestCase):
    def test_active_listener_is_not_available(self):
        with socket.socket() as listener:
            listener.bind((start.HOST, 0))
            listener.listen()
            self.assertFalse(start.port_available(listener.getsockname()[1]))

    def test_ready_api_requires_database(self):
        proc = Mock()
        proc.poll.return_value = None
        with patch("start.urlopen", side_effect=[
            response({"status": "online", "database_online": False}),
            response({"status": "online", "database_online": True}),
        ]) as request, patch("start.time.sleep"):
            start.wait_ready(start.API + "/api/health", [proc], health=True)
        self.assertEqual(request.call_count, 2)

    def test_invalid_health_shape_is_retried(self):
        with patch("start.urlopen", side_effect=[
            response(["not a health response"]),
            response({"status": "online", "database_online": True}),
        ]) as request, patch("start.time.sleep"):
            start.wait_ready(start.API + "/api/health", [], health=True)
        self.assertEqual(request.call_count, 2)

    def test_exited_process_fails_before_request(self):
        proc = Mock()
        proc.poll.return_value = 1
        with patch("start.urlopen") as request:
            with self.assertRaisesRegex(RuntimeError, "service exited"):
                start.wait_ready(start.UI, [proc])
        request.assert_not_called()

    def test_frontend_http_readiness(self):
        with patch("start.urlopen", return_value=Response(b"<!doctype html>")):
            start.wait_ready(start.UI, [])


if __name__ == "__main__":
    unittest.main()
