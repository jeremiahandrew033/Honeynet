import json
import unittest

from src.session_builder import calculate_session_features


def event(kind, timestamp, payload):
    return {'session_id': 'test-session', 'event_type': kind,
            'timestamp': timestamp, 'raw_payload': json.dumps(payload)}


class SessionTelemetryRobustnessTests(unittest.TestCase):
    def test_non_object_payload_and_non_string_command(self):
        result = calculate_session_features([
            event('cowrie.session.connect', '2026-01-01T00:00:00Z', []),
            event('cowrie.command.input', '2026-01-01T00:00:01Z', {'input': 123}),
            event('cowrie.session.closed', '2026-01-01T00:00:02Z', None),
        ])
        self.assertEqual(result['commands_count'], 1)
        self.assertEqual(result['has_suspicious_tool'], 0)
        self.assertEqual(result['duration_sec'], 2.0)

    def test_nonfinite_duration_falls_back_to_timestamps(self):
        for duration in ('inf', 'nan', '-inf'):
            with self.subTest(duration=duration):
                result = calculate_session_features([
                    event('cowrie.session.connect', '2026-01-01T00:00:00Z', {}),
                    event('cowrie.session.closed', '2026-01-01T00:00:05Z', {'duration': duration}),
                ])
                self.assertEqual(result['duration_sec'], 5.0)

    def test_mixed_timezone_timestamps(self):
        result = calculate_session_features([
            event('cowrie.session.connect', '2026-01-01T00:00:00', {}),
            event('cowrie.session.closed', '2026-01-01T00:00:03Z', {}),
        ])
        self.assertEqual(result['duration_sec'], 3.0)
