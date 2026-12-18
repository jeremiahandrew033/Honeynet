"""Regression coverage for the public API health contract."""

import unittest
from unittest.mock import patch

from src import api


class TestAPIHealthRegression(unittest.TestCase):
    def test_database_availability_is_reported_independently(self):
        for online, message in ((True, "Available"), (False, "Unavailable")):
            with self.subTest(database_online=online):
                with patch.object(api, "check_database_status", return_value=(online, message)) as check:
                    result = api.api_health()

                check.assert_called_once_with(api.DB_PATH)
                self.assertEqual(result, {
                    "status": "online",
                    "database_online": online,
                    "database_status": message,
                    "read_only": True,
                })


if __name__ == "__main__":
    unittest.main()
