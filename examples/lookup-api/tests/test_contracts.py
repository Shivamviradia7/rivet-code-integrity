import sqlite3
import unittest

from db import search_users


class Contracts(unittest.TestCase):
    def setUp(self):
        self.connection = sqlite3.connect(":memory:")
        self.addCleanup(self.connection.close)
        self.connection.execute("CREATE TABLE users (id INTEGER, name TEXT)")
        self.connection.executemany("INSERT INTO users VALUES (?, ?)", [(1, "Alice"), (2, "Bob")])

    def test_exact_name_retains_rows_and_shape(self):
        self.assertEqual(search_users(self.connection, "Alice"), [(1, "Alice")])

    def test_absent_name_returns_empty_list(self):
        self.assertEqual(search_users(self.connection, "Unknown"), [])
