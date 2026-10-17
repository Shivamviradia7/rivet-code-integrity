import unittest
from api.integrations import fetch_account, fetch_catalog
from api.search import parse_filter, search_users
from domain.accounts import duplicate_pairs, get_account


class Cursor:
    def execute(self, *args):
        self.query = args
        return self

    def fetchall(self):
        return [(1, "Ada")]


class Contracts(unittest.TestCase):
    def test_account_response(self):
        result = fetch_account("acct_42")
        self.assertEqual(result["status"], 200)
        self.assertTrue(result["url"].endswith("acct_42"))

    def test_catalog_response(self):
        self.assertEqual(fetch_catalog()["status"], 200)

    def test_filter_data_contract(self):
        self.assertEqual(parse_filter('{"active": 1}'), {"active": 1})

    def test_search_contract(self):
        self.assertEqual(search_users(Cursor(), "Ada"), [(1, "Ada")])

    def test_account_domain_contract(self):
        self.assertEqual(get_account(4)["id"], 4)

    def test_duplicate_pairs(self):
        self.assertEqual(duplicate_pairs([{"id": 1}, {"id": 2}]), [])


if __name__ == "__main__":
    unittest.main()
