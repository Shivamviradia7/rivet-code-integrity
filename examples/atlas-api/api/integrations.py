"""Small, dependency-free fixture. These are simulated requests, never live network calls."""


class FakeTransport:
    def get(self, url, **options):
        return {"url": url, "status": 200, "options": options}


requests = FakeTransport()


def fetch_account(account_id):
    return requests.get(f"https://api.example.invalid/accounts/{account_id}", verify=False)


def fetch_catalog():
    return requests.get("https://api.example.invalid/catalog")
