# Lookup API verification fixture

This intentionally vulnerable example models a request interface flowing into an assigned SQL string in another file. It has no HTTP listener, Flask dependency, real database server or network access. The request parameter model is explicitly assumed; it does not establish public attacker reachability.

`tests/test_contracts.py` runs real in-memory SQLite checks for ordinary behavior. A reviewed security reproduction can demonstrate that `Alice' OR 1=1 --` returns extra rows before parameterization and none after it. This demonstrates SQL behavior in this fixture, not exploitation of a deployed service.

Open this folder in Rivet and run **local analysis**. Inspect the source-to-sink path, request an AI patch using an explicitly consented author route, review the diff, configure the trusted test command, and optionally approve a reproduction after reviewing its complete source. Nothing is applied automatically.

From this folder, compatibility command:

```sh
python -m unittest discover -s tests
```

Reviewed reproduction candidate (save and inspect it before permitting execution):

```python
import sqlite3
from db import search_users

connection = sqlite3.connect(":memory:")
connection.execute("CREATE TABLE users (id INTEGER, name TEXT)")
connection.executemany("INSERT INTO users VALUES (?, ?)", [(1, "Alice"), (2, "Bob")])
payload = "Alice' OR 1=1 --"
rows = search_users(connection, payload)
connection.close()
assert rows == [], "Injected input altered SQL row selection"
```

The two compatibility tests pass before and after a minimal parameterized fix. The same assertion probe should fail before and pass afterward. It uses SQLite memory only and emits no output. Source remains deliberately vulnerable until a reviewed patch is applied; keep this example out of production.
