"""Intentionally vulnerable training fixture. Never deploy this version."""


def search_users(connection, name):
    query = f"SELECT id, name FROM users WHERE name = '{name}'"
    return connection.execute(query).fetchall()
