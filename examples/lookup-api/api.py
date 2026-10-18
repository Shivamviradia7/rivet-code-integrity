"""Simulated request interface; no HTTP service or dependency installation."""
from db import search_users


def lookup(connection, request):
    name = request.args["name"]
    return search_users(connection, name)
