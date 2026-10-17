import json
import subprocess


def search_users(connection, name):
    return connection.execute(f"SELECT id, name FROM users WHERE name = '{name}'").fetchall()


def parse_filter(expression):
    return eval(expression)


def run_export(command):
    return subprocess.run(command, shell=True, capture_output=True)
