# Cas de test des règles Semgrep personnalisées (semgrep --test).
import hashlib
import os
import subprocess

import flask
from flask import request


def shell_injection():
    host = request.args.get("host")
    # ruleid: devsecops.python.flask-tainted-shell-command
    subprocess.check_output(f"ping -c 1 {host}", shell=True)
    # ruleid: devsecops.python.flask-tainted-shell-command
    os.system("ping " + flask.request.form["host"])
    # ok: devsecops.python.flask-tainted-shell-command
    subprocess.check_output(["ping", "-c", "1", host])
    # ok: devsecops.python.flask-tainted-shell-command
    subprocess.check_output("ping -c 1 localhost", shell=True)


def sql(cur, name):
    # ruleid: devsecops.python.sql-query-string-building
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    # ruleid: devsecops.python.sql-query-string-building
    cur.execute("SELECT * FROM users WHERE name = '%s'" % name)
    # ruleid: devsecops.python.sql-query-string-building
    cur.execute("SELECT * FROM users WHERE name = '{}'".format(name))
    # ruleid: devsecops.python.sql-query-string-building
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
    # ok: devsecops.python.sql-query-string-building
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))


def hash_password(password):
    # ruleid: devsecops.python.weak-password-hash
    return hashlib.md5(password.encode()).hexdigest()


def store_pwd(pwd):
    # ruleid: devsecops.python.weak-password-hash
    return hashlib.sha1(pwd.encode()).hexdigest()


def file_checksum(data):
    # ok: devsecops.python.weak-password-hash
    return hashlib.md5(data).hexdigest()
