# This file runs simulated attacks to test how resilient code actually is.
#
# The scanner (scanner.py) finds risky patterns by READING code.
# This file goes a step further: for each pattern, it takes a small vulnerable
# function and a hardened (fixed) version of the same function, throws a real
# attack payload at both, and checks what actually happened.
#
# So the scanner says "this line looks dangerous", and the simulation proves
# WHY it's dangerous and that the fix in docs/rules.md really holds up.
#
# Everything here is sandboxed on purpose:
#   - SQL runs against an in-memory SQLite database (no file gets created)
#   - the "malicious" code only does harmless things (os.getcwd, echo, or
#     calling a function in this file that just logs that it was called)
#   - nothing touches the network or deletes anything
#
# Fun fact: running "vulnscout scan" on this file flags it, because it
# contains eval, shell=True, pickle.loads and md5 on purpose. That's expected.
#
# Not simulated yet: VS004 (hardcoded secrets) and VS006 (TLS verification).
# Those need git history or a man-in-the-middle setup to demo properly.

import ast
import hashlib
import json
import os
import pickle
import sqlite3
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class SimResult:
    """The outcome of one simulated attack against both versions of the code."""

    rule_id: str                  # scanner rule this attack lines up with, e.g. "VS003"
    attack: str                   # short name of the attack
    payload: str                  # what the attacker sent
    vulnerable_compromised: bool  # did the attack work on the vulnerable version?
    hardened_compromised: bool    # did the attack work on the fixed version?
    evidence: str                 # one line explaining what actually happened
    skipped: bool = False         # True if this attack can't run on this OS


# VS003: SQL injection


def _make_users_db() -> sqlite3.Connection:
    """Build a tiny throwaway users table that only exists in memory."""
    # ":memory:" means the database lives in RAM and disappears when closed
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (name TEXT, password TEXT, role TEXT)")
    conn.executemany(
        "INSERT INTO users VALUES (?, ?, ?)",
        [
            ("alice", "a1ice!pw", "user"),
            ("bob", "b0b$pw", "user"),
            ("admin", "Sup3r$ecret", "admin"),
        ],
    )
    return conn


def simulate_sql_injection() -> SimResult:
    """VS003: try to log in without knowing any username or password."""
    # Classic login bypass. The ' closes the string early, and OR '1'='1'
    # makes the WHERE clause true for every single row in the table.
    payload = "' OR '1'='1"
    conn = _make_users_db()

    # vulnerable: input is pasted straight into the SQL text (exactly what VS003 flags)
    vuln_rows = conn.execute(
        f"SELECT name FROM users WHERE name = '{payload}' AND password = '{payload}'"
    ).fetchall()

    # hardened: parameterized query. The ? placeholders mean the database
    # inserts the payload as DATA, so the quote can never end the string.
    safe_rows = conn.execute(
        "SELECT name FROM users WHERE name = ? AND password = ?", (payload, payload)
    ).fetchall()
    conn.close()

    # The attacker never had real credentials, so ANY row back means they got in
    stolen = ", ".join(row[0] for row in vuln_rows)
    return SimResult(
        rule_id="VS003",
        attack="SQL injection (login bypass)",
        payload=payload,
        vulnerable_compromised=len(vuln_rows) > 0,
        hardened_compromised=len(safe_rows) > 0,
        evidence=f"vulnerable login returned {len(vuln_rows)} account(s) ({stolen}); "
                 f"parameterized login returned {len(safe_rows)}",
    )


# VS001: eval / exec


def simulate_eval() -> SimResult:
    """VS001: send an "input" that is secretly Python code."""
    # The app expects plain data like "[1, 2, 3]", but the attacker sends code
    # that reaches into the os module. getcwd() is harmless, but if this works
    # then os.system("anything") would work too.
    payload = "__import__('os').getcwd()"

    # vulnerable: eval runs whatever string it's given
    try:
        vuln_hit = eval(payload) == os.getcwd()  # on purpose, this IS the demo
    except Exception:
        vuln_hit = False

    # hardened: literal_eval only accepts plain values (numbers, strings, lists, dicts)
    # and raises an error on anything that would need to run code
    try:
        ast.literal_eval(payload)
        safe_hit = True  # if it ever got through, count it as a failure
    except (ValueError, SyntaxError):
        safe_hit = False

    return SimResult(
        rule_id="VS001",
        attack="Code injection through eval()",
        payload=payload,
        vulnerable_compromised=vuln_hit,
        hardened_compromised=safe_hit,
        evidence="eval() imported os and ran it; literal_eval() rejected it as not plain data",
    )


# VS002: shell injection


def simulate_shell_injection() -> SimResult:
    """VS002: sneak a second command into a shell call."""
    # The app runs "echo <filename>". The ; ends that command and starts a new one.
    # Here the "new command" is just another echo, but it could be anything.
    marker = "VULNSCOUT_INJECTED"
    payload = f"report.txt; echo {marker}"

    # Windows cmd doesn't use ; the same way and has no echo program,
    # so this demo only runs on macOS / Linux
    if sys.platform == "win32":
        return SimResult(
            rule_id="VS002", attack="Shell command injection", payload=payload,
            vulnerable_compromised=False, hardened_compromised=False,
            evidence="skipped on Windows", skipped=True,
        )

    # vulnerable: the whole string goes through /bin/sh, so the ; gets obeyed
    vuln = subprocess.run("echo " + payload, shell=True, capture_output=True, text=True)

    # hardened: list form, no shell involved, so the payload is ONE literal argument
    safe = subprocess.run(["echo", payload], capture_output=True, text=True)

    # If the marker shows up on its OWN line, a second command really ran.
    # In the safe run the marker is still printed, but as part of the same plain line.
    vuln_hit = marker in vuln.stdout.splitlines()
    safe_hit = marker in safe.stdout.splitlines()

    return SimResult(
        rule_id="VS002",
        attack="Shell command injection",
        payload=payload,
        vulnerable_compromised=vuln_hit,
        hardened_compromised=safe_hit,
        evidence="shell=True ran a second, injected command; "
                 "list args printed the payload as harmless text",
    )


# VS007: unsafe deserialization

# Every time "attacker code" runs during the pickle demo, it gets logged here.
# This stands in for something nasty like os.system or a reverse shell.
_PAYLOAD_LOG: list[str] = []


def _attacker_callback(msg: str) -> str:
    """The function the malicious pickle tricks Python into calling."""
    _PAYLOAD_LOG.append(msg)
    return msg


class _EvilPickle:
    """An object whose pickled form says "call _attacker_callback when loaded"."""

    # __reduce__ tells pickle how to rebuild an object: (function, arguments).
    # pickle.loads will CALL that function, and the attacker gets to choose it.
    def __reduce__(self):
        return (_attacker_callback, ("code ran during pickle.loads",))


def simulate_unsafe_deserialization() -> SimResult:
    """VS007: load a crafted file that runs code the moment it's opened."""
    _PAYLOAD_LOG.clear()

    # vulnerable: the app pickle.loads() a file it got from somewhere else
    malicious_bytes = pickle.dumps(_EvilPickle())
    pickle.loads(malicious_bytes)  # on purpose, this IS the demo
    vuln_hit = len(_PAYLOAD_LOG) > 0
    _PAYLOAD_LOG.clear()

    # hardened: JSON can only build dicts, lists, strings and numbers.
    # Even if the attacker writes something that LOOKS like an instruction,
    # it just comes back as plain text and nothing gets called.
    json_payload = '{"__reduce__": ["_attacker_callback", "code ran during json.loads"]}'
    json.loads(json_payload)
    safe_hit = len(_PAYLOAD_LOG) > 0

    return SimResult(
        rule_id="VS007",
        attack="Unsafe deserialization (pickle)",
        payload="pickled object whose __reduce__ calls an attacker function",
        vulnerable_compromised=vuln_hit,
        hardened_compromised=safe_hit,
        evidence="pickle.loads called the attacker's function; json.loads only returned a dict",
    )


# VS005: weak hashes

# A tiny "wordlist" of common passwords. Real attackers use lists with
# billions of entries (like rockyou.txt), but 8 is enough to show the idea.
COMMON_PASSWORDS = [
    "password", "123456", "qwerty", "letmein123",
    "iloveyou", "admin", "welcome1", "monkey",
]


def simulate_weak_hash() -> SimResult:
    """VS005: crack a leaked password hash with a precomputed lookup table."""
    victim_password = "letmein123"

    # Attacker prep, done ONCE ahead of time: md5 every common password.
    # Now cracking any unsalted md5 hash is just a dictionary lookup.
    lookup_table = {hashlib.md5(w.encode()).hexdigest(): w for w in COMMON_PASSWORDS}

    # vulnerable: the database leaks an unsalted md5 hash (what VS005 flags)
    leaked_md5 = hashlib.md5(victim_password.encode()).hexdigest()
    vuln_cracked = lookup_table.get(leaked_md5)

    # hardened: random salt + slow key derivation (PBKDF2 with 100k rounds).
    # The salt makes the same password hash differently for every user,
    # so a table built ahead of time is useless.
    # (Honest limit: someone could still guess one password at a time,
    # it's just WAY slower. That's the point of the 100k rounds.)
    salt = os.urandom(16)
    leaked_strong = hashlib.pbkdf2_hmac(
        "sha256", victim_password.encode(), salt, 100_000
    ).hex()
    safe_cracked = lookup_table.get(leaked_strong)

    return SimResult(
        rule_id="VS005",
        attack="Precomputed hash lookup (password cracking)",
        payload=f"lookup table of {len(COMMON_PASSWORDS)} common passwords",
        vulnerable_compromised=vuln_cracked is not None,
        hardened_compromised=safe_cracked is not None,
        evidence=f"md5 hash cracked instantly to '{vuln_cracked}'; "
                 f"salted PBKDF2 hash wasn't in the table",
    )


# runner

# Same idea as ALL_RULES in rules/__init__.py: a new attack only needs to be added here.
ALL_SIMULATIONS: list[Callable[[], SimResult]] = [
    simulate_eval,
    simulate_shell_injection,
    simulate_sql_injection,
    simulate_weak_hash,
    simulate_unsafe_deserialization,
]


def run_simulations() -> list[SimResult]:
    """Run every attack and collect the results."""
    return [sim() for sim in ALL_SIMULATIONS]
