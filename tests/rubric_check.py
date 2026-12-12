"""ADDED: replays every implementation test case from the final-project rubric.

Usage:
    pip install pexpect
    python3 tests/rubric_check.py            # 3 clients on this computer (Mac/Linux)
    python3 tests/rubric_check.py --docker   # inside the 3 containers (run on fresh ones:
                                             # docker compose down; docker compose up -d)
Users UA, UB, UC are registered on clients A, B, C; UD and UE never exist.
"""
import hashlib
import os
import random
import subprocess
import sys
import tempfile

import pexpect

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCKER = "--docker" in sys.argv
PW = "s3cretpass!"
TMP = tempfile.mkdtemp(prefix="sd-rubric-")
PORT = str(random.randint(40000, 49000))


def spawn(client):
    if DOCKER:
        return pexpect.spawn(f"docker compose exec client_{client} ./secure_drop",
                             cwd=ROOT, encoding="utf-8", timeout=40)
    env = dict(os.environ, SECURE_DROP_DATA_DIR=f"{TMP}/{client}",
               SECURE_DROP_DISCOVERY_PORT=PORT)
    return pexpect.spawn(f"{ROOT}/secure_drop", env=env, cwd=TMP, encoding="utf-8", timeout=40)


def run(client, *argv):
    if DOCKER:
        return subprocess.run(["docker", "compose", "exec", "-T", f"client_{client}", *argv],
                              cwd=ROOT, capture_output=True, text=True).stdout
    return subprocess.run(list(argv), cwd=TMP, capture_output=True, text=True).stdout


def ok(label):
    print("PASS:", label)


def register(client, name, email):
    p = spawn(client)
    p.expect(r"\(y/n\)\? "); p.sendline("y")
    p.expect("Full Name: "); p.sendline(name)
    p.expect("Email Address: "); p.sendline(email)
    p.expect("Enter Password: "); p.sendline(PW)
    p.expect("Re-enter Password: "); p.sendline(PW)
    p.expect("User Registered.")
    p.expect(pexpect.EOF)
    assert "No CA key" not in p.before, "certificate was not issued"


def attempt(p, email, password):
    p.expect("Email Address: "); p.sendline(email)
    p.expect("Password: "); p.sendline(password)


def add(p, name, email):
    p.sendline("add")
    p.expect("Full Name: "); p.sendline(name)
    p.expect("Email Address: "); p.sendline(email)
    p.expect("Contact Added."); p.expect("secure_drop> ")


def listing(p):
    p.sendline("list"); p.expect("secure_drop> ")
    return p.before


# Milestone 1
for c, n, e in (("a", "User A", "ua@x.com"), ("b", "User B", "ub@x.com"), ("c", "User C", "uc@x.com")):
    register(c, n, e)
ok("M1 register UA, UB, UC (certificates issued automatically)")

# Milestone 2
A = spawn("a")
attempt(A, "ub@x.com", PW); A.expect("Combination Invalid"); ok("M2 UB->CA rejected")
attempt(A, "ua@x.com", ""); A.expect("Combination Invalid"); ok("M2 empty password rejected")
attempt(A, "ua@x.com", PW); A.expect("secure_drop> "); ok("M2 UA->CA correct login")
B = spawn("b"); attempt(B, "ub@x.com", PW); B.expect("secure_drop> ")
C = spawn("c"); attempt(C, "uc@x.com", PW); C.expect("secure_drop> ")

# Milestone 3
for n, e in (("User B", "ub@x.com"), ("User D", "ud@x.com"), ("User E", "ue@x.com")):
    add(A, n, e)
for n, e in (("User A", "ua@x.com"), ("User C", "uc@x.com")):
    add(B, n, e)
add(C, "User B", "ub@x.com")
ok("M3 contacts added (UD and UE never registered)")

# Milestone 4
A.sendline("lst"); A.expect("Unknown command"); A.expect("secure_drop> "); ok("M4 'lst' handled")
a, b, c = listing(A), listing(B), listing(C)
assert "ub@x.com" in a and "uc@x.com" not in a, a
assert "ua@x.com" in b and "uc@x.com" in b, b
assert "ub@x.com" in c and "ua@x.com" not in c, c
ok("M4 list: A sees UB; B sees UA and UC; C sees UB")

# Milestone 5
src = "/app/report.bin" if DOCKER else f"{TMP}/report.bin"
run("a", "python3", "-c", f"import os; open('{src}', 'wb').write(os.urandom(20 * 1024 * 1024))")
A.sendline(f"send ud@x.com {src}"); A.expect("not online"); A.expect("secure_drop> ")
ok("M5 UA->UD (offline) fails cleanly")
A.sendline(f"send ub@x.com {src}")
B.expect(r"Accept \(y/n\)\? "); B.sendline("y")
A.expect("successfully transferred", timeout=120); A.expect("secure_drop> ")
B.expect(r"saved to (\S+)")
saved = B.match.group(1)
ok("M5 UA@CA -> UB@CB 20 MB file transferred")
h1 = run("a", "sha256sum", src).split()[0]
h2 = run("b", "sha256sum", saved).split()[0]
assert h1 == h2, (h1, h2)
ok(f"M5 sha256sum identical on both sides ({h1[:16]}...)")

for p in (A, B, C):
    p.sendline("exit"); p.expect(pexpect.EOF)
print("\nAll rubric cases passed" + (" in Docker." if DOCKER else "."))
