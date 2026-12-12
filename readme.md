# SecureDrop
Intro to Computer Security final project (COMP 2300). Secure file transfer tool in Python.

Run: `./secure_drop` (or `python3 secure_drop.py`)

## Files

| File | Milestone | What it does |
| --- | --- | --- |
| `secure_drop.py` | all | Entry point and the `secure_drop>` shell |
| `secure_drop` | all | Executable launcher with the name the assignment asks for |
| `users.py` | 1, 2 | Registration (scrypt verifier, key pair, certificate) and login |
| `crypto_utils.py` | 1–3 | scrypt, AES-256-GCM, key pair and CSR helpers |
| `storage.py` | 1–3 | The only module that reads or writes files (atomic, owner-only) |
| `contacts.py` | 3 | Contact list, encrypted and authenticated as one AES-GCM blob |
| `pki.py` | 1, 4 | The trusted test CA, and the mutual TLS 1.3 contexts |
| `network.py` | 4, 5 | UDP discovery, the TLS server, `list`, and connecting for `send` |
| `transfer.py` | 5 | File transfer with random-seeded sequence numbers and a SHA-256 check |
| `prompts.py` | 5 | Lets the receiver answer an incoming file offer from the shell |
| `ca/` | — | Ready-made test CA that every client trusts |

## Run in Docker (recommended for the demo)

Three clients, `client_a`, `client_b` and `client_c`, on a private network with
no internet access. Building needs internet once (to install `cryptography`).

```bash
docker compose up -d --build                 # build and start 3 containers
docker compose exec client_a ./secure_drop   # terminal 1 (user A)
docker compose exec client_b ./secure_drop   # terminal 2 (user B)
docker compose exec client_c ./secure_drop   # terminal 3 (user C)
docker compose down                          # stop; also deletes all users
```

Received files go to `/app/data/received/` inside the receiving container.

## Run without Docker (Mac/Linux)

```bash
pip install -r requirements.txt
SECURE_DROP_DATA_DIR=data_a ./secure_drop    # terminal 1
SECURE_DROP_DATA_DIR=data_b ./secure_drop    # terminal 2
SECURE_DROP_DATA_DIR=data_c ./secure_drop    # terminal 3
```

## Settings (environment variables)

| Variable | Default | Purpose |
| --- | --- | --- |
| `SECURE_DROP_DATA_DIR` | `./data` | This client's user, contacts and certificate |
| `SECURE_DROP_CA_DIR` | `./ca` | The trusted CA (key used at registration) |
| `SECURE_DROP_DOWNLOAD_DIR` | `<data dir>/received` | Where received files are saved |
| `SECURE_DROP_DISCOVERY_PORT` | `5051` | UDP discovery port (same on all clients) |
| `SECURE_DROP_BROADCAST` | `255.255.255.255` | Extra broadcast address (each adapter's own is always added) |

## Rubric checks

```bash
pip install pexpect
python3 tests/rubric_check.py            # 3 clients on this machine
python3 tests/rubric_check.py --docker   # inside the 3 containers (fresh: down, then up -d)
```
