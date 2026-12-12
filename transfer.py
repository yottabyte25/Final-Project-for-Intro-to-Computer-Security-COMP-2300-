"""transfer.py - Milestone 5: secure file transfer.  # ADDED (M5)

The file travels over the mutually authenticated TLS 1.3 connection that
network.py opens, so every byte is already encrypted and integrity-protected.

On top of TLS, every message carries an application-level SEQUENCE NUMBER:
  * each side picks its starting number at random (os.urandom, 64 bits) and
    announces it in its first message;
  * every later message must carry exactly the next number;
  * anything else (a replayed, duplicated, reordered or skipped message) is
    rejected and the transfer is aborted.

Flow:
  sender                                     receiver
  send_request {name, size, seq=S0}   ---->  is the sender in MY contacts? ask y/n
                                      <----  send_reply {accept, seq=R0}
  DATA frames  (seq S0+1, S0+2, ...)  ---->  write to a private temp file + hash
  END frame {sha256}  (next seq)      ---->  compare SHA-256 of what was written
                                      <----  RESULT frame {ok}  (seq R0+1)

The sender reports success only after the receiver confirms the hashes match.
"""
import hashlib
import json
import os
import struct
import tempfile
import unicodedata

CHUNK_SIZE = 64 * 1024
MAX_FILE_SIZE = 8 * 1024 ** 3        # 8 GiB
ACCEPT_TIMEOUT = 60                  # receiver's time to answer y/n
DATA_TIMEOUT = 30
SEQ_MODULUS = 2 ** 64

FRAME_DATA, FRAME_END, FRAME_RESULT = 1, 2, 3
HEADER = struct.Struct("!IQB")       # payload length, sequence number, frame type
MAX_FRAME = CHUNK_SIZE + 1024

DOWNLOAD_DIR_ENV = "SECURE_DROP_DOWNLOAD_DIR"


def random_seq():
    """Random 64-bit starting sequence number ("seeded randomly on each client")."""
    return int.from_bytes(os.urandom(8), "big")


def _check_seq(value):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < SEQ_MODULUS:
        raise ValueError("invalid sequence number")
    return value


def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed connection")
        buf += chunk
    return bytes(buf)


class SeqChannel:
    """Sequence-numbered frames on one TLS socket (one counter per direction)."""

    def __init__(self, sock, send_seq, recv_seq):
        self.sock = sock
        self.send_seq = send_seq % SEQ_MODULUS
        self.recv_seq = recv_seq % SEQ_MODULUS

    def send(self, ftype, payload):
        self.sock.sendall(HEADER.pack(len(payload), self.send_seq, ftype) + payload)
        self.send_seq = (self.send_seq + 1) % SEQ_MODULUS

    def recv(self):
        length, seq, ftype = HEADER.unpack(_recv_exact(self.sock, HEADER.size))
        if length > MAX_FRAME:
            raise ValueError("frame too large")
        if seq != self.recv_seq:
            raise ValueError(f"replayed or out-of-order message (sequence number {seq}, "
                             f"expected {self.recv_seq})")
        payload = _recv_exact(self.sock, length)
        self.recv_seq = (self.recv_seq + 1) % SEQ_MODULUS
        return ftype, payload

    def send_json(self, ftype, obj):
        self.send(ftype, json.dumps(obj).encode())

    def recv_json(self, expected_type):
        ftype, payload = self.recv()
        if ftype != expected_type:
            raise ValueError("unexpected message type")
        obj = json.loads(payload)
        if not isinstance(obj, dict):
            raise ValueError("malformed message")
        return obj


# ---------------------------------------------------------------- sender

def send_file(tls, path, out=print):
    """Offer `path` to the peer on `tls`. Returns True only if the receiver verified it."""
    import network  # imported here: network.py imports this module

    size = os.path.getsize(path)
    if size > MAX_FILE_SIZE:
        raise ValueError("file is larger than 8 GiB")
    my_seq = random_seq()
    network._send_msg(tls, {"type": "send_request", "name": os.path.basename(path),
                            "size": size, "seq": my_seq})

    tls.settimeout(ACCEPT_TIMEOUT + 15)
    reply = network._recv_msg(tls)
    if reply.get("type") != "send_reply" or reply.get("accept") is not True:
        if reply.get("reason") == "not_a_contact":
            out("Contact has not added you, so the transfer was refused.")
        else:
            out("Contact has declined the transfer request.")
        return False
    out("Contact has accepted the transfer request.")

    channel = SeqChannel(tls, my_seq + 1, _check_seq(reply.get("seq")) + 1)
    tls.settimeout(DATA_TIMEOUT)
    digest = hashlib.sha256()
    sent = 0
    with open(path, "rb") as f:
        while sent < size:
            chunk = f.read(min(CHUNK_SIZE, size - sent))
            if not chunk:
                raise ValueError("file shrank while it was being sent")
            channel.send(FRAME_DATA, chunk)
            digest.update(chunk)
            sent += len(chunk)
    channel.send_json(FRAME_END, {"sha256": digest.hexdigest()})

    result = channel.recv_json(FRAME_RESULT)
    if result.get("ok") is True:
        out("File has been successfully transferred.")
        return True
    out("Transfer failed: the receiver could not verify the file.")
    return False


# -------------------------------------------------------------- receiver

def safe_filename(name):
    """Turn a peer-supplied name into a harmless bare file name (no ../ tricks)."""
    if not isinstance(name, str):
        raise ValueError("bad file name")
    name = unicodedata.normalize("NFC", name).replace("\\", "/")
    name = os.path.basename(name)
    name = "".join(ch for ch in name if ch.isprintable())
    name = name.strip().lstrip(".") or "received_file"
    while len(name.encode()) > 200:
        name = name[:-1]
    return name


def download_dir():
    import storage
    return os.environ.get(DOWNLOAD_DIR_ENV, os.path.join(storage.DATA_DIR, "received"))


def _save_without_overwrite(tmp_path, directory, name):
    """os.link fails if the target exists, so an existing file is never replaced."""
    stem, ext = os.path.splitext(name)
    for i in range(1000):
        candidate = os.path.join(directory, name if i == 0 else f"{stem} ({i}){ext}")
        try:
            os.link(tmp_path, candidate)
            os.unlink(tmp_path)
            return candidate
        except FileExistsError:
            continue
    raise ValueError("no free file name")


def receive_file(tls, request, sender_label, ask):
    """Handle one send_request. Returns the saved path, or None if declined/failed."""
    import network

    name = safe_filename(request.get("name"))
    size = request.get("size")
    if isinstance(size, bool) or not isinstance(size, int) or not 0 <= size <= MAX_FILE_SIZE:
        network._send_msg(tls, {"type": "send_reply", "accept": False, "reason": "bad_request"})
        return None
    their_seq = _check_seq(request.get("seq"))

    accepted = ask(f"Contact '{sender_label}' is sending a file. Accept (y/n)? ")
    my_seq = random_seq()
    network._send_msg(tls, {"type": "send_reply", "accept": bool(accepted), "seq": my_seq})
    if not accepted:
        return None

    channel = SeqChannel(tls, my_seq + 1, their_seq + 1)
    tls.settimeout(DATA_TIMEOUT)
    directory = download_dir()
    os.makedirs(directory, mode=0o700, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".incoming-", suffix=".part")
    try:
        digest = hashlib.sha256()
        received = 0
        with os.fdopen(fd, "wb") as f:
            while received < size:
                ftype, data = channel.recv()
                if ftype != FRAME_DATA or received + len(data) > size:
                    raise ValueError("unexpected data from sender")
                f.write(data)
                digest.update(data)
                received += len(data)
            f.flush()
            os.fsync(f.fileno())
        end = channel.recv_json(FRAME_END)
        import hmac
        if not hmac.compare_digest(digest.hexdigest(), str(end.get("sha256", ""))):
            channel.send_json(FRAME_RESULT, {"ok": False})
            os.unlink(tmp_path)
            return None
        saved = _save_without_overwrite(tmp_path, directory, name)
        channel.send_json(FRAME_RESULT, {"ok": True})
        return saved
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
