"""network.py - Milestone 4: discovery and mutual-TLS contact listing.

Discovery (UDP broadcast) carries only random nonces and port numbers, never identities.
Everything identifying happens inside mutually authenticated TLS 1.3.
Milestone 5 can add a handler to HANDLERS and reuse _discover/_connect/_send_msg/_recv_msg.

ADDED (M5): the "send_request" handler and connect_to(email), used by `send`.
ADDED (Docker): discovery also uses each network adapter's own broadcast address.
"""
import json
import os
import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import contacts
import pki
import prompts   # ADDED (M5)
import transfer  # ADDED (M5)

DISCOVERY_PORT = int(os.environ.get("SECURE_DROP_DISCOVERY_PORT", "5051"))
BROADCAST_ADDR = os.environ.get("SECURE_DROP_BROADCAST", "255.255.255.255")
PROBE = b"SDROP-PROBE-1"
REPLY = b"SDROP-HERE-1"
NONCE_LEN = 16
DISCOVERY_WAIT = 1.5      # seconds to collect replies
CONN_TIMEOUT = 5.0
MAX_MSG = 64 * 1024


class _State:
    def __init__(self):
        self.my_email = None
        self.server_ctx = None
        self.client_ctx = None
        self.tcp_port = None
        self.sockets = []
        self.stop = threading.Event()


_state = _State()


def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed connection")
        buf += chunk
    return bytes(buf)


def _send_msg(sock, obj):
    """Send one message: 4-byte length followed by JSON."""
    data = json.dumps(obj).encode()
    sock.sendall(struct.pack("!I", len(data)) + data)


def _recv_msg(sock):
    """Receive one length-prefixed JSON message."""
    (n,) = struct.unpack("!I", _recv_exact(sock, 4))
    if n > MAX_MSG:
        raise ValueError("message too large")
    msg = json.loads(_recv_exact(sock, n))
    if not isinstance(msg, dict):
        raise ValueError("malformed message")
    return msg


def _peer_email(tls):
    """Identity comes only from the CA-verified certificate, never from the message."""
    cert = tls.getpeercert() or {}
    for kind, value in cert.get("subjectAltName", ()):
        if kind == "email":
            return value.strip().lower()
    return None


def _handle_list_query(tls, peer_email, msg):
    # Only a yes/no for this authenticated peer; the contact list never leaves the machine.
    _send_msg(tls, {"type": "list_reply", "in_contacts": contacts.is_contact(peer_email)})


def _handle_send_request(tls, peer_email, msg):  # ADDED (M5)
    """Someone wants to send us a file. Only accept offers from our own contacts."""
    entry = contacts.get_contacts().get(peer_email)
    if entry is None:
        _send_msg(tls, {"type": "send_reply", "accept": False, "reason": "not_a_contact"})
        return
    tls.settimeout(transfer.ACCEPT_TIMEOUT + 15)   # the user needs time to answer y/n
    label = f"{entry['name']} <{peer_email}>"       # name from OUR contacts, email from THEIR cert
    saved = transfer.receive_file(tls, msg, label, prompts.broker.ask)
    if saved:
        prompts.notify(f"File from {label} saved to {saved}")


HANDLERS = {"list_query": _handle_list_query,
            "send_request": _handle_send_request}   # ADDED (M5)


def _handle_conn(conn):
    conn.settimeout(CONN_TIMEOUT)
    try:
        with _state.server_ctx.wrap_socket(conn, server_side=True) as tls:
            peer = _peer_email(tls)
            if peer is None:
                return
            msg = _recv_msg(tls)
            handler = HANDLERS.get(msg.get("type"))
            if handler:
                handler(tls, peer, msg)
    except (OSError, ValueError):
        pass   # failed handshake, bad peer, or contact file failed authentication: drop
    finally:
        conn.close()


def _accept_loop(srv):
    while not _state.stop.is_set():
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        threading.Thread(target=_handle_conn, args=(conn,), daemon=True).start()


def _discovery_responder(udp):
    while not _state.stop.is_set():
        try:
            data, addr = udp.recvfrom(64)
        except socket.timeout:
            continue
        except OSError:
            break
        if len(data) == len(PROBE) + NONCE_LEN and data.startswith(PROBE):
            nonce = data[len(PROBE):]
            udp.sendto(REPLY + nonce + struct.pack("!H", _state.tcp_port), addr)


def start(user):
    """Call right after login with users.get_current_user()."""
    server_ctx, client_ctx = pki.build_contexts(user["private_key"], user["certificate"])
    _state.my_email = user["email"].strip().lower()
    _state.server_ctx, _state.client_ctx = server_ctx, client_ctx
    _state.stop.clear()

    srv = socket.create_server(("", 0))          # OS picks a free port
    srv.settimeout(0.5)
    _state.tcp_port = srv.getsockname()[1]

    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    udp.bind(("", DISCOVERY_PORT))
    udp.settimeout(0.5)

    _state.sockets = [srv, udp]
    threading.Thread(target=_accept_loop, args=(srv,), daemon=True).start()
    threading.Thread(target=_discovery_responder, args=(udp,), daemon=True).start()


def is_running():
    return _state.server_ctx is not None


def stop():
    """Call on exit; drops keys and sockets held by this module. Safe if never started."""
    _state.stop.set()
    for s in _state.sockets:
        try:
            s.close()
        except OSError:
            pass
    _state.__init__()


SIOCGIFBRDADDR = 0x8919  # ADDED (Docker): Linux "get interface broadcast address"


def _interface_broadcast_addresses():  # ADDED (Docker)
    """Broadcast address of every network adapter, e.g. 172.18.255.255.

    255.255.255.255 only leaves through the adapter that has the default route
    (the way to the internet). On a network with no internet, like our Docker
    network, there is no such route and Linux refuses to send it
    ("Network is unreachable"). Each adapter's own broadcast address still works.
    """
    try:
        import fcntl  # Linux/macOS only
    except ImportError:
        return []
    found = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _, name in socket.if_nameindex():
            try:
                reply = fcntl.ioctl(s.fileno(), SIOCGIFBRDADDR,
                                    struct.pack("256s", name[:15].encode()))
            except OSError:
                continue  # adapter without an IPv4 broadcast address (e.g. loopback)
            address = socket.inet_ntoa(reply[20:24])
            if address != "0.0.0.0":
                found.append(address)
    return found


def _discover():
    """Broadcast a probe and collect (ip, port) of every SecureDrop client that answers."""
    nonce = os.urandom(NONCE_LEN)
    peers = set()
    # ADDED (Docker): also each adapter's broadcast address, and loopback for
    # several clients on one computer; duplicates removed, order kept.
    targets = list(dict.fromkeys([BROADCAST_ADDR, *_interface_broadcast_addresses(),
                                  "127.255.255.255"]))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.bind(("", 0))
        for _ in range(2):                       # UDP can drop; send twice
            for addr in targets:                 # ADDED (Docker)
                try:                             # ADDED (Docker): one bad address must not stop the rest
                    s.sendto(PROBE + nonce, (addr, DISCOVERY_PORT))
                except OSError:
                    pass
        deadline = time.monotonic() + DISCOVERY_WAIT
        while (remaining := deadline - time.monotonic()) > 0:
            s.settimeout(remaining)
            try:
                data, (ip, _) = s.recvfrom(64)
            except socket.timeout:
                break
            if (len(data) == len(REPLY) + NONCE_LEN + 2 and data.startswith(REPLY)
                    and data[len(REPLY):len(REPLY) + NONCE_LEN] == nonce):
                peers.add((ip, struct.unpack("!H", data[-2:])[0]))
    return peers


def _connect(ip, port):
    """Open a mutually authenticated TLS connection. Returns (tls_socket, peer_email)."""
    raw = socket.create_connection((ip, port), timeout=CONN_TIMEOUT)
    try:
        tls = _state.client_ctx.wrap_socket(raw)
    except Exception:
        raw.close()
        raise
    return tls, _peer_email(tls)


def _query_peer(ip, port):
    try:
        tls, peer = _connect(ip, port)
        with tls:
            if peer is None or peer == _state.my_email:
                return None
            _send_msg(tls, {"type": "list_query"})
            reply = _recv_msg(tls)
            if reply.get("type") == "list_reply" and reply.get("in_contacts") is True:
                return peer
    except (OSError, ValueError):
        pass
    return None


def list_online_contacts():
    """Return [(name, email)] meeting all three conditions from the spec."""
    book = contacts.get_contacts()
    peers = _discover()
    if not peers:
        return []
    with ThreadPoolExecutor(max_workers=min(16, len(peers))) as pool:
        confirmed = {e for e in pool.map(lambda p: _query_peer(*p), peers) if e}
    return sorted((book[e]["name"], e) for e in confirmed if e in book)

def connect_to(email):  # ADDED (M5)
    """Open a mutual-TLS connection to the online client whose CA certificate says `email`.

    Returns the TLS socket, or None if that contact is not online.
    """
    email = email.strip().lower()
    for ip, port in _discover():
        try:
            tls, peer = _connect(ip, port)
        except (OSError, ValueError):
            continue
        if peer == email:
            return tls
        tls.close()
    return None
