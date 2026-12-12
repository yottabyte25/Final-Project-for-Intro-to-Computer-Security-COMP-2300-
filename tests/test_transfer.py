"""ADDED: proves the Milestone 5 replay protection works.  Run: python3 -m pytest -q tests"""
import os
import socket
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import transfer  # noqa: E402


def pair(seq):
    a, b = socket.socketpair()
    return transfer.SeqChannel(a, seq, 0), transfer.SeqChannel(b, 0, seq), a


def test_starting_numbers_are_random():
    assert len({transfer.random_seq() for _ in range(100)}) == 100


def test_in_order_messages_accepted():
    start = transfer.random_seq()
    sender, receiver, _ = pair(start)
    for i in range(3):
        sender.send(transfer.FRAME_DATA, b"chunk%d" % i)
    assert [receiver.recv()[1] for _ in range(3)] == [b"chunk0", b"chunk1", b"chunk2"]


def test_replayed_message_rejected():
    start = transfer.random_seq()
    sender, receiver, raw = pair(start)
    sender.send(transfer.FRAME_DATA, b"pay $1")
    frame = transfer.HEADER.pack(6, start, transfer.FRAME_DATA) + b"pay $1"
    raw.sendall(frame)                      # an attacker re-sends the same frame
    assert receiver.recv()[1] == b"pay $1"
    with pytest.raises(ValueError, match="replayed or out-of-order"):
        receiver.recv()


def test_skipped_or_reordered_message_rejected():
    start = transfer.random_seq()
    sender, receiver, _ = pair(start)
    sender.send_seq += 1                    # message number start is "lost"
    sender.send(transfer.FRAME_DATA, b"later")
    with pytest.raises(ValueError, match="replayed or out-of-order"):
        receiver.recv()


def test_file_names_cannot_escape_the_download_folder():
    assert transfer.safe_filename("../../etc/passwd") == "passwd"
    assert transfer.safe_filename("..\\..\\x.txt") == "x.txt"
    assert transfer.safe_filename(".bashrc") == "bashrc"
