"""prompts.py - lets a background thread ask the user a y/n question.  # ADDED (M5)

The main thread is blocked in input("secure_drop> ") while the network thread
receives a file offer.  The network thread calls broker.ask(); the question is
printed, and the shell (secure_drop.py) hands the user's NEXT line to
broker.answer() instead of treating it as a command.
"""
import threading
from collections import deque

ACCEPT_TIMEOUT = 60  # seconds to answer before the offer counts as declined

_print_lock = threading.Lock()


def notify(message):
    """Print a message from a background thread, then redraw the shell prompt."""
    with _print_lock:
        print(f"\n  {message}\nsecure_drop> ", end="", flush=True)


class _Question:
    def __init__(self, text):
        self.text = text
        self.done = threading.Event()
        self.answer = False


class PromptBroker:
    def __init__(self):
        self._lock = threading.Lock()
        self._queue = deque()

    def ask(self, text, timeout=ACCEPT_TIMEOUT):
        """Called by the network thread. Blocks until answered; a timeout means no."""
        question = _Question(text)
        with self._lock:
            self._queue.append(question)
            show_now = len(self._queue) == 1
        if show_now:
            with _print_lock:
                print(f"\n{text}", end="", flush=True)
        if not question.done.wait(timeout):
            with self._lock:
                if question in self._queue:
                    self._queue.remove(question)
            notify("Transfer request timed out.")
            return False
        return question.answer

    def pending(self):
        with self._lock:
            return bool(self._queue)

    def answer(self, line):
        """Called by the shell with the line the user typed. Only y/yes accepts."""
        with self._lock:
            if not self._queue:
                return
            question = self._queue.popleft()
            question.answer = line.strip().lower() in ("y", "yes")
            question.done.set()
            following = self._queue[0] if self._queue else None
        if following:
            with _print_lock:
                print(following.text, end="", flush=True)


broker = PromptBroker()
