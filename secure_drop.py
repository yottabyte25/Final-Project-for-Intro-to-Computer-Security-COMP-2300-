#!/usr/bin/env python3
"""secure_drop.py - entry point and command shell.

Run:  python3 secure_drop.py      (or chmod +x and rename/symlink to `secure_drop`)
"""
import os      # ADDED (M5)
import shlex   # ADDED (M5): lets file paths with spaces be quoted
import users
import contacts
import network
import prompts   # ADDED (M5)
import transfer  # ADDED (M5)
from cryptography.exceptions import InvalidTag  # ADDED/UPDATED (M1–3)

HELP_TEXT = """  "add"  -> Add a new contact
  "list" -> List all online contacts
  "send" -> Transfer file to contact
  "exit" -> Exit SecureDrop"""


def cmd_help(args):
    print(HELP_TEXT)


def cmd_add(args):
    contacts.add_contact()


def cmd_list(args):
    if not network.is_running():
        print("  Networking is off: this client has no CA-issued certificate yet.")
        return
    online = network.list_online_contacts()
    if online:
        print("  The following contacts are online:")
        for name, email in online:
            print(f"  * {name} <{email}>")
    else:
        print("  No contacts are online.")


def cmd_send(args):
    # ADDED (M5): usage is `send <email> <path>`
    if len(args) != 2:
        print("  Usage: send <email> <file path>")
        return
    if not network.is_running():
        print("  Networking is off: this client has no CA-issued certificate yet.")
        return
    email, path = users.normalize_email(args[0]), os.path.expanduser(args[1])
    if not contacts.is_contact(email):
        print("  That email is not in your contacts.")
        return
    if not os.path.isfile(path):
        print("  File not found.")
        return
    tls = network.connect_to(email)
    if tls is None:
        print("  Contact is not online.")
        return
    with tls:
        transfer.send_file(tls, path, out=lambda msg: print(f"  {msg}"))


COMMANDS = {
    "help": cmd_help,
    "add": cmd_add,
    "list": cmd_list,
    "send": cmd_send,
}


def shell():
    """Read-eval loop. Returns when the user types `exit` (or Ctrl-D / Ctrl-C)."""
    while True:
        try:
            line = input("secure_drop> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return

        if prompts.broker.pending():   # ADDED (M5): this line answers a file offer
            prompts.broker.answer(line)
            continue

        if not line:
            continue

        try:
            command, *args = shlex.split(line)   # ADDED (M5): was line.split()
        except ValueError:
            print("  Could not read that command (unbalanced quotes?).")
            continue
        if command == "exit":
            return

        handler = COMMANDS.get(command)
        if handler is None:
            print('  Unknown command. Type "help" for commands.')
            continue

        try:
            handler(args)
        except (EOFError, KeyboardInterrupt):
            print()  # user aborted a prompt mid-command; back to the shell
        except (ValueError, OSError) as exc:  # ADDED/UPDATED (M1–3)
            print(f"  Error: {exc}")  # ADDED/UPDATED (M1–3)


def main():
    try:
        if not users.user_exists():
            users.register_user()
            print("Exiting SecureDrop.")
            return

        users.login()
        try:
            network.start(users.get_current_user())
        except (ValueError, OSError) as exc:
            print(f"Warning: networking disabled ({exc})")
        print('Welcome to SecureDrop.')
        print('Type "help" For Commands.\n')
        shell()
    except (EOFError, KeyboardInterrupt):
        print()
    except (ValueError, OSError, InvalidTag) as exc:  # ADDED/UPDATED (M1–3)
        print(f"SecureDrop error: {exc or type(exc).__name__}")  # ADDED/UPDATED (M1–3)
    finally:
        network.stop()
        users.logout()  # clear anything held in memory


if __name__ == "__main__":
    main()
