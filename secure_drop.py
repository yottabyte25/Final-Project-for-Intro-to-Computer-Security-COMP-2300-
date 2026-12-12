#!/usr/bin/env python3
"""secure_drop.py - entry point and command shell.

Run:  python3 secure_drop.py      (or chmod +x and rename/symlink to `secure_drop`)
"""
import users
import contacts
import network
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
    # TODO (Person C): usage is `send <email> <path>`
    #   e.g. transfer.send_file(email, path)
    if len(args) != 2:
        print("  Usage: send <email> <file path>")
        return
    print("  'send' is not implemented yet.")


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

        if not line:
            continue

        command, *args = line.split()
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