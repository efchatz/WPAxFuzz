"""Prompts and validation shared by the interactive CLI."""

from Msgs_colors import bcolors
from terminal_ui import section, options


class MenuBack(Exception):
    """Return to the previous interactive menu without leaving the CLI."""

    def __init__(self, *, to_target=False):
        self.to_target = to_target


class MenuQuit(Exception):
    """Leave the interactive CLI intentionally."""


def _read_response(prompt):
    try:
        return input(prompt).strip()
    except EOFError:
        print(f"\n{bcolors.FAIL}No input received{bcolors.ENDC}")
        return None


def read_menu_choice(prompt, last_choice, *, allow_back=True):
    while True:
        response = _read_response(prompt)
        if response is not None and response.lower() in ("b", "back"):
            if allow_back:
                raise MenuBack()
            print(f"{bcolors.WARNING}There is no previous menu here. Enter a number or q to quit.{bcolors.ENDC}")
            continue
        if response is not None and response.lower() in ("q", "quit", "cancel"):
            raise MenuQuit()
        if response is None:
            return None
        try:
            choice = int(response)
        except ValueError:
            print(f"{bcolors.FAIL}Only integer inputs accepted. Enter 1–{last_choice}, b to go back, or q to quit.{bcolors.ENDC}")
            continue
        if not 1 <= choice <= last_choice:
            print(f"{bcolors.FAIL}No such choice. Enter 1–{last_choice}, b to go back, or q to quit.{bcolors.ENDC}")
            continue
        return choice


def read_mode():
    section("Mutation mode", "Standard keeps field lengths valid; random also mutates lengths.")
    options(("Standard values", "Randomized values and lengths"))
    while True:
        response = _read_response("Mode number (Enter = 1): ")
        if response is not None and response.lower() in ("b", "back"):
            raise MenuBack()
        if response is not None and response.lower() in ("q", "quit", "cancel"):
            raise MenuQuit()
        if response is None:
            return None
        mode = {"": "standard", "1": "standard", "2": "random"}.get(response.lower(), response.lower())
        if mode in ("standard", "random"):
            return mode
        print(f"{bcolors.FAIL}No such mode. Enter 1 or 2, b to go back, or q to quit.{bcolors.ENDC}")
