"""Prompts and validation shared by the interactive CLI."""

from Msgs_colors import bcolors
from terminal_ui import section, options


def _read_response(prompt):
    try:
        return input(prompt).strip()
    except EOFError:
        print(f"\n{bcolors.FAIL}No input received{bcolors.ENDC}")
        return None


def read_menu_choice(prompt, last_choice):
    while True:
        response = _read_response(prompt)
        if response is None or response.lower() in ("q", "quit", "cancel"):
            return None
        try:
            choice = int(response)
        except ValueError:
            print(f"{bcolors.FAIL}Only integer inputs accepted. Enter 1–{last_choice}, or q to cancel.{bcolors.ENDC}")
            continue
        if not 1 <= choice <= last_choice:
            print(f"{bcolors.FAIL}No such choice. Enter 1–{last_choice}, or q to cancel.{bcolors.ENDC}")
            continue
        return choice


def read_mode():
    section("Mutation mode", "Standard keeps field lengths valid; random also mutates lengths.")
    options(("Standard values", "Randomized values and lengths"))
    while True:
        response = _read_response("Mode number (Enter = 1): ")
        if response is None or response.lower() in ("q", "quit", "cancel"):
            return None
        mode = {"": "standard", "1": "standard", "2": "random"}.get(response.lower(), response.lower())
        if mode in ("standard", "random"):
            return mode
        print(f"{bcolors.FAIL}No such mode. Enter 1 or 2, or q to cancel.{bcolors.ENDC}")
