"""Prompts and validation shared by the interactive CLI."""

from Msgs_colors import bcolors


def _read_response(prompt):
    try:
        return input(prompt).strip()
    except EOFError:
        print(f"\n{bcolors.FAIL}No input received{bcolors.ENDC}")
        return None


def read_menu_choice(prompt, last_choice):
    response = _read_response(prompt)
    if response is None:
        return None
    try:
        choice = int(response)
    except ValueError:
        print(f"\n{bcolors.FAIL}Only integer inputs accepted{bcolors.ENDC}")
        return None
    if not 1 <= choice <= last_choice:
        print(f"{bcolors.FAIL}\nNo such choice :({bcolors.ENDC}")
        return None
    return choice


def read_mode():
    print('Type "standard" for the standard mode')
    print('Type "random" for the random mode\n\n')
    response = _read_response("Enter a choice: ")
    if response is None:
        return None

    mode = response.lower()
    if mode not in ("standard", "random"):
        print(f"{bcolors.FAIL}\nNo such mode :({bcolors.ENDC}")
        return None
    return mode


def read_direction():
    print("1) Target the STA and impersonate the AP")
    print("2) Target the AP and impersonate the STA\n\n")
    return read_menu_choice("Select a frame to fuzz: ", 2)
