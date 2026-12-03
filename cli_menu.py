"""Terminal rendering and numbered menus for the interactive CLI."""

import os
import sys

import ascii_art
from cli_input import read_menu_choice
from Msgs_colors import bcolors


MAIN_OPTIONS = (
    'Fuzz Management Frames',
    'Fuzz SAE exchange',
    'Fuzz Control Frames',
    f"Fuzz Data Frames {bcolors.WARNING}(BETA){bcolors.ENDC}",
    'DoS attack module',
    'Causal fuzzing with heartbeat (BETA)',
)

MANAGEMENT_OPTIONS = (
    'Beacon frames',
    'Probe request frames',
    'Probe response frames',
    'Association request frames',
    'Association response frames',
    'Reassociation request frames',
    'Reassociation response frames',
    'Authentication frames',
)

CONTROL_OPTIONS = (
    'Beamforming Report Poll',
    'VHT/HE NDP Announcement',
    'Control Frame Extension',
    'Control wrapper',
    'Block Ack Request (BAR)',
    'Block ACK',
    'PS-Poll (Power Save-Poll)',
    'RTS–Request to Send',
    'CTS-Clear to Send',
    'ACK',
    'CF-End (Contention Free-End)',
    'CF-End & CF-ACK',
)

CONTROL_EXTENSION_OPTIONS = (
    'Poll',
    'Service period request',
    'Grant',
    'DMG CTS',
    'DMG DTS',
    'Grant Ack',
    'Sector sweep (SSW)',
    'Sector sweep feedback (SSW-Feedback)',
    'Sector sweep Ack (SSW-Ack)',
)

DATA_OPTIONS = (
    'Data',
    'Data + CF-ACK',
    'Data + CF-Poll',
    'Data + CF-Ack + CF-Poll',
    'Null Data',
    'CF-ACK (no data)',
    'CF-Poll (no data)',
    'CF-ACK + CF-Poll (no data)',
    'QoS Data',
    'QoS Data + CF-ACK',
    'QoS Data + CF-Poll',
    'QoS Data + CF-ACK + CF-Poll',
    'QoS Null Data',
    'Reserved Data Frame',
    'QoS Data + CF-Poll (no data)',
    'QoS CF-ACK + CF-Poll (no data)',
)


DIRECTION_OPTIONS = (
    "Target the STA and impersonate the AP",
    "Target the AP and impersonate the STA",
)


def clear_screen():
    # Keep control sequences out of redirected output and dumb terminals.
    if sys.stdout.isatty() and os.environ.get("TERM") != "dumb":
        print("\x1b[2J\x1b[H", end="", flush=True)


def show_banner(banner, *, include_wifi=False):
    clear_screen()
    print(banner)
    if include_wifi:
        print(ascii_art.wifi)


def show_intro():
    print(ascii_art.logo)
    print('- - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - \n\n')
    print('\t\tThis tool is capable of fuzzing either any management, control or data frame of the 802.11\n\t\tprotocol or the SAE exchange. For the management, control or data frames, you can choose\n\t\teither the "standard" mode where all of the frames transmitted have valid size values or\n\t\tthe "random" mode where the size value is random. The SAE fuzzing operation requires an AP\n\t\tthat supports WPA3. Management, control or data frame fuzzing can be executed against any AP\n\t\t(WPA2 or WPA3). Finally, a DoS attack vector is implemented, which exploits the findings of\n\t\tthe management, control or data frames fuzzing.\n')
    print('- - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - \n\n')


def show_starting(banner):
    show_banner(banner, include_wifi=True)
    print("Fasten your seatbelts and grab a coffee. Fuzzing is about to begin!")


def choose_menu(options, prompt, *, heading=None):
    if heading is not None:
        print(heading)
    for number, option in enumerate(options, start=1):
        print(f"{number}) {option}")
    print("\n")
    return read_menu_choice(prompt, len(options))


def choose_frame(options):
    return choose_menu(
        options, "Select a frame to fuzz: ", heading="Which frames would you like to fuzz?"
    )


def read_direction():
    return choose_menu(DIRECTION_OPTIONS, "Select a frame to fuzz: ")
