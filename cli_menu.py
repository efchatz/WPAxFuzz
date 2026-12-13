"""Terminal rendering and numbered menus for the interactive CLI."""

import os
import sys

from cli_input import MenuBack, read_menu_choice
from terminal_ui import screen, section, options as render_options, note


MAIN_OPTIONS = (
    'Management frames',
    'SAE exchange (advanced)',
    'Control frames',
    'Data frames (beta)',
    'DoS replay module (advanced)',
    'Sequence mode (beta): observe selected link',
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
    screen("Frame configuration", "Choose the frame and mode for this run.")


def show_intro():
    screen("Choose a test", "Management, control, data, and advanced 802.11 workflows.")


def show_starting(banner):
    screen("Fuzzing in progress")
    note("Press Ctrl+C to stop the run safely.")


def choose_menu(options, prompt, *, heading=None, back=True):
    if heading is not None:
        section(heading)
    render_options(options, back=back)
    return read_menu_choice(prompt, len(options), allow_back=back)


def choose_frame(options):
    return choose_menu(
        options, "Frame number: ", heading="Frame subtype"
    )


def read_direction():
    return choose_menu(DIRECTION_OPTIONS, "Direction number: ", heading="Frame direction")


def choose_frame_settings(family, mode):
    """Select a subtype and direction, with Back moving up one menu level."""
    if family == 1:
        while True:
            choice = choose_frame(MANAGEMENT_OPTIONS)
            if choice is None:
                return None
            if choice in (1, 3, 5, 7) and mode == "random":
                try:
                    direction = read_direction()
                except MenuBack:
                    continue
                if direction is None:
                    return None
            else:
                direction = 1
            return choice, direction, 0

    while True:
        direction = read_direction()
        if direction is None:
            return None
        while True:
            try:
                choice = choose_frame(CONTROL_OPTIONS if family == 2 else DATA_OPTIONS)
            except MenuBack:
                break
            if choice is None:
                return None
            extension = 0
            if family == 2 and choice == 3:
                try:
                    extension_choice = choose_frame(CONTROL_EXTENSION_OPTIONS)
                except MenuBack:
                    continue
                if extension_choice is None:
                    return None
                extension = extension_choice + 1
            return choice, direction, extension
