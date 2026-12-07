"""Terminal rendering and numbered menus for the interactive CLI."""

import os
import sys

from cli_input import read_menu_choice
from terminal_ui import screen, section, options as render_options, note


MAIN_OPTIONS = (
    'Management frames',
    'SAE exchange (advanced)',
    'Control frames',
    'Data frames (beta)',
    'DoS replay module (advanced)',
    'Heartbeat session: choose any frame family',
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


def choose_menu(options, prompt, *, heading=None):
    if heading is not None:
        section(heading)
    render_options(options)
    return read_menu_choice(prompt, len(options))


def choose_frame(options):
    return choose_menu(
        options, "Frame number: ", heading="Frame subtype"
    )


def read_direction():
    return choose_menu(DIRECTION_OPTIONS, "Direction number: ", heading="Frame direction")
