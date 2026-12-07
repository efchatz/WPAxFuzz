"""Small, dependency-free terminal presentation for the interactive workflow."""

import os
import shutil
import sys
import textwrap


ART = (
    "██╗    ██╗██████╗  █████╗  ██╗  ██╗",
    "██║    ██║██╔══██╗██╔══██╗ ╚██╗██╔╝",
    "██║ █╗ ██║██████╔╝███████║  ╚███╔╝ ",
    "██║███╗██║██╔═══╝ ██╔══██║  ██╔██╗ ",
    "╚███╔███╔╝██║     ██║  ██║ ██╔╝ ██╗",
    " ╚══╝╚══╝ ╚═╝     ╚═╝  ╚═╝ ╚═╝  ╚═╝",
)


def _width():
    return max(48, min(78, shutil.get_terminal_size((72, 24)).columns - 2))


def _color(code, value):
    if sys.stdout.isatty() and os.environ.get("TERM") != "dumb" and "NO_COLOR" not in os.environ:
        return f"\033[{code}m{value}\033[0m"
    return value


def rule(label=""):
    width = _width()
    if label:
        label = f" {label} "
        print(_color("36", "─" * 2 + label + "─" * max(0, width - len(label) - 2)))
    else:
        print(_color("36", "─" * width))


def screen(title, subtitle="", *, hero=False):
    print()
    if hero:
        if _width() >= 60:
            for line in ART:
                print(_color("1;36", f"  {line}"))
            print(_color("1;35", "         F U Z Z   /   8 0 2 . 1 1"))
        else:
            print(_color("1;36", "  WPAxFuzz  /  802.11 FRAME LAB"))
        print()
    rule("WPAxFuzz")
    print(_color("1;37", f"  {title}"))
    if subtitle:
        print(_color("2", f"  {subtitle}"))
    rule()


def section(title, hint=""):
    print()
    print(_color("1;36", f"  {title}"))
    if hint:
        print(f"  {hint}")


def details(title, rows):
    section(title)
    label_width = max((len(label) for label, _ in rows), default=0)
    for label, value in rows:
        print(f"  {_color('2', label.ljust(label_width))}  {value}")


def options(items, *, back=True):
    for index, item in enumerate(items, 1):
        lines = textwrap.wrap(str(item), width=max(25, _width() - 7), break_long_words=False) or [""]
        print(f"  {_color('1;36', f'{index:>2}.')} {lines[0]}")
        for line in lines[1:]:
            print(f"      {line}")
    print(_color("2", "  Number = select   b = back   q = quit" if back else "  Number = select   q = quit"))


def note(message, tone="info"):
    colors = {"info": "36", "success": "32", "warning": "33", "error": "31"}
    marker = {"info": "i", "success": "+", "warning": "!", "error": "x"}[tone]
    available = _width() - 6
    lines = textwrap.wrap(str(message), width=available) or [""]
    print(_color(colors[tone], f"  [{marker}] {lines[0]}"))
    for line in lines[1:]:
        print(f"      {line}")


def progress(label, current, total, detail=""):
    total = max(total, 1)
    fraction = min(1.0, current / total)
    cells = 20
    bar = "█" * round(cells * fraction) + "░" * (cells - round(cells * fraction))
    suffix = f"  {detail}" if detail else ""
    print(f"  {_color('36', bar)}  {current}/{total}  {label}{suffix}", flush=True)
