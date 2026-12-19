import pyfiglet
import random
import os
import sys
import time
import shutil
from datetime import datetime, timezone



RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
HIDE_CURSOR = "\033[?25l"
SHOW_CURSOR = "\033[?25h"
CLEAR_LINE = "\033[2K"

PALETTE = {
    "red": "\033[38;5;196m",
    "deep_red": "\033[38;5;160m",
    "blood": "\033[38;5;124m",
    "muted": "\033[38;5;240m",
    "soft": "\033[38;5;250m",
    "white": "\033[38;5;255m",
    "green": "\033[38;5;82m",
    "amber": "\033[38;5;214m",
    "cyan": "\033[38;5;45m",
}

BOOT_STEPS = [
    ("CORE SERVICES", "ONLINE"),
    ("TACTICAL MODULES", "LOADED"),
    ("INTEGRITY CHECK", "PASSED"),
    ("ENVIRONMENT", "SECURE"),
    ("INTERFACE", "READY"),
]


def clean():
    """Clear the terminal screen."""
    os.system("cls" if os.name == "nt" else "clear")


def _terminal_width():
    """Return a safe terminal width for responsive layouts."""
    return max(50, min(shutil.get_terminal_size((100, 30)).columns, 120))


def _center(text, width):
    """Center visible plain text."""
    return text.center(width)


def _rule(label, width, color=None):
    """Create a centered, terminal-width divider."""
    color = color or PALETTE["blood"]
    title = f" {label} "
    available = max(4, width - len(title) - 2)
    left = available // 2
    right = available - left
    return (
        f"{color}{'━' * left}┫"
        f"{PALETTE['white']}{BOLD}{title}{RESET}"
        f"{color}┣{'━' * right}{RESET}"
    )


def _figlet_banner(width):
    """Render a readable FIGlet banner, choosing a font that fits."""
    title = "STEALTH CHOPPER"
    fonts = ("ansi_shadow", "slant", "standard", "small", "mini")

    for font in fonts:
        try:
            rendered = pyfiglet.figlet_format(title, font=font, width=width)
            lines = [line.rstrip() for line in rendered.splitlines()]
            lines = [line for line in lines if line.strip()]
            if lines and max(len(line) for line in lines) <= width - 4:
                return lines
        except (pyfiglet.FontNotFound, ValueError):
            continue

    # Last-resort readable title if FIGlet fonts are unavailable.
    return ["STEALTH CHOPPER"]


def _gradient_line(line, index):
    """Apply a restrained red gradient without changing the text."""
    shades = [
        PALETTE["deep_red"],
        PALETTE["red"],
        PALETTE["blood"],
        PALETTE["deep_red"],
    ]
    color = shades[index % len(shades)]
    return f"{BOLD}{color}{line}{RESET}"


def _print_banner(width):
    lines = _figlet_banner(width)
    print(_rule("AUTHORIZED SECURITY OPERATIONS", width))
    print()
    for index, line in enumerate(lines):
        print(_center(_gradient_line(line, index), width))
    print()
    subtitle = "NETWORK VISIBILITY  •  ANALYSIS  •  DEFENSE"
    print(_center(f"{PALETTE['soft']}{DIM}{subtitle}{RESET}", width))
    print()


def _boot_sequence(width):
    print(_rule("SYSTEM INITIALIZATION", width))
    print()

    for label, status in BOOT_STEPS:
        prefix = f"  {PALETTE['muted']}["
        pending = f"{PALETTE['amber']}INITIALIZING{RESET}"
        print(f"{prefix}{pending}{PALETTE['muted']}]  {label:<25}", end="", flush=True)
        time.sleep(random.uniform(0.16, 0.32))
        print(
            f"\r  {PALETTE['muted']}[{PALETTE['green']}{BOLD} {status:^10} "
            f"{RESET}{PALETTE['muted']}]  "
            f"{PALETTE['white']}{label:<25}{RESET}"
        )

    print()


def _progress_bar(width):
    """Draw a compact progress bar that adapts to terminal width."""
    bar_width = max(20, min(42, width - 28))
    ramp = [
        PALETTE["blood"],
        PALETTE["deep_red"],
        PALETTE["red"],
        PALETTE["amber"],
        PALETTE["green"],
    ]

    for value in range(101):
        filled = round(bar_width * value / 100)
        pieces = []
        for position in range(filled):
            shade = min(len(ramp) - 1, int(position / max(1, bar_width) * len(ramp)))
            pieces.append(f"{ramp[shade]}█")
        bar = "".join(pieces) + f"{PALETTE['muted']}{'░' * (bar_width - filled)}"

        line = (
            f"  {PALETTE['soft']}INITIALIZING{RESET} "
            f"{PALETTE['muted']}[{bar}{RESET}{PALETTE['muted']}] "
            f"{PALETTE['white']}{value:3d}%{RESET}"
        )
        sys.stdout.write("\r" + CLEAR_LINE + line)
        sys.stdout.flush()
        time.sleep(0.012)

    print("\n")


def _operator_panel(width):
    print(_rule("OPERATOR SESSION", width))
    print()

    dtg = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    details = [
        ("OPERATOR", "@cyb2rS2c", PALETTE["red"]),
        ("TIMESTAMP", dtg, PALETTE["soft"]),
        ("SESSION", "AUTHORIZED INITIALIZATION", PALETTE["soft"]),
        ("STATUS", "ALL SYSTEMS READY", PALETTE["green"]),
    ]

    key_width = max(len(key) for key, _, _ in details)
    for key, value, color in details:
        print(
            f"  {PALETTE['muted']}{key:<{key_width}} "
            f"{PALETTE['blood']}│{RESET}  "
            f"{color}{BOLD if key == 'STATUS' else ''}{value}{RESET}"
        )
    print()


def _online_effect(width):
    print(_rule("SYSTEM STATUS", width))
    print()

    message = "[ SYSTEM ONLINE ]"
    for _ in range(3):
        sys.stdout.write("\r" + _center(f"{PALETTE['blood']}{message}{RESET}", width))
        sys.stdout.flush()
        time.sleep(0.12)
        sys.stdout.write("\r" + _center(f"{PALETTE['green']}{BOLD}{message}{RESET}", width))
        sys.stdout.flush()
        time.sleep(0.16)

    print("\n")
    print(_center(f"{PALETTE['muted']}{DIM}Ready for authorized operations.{RESET}", width))
    print()


def create_ascii_text():
    """Display the animated Stealth Chopper terminal startup screen."""
    os.system("")  # Enables ANSI escape handling in many Windows terminals.
    width = _terminal_width()
    clean()

    try:
        sys.stdout.write(HIDE_CURSOR)
        sys.stdout.flush()

        _print_banner(width)
        _boot_sequence(width)
        _progress_bar(width)
        _operator_panel(width)
        _online_effect(width)

    except KeyboardInterrupt:
        print(f"\n\n{PALETTE['red']}[!] INITIALIZATION INTERRUPTED BY OPERATOR{RESET}\n")
    finally:
        sys.stdout.write(SHOW_CURSOR + RESET)
        sys.stdout.flush()
