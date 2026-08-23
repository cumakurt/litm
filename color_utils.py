"""Color utilities with deterministic opt-out support."""

from __future__ import annotations

import os
import sys
from typing import Any


class _FallbackFore:
    RED = "\033[91m"
    YELLOW = "\033[93m"
    GREEN = "\033[92m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    RESET = "\033[0m"


class _FallbackStyle:
    BRIGHT = "\033[1m"
    RESET_ALL = "\033[0m"


try:
    import colorama

    colorama.just_fix_windows_console()
    Fore: Any = colorama.Fore
    Style: Any = colorama.Style
except ImportError:
    Fore = _FallbackFore()
    Style = _FallbackStyle()


def _palette_values(palette: object) -> dict[str, str]:
    """Capture public ANSI values so repeated CLI runs can restore them."""

    return {
        name: value
        for name in dir(palette)
        if name.isupper() and isinstance((value := getattr(palette, name)), str)
    }


_FORE_VALUES = _palette_values(Fore)
_STYLE_VALUES = _palette_values(Style)


def _configure_palette(palette: object, values: dict[str, str], enabled: bool) -> None:
    """Apply either the original ANSI values or an empty palette."""

    for name, value in values.items():
        try:
            setattr(palette, name, value if enabled else "")
        except (AttributeError, TypeError):
            continue


def configure_colors(enabled: bool | None = None) -> bool:
    """Enable colors only for an interactive terminal unless explicitly requested."""

    if enabled is None:
        enabled = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    _configure_palette(Fore, _FORE_VALUES, enabled)
    _configure_palette(Style, _STYLE_VALUES, enabled)
    return enabled
