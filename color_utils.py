"""
Color utilities with fallback support for environments without colorama.
"""
try:
    from colorama import init, Fore, Style
    init(autoreset=True)
except ImportError:
    # Fallback colors (ANSI codes)
    class Fore:
        """ANSI color codes for terminal output."""
        RED = '\033[91m'
        YELLOW = '\033[93m'
        GREEN = '\033[92m'
        BLUE = '\033[94m'
        MAGENTA = '\033[95m'
        CYAN = '\033[96m'
        WHITE = '\033[97m'
        RESET = '\033[0m'
    
    class Style:
        """ANSI style codes for terminal output."""
        BRIGHT = '\033[1m'
        RESET_ALL = '\033[0m'
