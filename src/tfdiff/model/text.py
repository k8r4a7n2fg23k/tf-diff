import re

# C0, DEL and C1: an escape sequence from a plan string would drive the reader's terminal
_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f]")


def printable(text: str) -> str:
    """Show control characters as hex escapes: plan strings reach terminals and PR comments."""
    return _CONTROL.sub(lambda match: f"\\x{ord(match[0]):02x}", text)


def shortlist(names: list[str] | tuple[str, ...], shown: int) -> str:
    """Join the first `shown` names and say how many are left: `a, b, c and 4 more`."""
    listed = ", ".join(names[:shown])
    if len(names) > shown:
        listed += f" and {len(names) - shown} more"
    return listed
