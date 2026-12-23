"""
Spreadsheet-safe CSV values
===========================
Prevents CSV / formula injection: cells that a spreadsheet would interpret as
a formula (leading ``=``, ``+``, ``-``, ``@``, tab, or carriage return, even
after leading whitespace) are prefixed with a single quote so they display
as text.
"""

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\uff1d", "\uff0b", "\uff0d", "\uff20")


def csv_safe_value(value) -> str:
    """Return *value* as text that spreadsheets will not evaluate as a formula."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, (int, float)):
        # Plain numbers (including negatives) are not formulas.
        return str(value)
    text = str(value)
    if text.startswith(_FORMULA_PREFIXES) or text.lstrip(" \t\r\n").startswith(_FORMULA_PREFIXES):
        return "'" + text
    return text
