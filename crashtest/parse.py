"""Small, strict parsers for what a model writes back.

A model asked for JSON often writes booleans as text ("false", "no"). Python's bool() treats every non-empty string
as true, so bool("false") is True and a judge's "no" would count as a yes. Use as_bool() for any yes/no field a model
returns.
"""

TRUE_WORDS = {"true", "yes", "y", "1"}


def as_bool(x):
    """True only for True, the integer 1, or the text true / yes / y / 1 (any case, spaces ignored)."""
    if isinstance(x, bool):
        return x
    if isinstance(x, int):
        return x == 1
    if isinstance(x, str):
        return x.strip().lower() in TRUE_WORDS
    return False
