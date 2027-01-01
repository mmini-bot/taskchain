"""Format diagnostics (SPEC 3.10)."""


class FormatError(Exception):
    """A format error with a diagnostic code and byte offset."""

    def __init__(self, code, offset, message=""):
        self.code = code
        self.offset = int(offset)
        self.message = message
        super().__init__(f"{code} at {offset}" + (f": {message}" if message else ""))

    def __repr__(self):
        return f"FormatError({self.code!r}, {self.offset!r}, {self.message!r})"
