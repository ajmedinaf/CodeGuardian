class GuardianError(RuntimeError):
    """A failure that is safe to show to the user (no secrets, no tracebacks)."""
