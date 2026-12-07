from typing import Protocol


class RouterRebooter(Protocol):
    """Extension point for an adapter verified against the installed firmware."""

    def reboot(self) -> None:
        """Make at most one bounded reboot request over the verified LAN.

        Use a fresh authenticated session, a fixed local destination, and no
        proxy or redirect. Read secrets from systemd's credential directory.
        A timeout after sending is ambiguous. Raise and let the monitor
        observe recovery without retrying. Exceptions must contain no secrets.
        """
