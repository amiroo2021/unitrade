"""Delay default frontend construction until the owning entry point uses it."""
from threading import Lock


class LazyFrontend:
    def __init__(self, factory):
        self._factory = factory
        self._instance = None
        self._lock = Lock()

    def get(self):
        with self._lock:
            if self._instance is None:
                self._instance = self._factory()
            return self._instance

    def __getattr__(self, name):
        return getattr(self.get(), name)


def telegram_perp_desk():
    from .trade_client import frontend_client
    return frontend_client("telegram", desk="perp")


def telegram_spot_desk():
    from .trade_client import frontend_client
    return frontend_client("telegram", desk="spot")
