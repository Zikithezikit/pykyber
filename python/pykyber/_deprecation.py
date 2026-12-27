"""Deprecation warning for the legacy round-3 Kyber classes."""

import functools
import threading
import warnings
from typing import Any, Callable, TypeVar, cast

# A decorated entry point keeps its own signature for type checkers.
_F = TypeVar("_F", bound=Callable[..., Any])

MIGRATION_GUIDE_URL = "https://github.com/Zikithezikit/pykyber/wiki/Migration"

# warnings.warn() frames to skip: 1 is _warn_once, 2 is the wrapper made by
# _deprecated_kyber, 3 is the user's code that called the Kyber entry point.
_CALLER_STACKLEVEL = 3

_MESSAGE = (
    "Kyber512, Kyber768 and Kyber1024 implement round-3 CRYSTALS-Kyber, which is "
    "deprecated in favor of ML-KEM (FIPS 203): ML_KEM_512, ML_KEM_768 and "
    "ML_KEM_1024. Kyber (round 3) and ML-KEM are not interoperable, so both sides "
    "must switch, and switching changes the shared secret. "
    f"See {MIGRATION_GUIDE_URL}"
)

_lock = threading.RLock()  # re-entrant, for a signal handler that interrupts the thread holding it
_warned = False


class KyberDeprecationWarning(DeprecationWarning):
    """The legacy round-3 Kyber classes are deprecated in favor of ML-KEM."""


def _warn_once() -> None:
    """Warn on the first call in this process, then do nothing.

    The flag is our own: the default warning filter keeps one registry entry per
    call site, so it would repeat the warning for every new location.
    """
    global _warned
    with _lock:
        if _warned:
            return
        _warned = True
    try:
        warnings.warn(_MESSAGE, KyberDeprecationWarning, stacklevel=_CALLER_STACKLEVEL)
    except KyberDeprecationWarning:
        # A filter made an exception of the warning, so every use has to raise, not only the first.
        _warned = False
        raise


def _deprecated_kyber(func: _F) -> _F:
    """Decorate a Kyber entry point so its first use warns."""

    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        _warn_once()
        return func(*args, **kwargs)

    return cast(_F, wrapper)
