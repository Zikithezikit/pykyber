"""Deprecation warnings: for the legacy round-3 Kyber classes, and for the
P-256 half of ``ML_KEM_768_P256``."""

import _thread
import functools
import os
import sys
import threading
import warnings
from typing import Any, Callable, TypeVar, cast

# A decorated entry point keeps its own signature for type checkers.
_F = TypeVar("_F", bound=Callable[..., Any])

MIGRATION_GUIDE_URL = "https://github.com/Zikithezikit/pykyber/wiki/Migration"

_MESSAGE = (
    "Kyber512, Kyber768 and Kyber1024 implement round-3 CRYSTALS-Kyber, which is "
    "deprecated in favor of ML-KEM (FIPS 203): ML_KEM_512, ML_KEM_768 and "
    "ML_KEM_1024. Kyber (round 3) and ML-KEM are not interoperable, so both sides "
    "must switch, and switching changes the shared secret. "
    f"See {MIGRATION_GUIDE_URL}"
)

_P256_MESSAGE = (
    "ML_KEM_768_P256 is deprecated in PyKyber because of its P-256 half. On 2026-12-30 "
    "the NSA, NIST, CISA and two other US agencies asked for a faster move away from "
    "curves like P-256, and NIST disallows new P-256 keys after 2027, except as one part "
    "of an approved hybrid, which this class is not. The ML-KEM-768 half is not affected, "
    "and it protects the secret even if P-256 is broken. For new keys use ML_KEM_1024, or "
    "ML_KEM_1024_P384 if you need a hybrid: NIST accepts its curve for longer. Both sides "
    "must switch, because the classes do not work together. Existing keys keep working. "
    "The statement: "
    "https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography "
    "The dates: https://csrc.nist.gov/projects/crypto-transitions/timelines"
)

# The categories whose warning was given in this process, each with a mark of the call that gave it.
_given: dict[type[DeprecationWarning], object] = {}


class KyberDeprecationWarning(DeprecationWarning):
    """The legacy round-3 Kyber classes are deprecated in favor of ML-KEM."""


class CurveDeprecationWarning(DeprecationWarning):
    """The elliptic curve in a hybrid class is deprecated. Its ML-KEM half is not affected."""


_threads_at_fork = 0  # only on PyPy: the threads besides the main one at the last fork, also in the child


def _count_threads() -> None:
    global _threads_at_fork
    _threads_at_fork = _thread._count()


def _stay_silent_in_a_child_of_threads() -> None:
    """Do not warn in a child that was forked while the program had other threads.

    A lock that one of them held at the fork stays locked in the child for good. To
    warn takes such locks: that of ``sys.stderr``, and from Python 3.14 one that every
    ``warnings.catch_warnings()`` takes too. So the child could hang.

    Only the thread of the fork goes on in a child, but ``_thread._count``, which leaves
    out the main thread, still has the number of the parent there. If Python changes
    that, ``test_warn_once.py`` fails. PyPy starts again from 0.
    """
    if _threads_at_fork or _thread._count() >= threading.active_count():
        _given.update({KyberDeprecationWarning: None, CurveDeprecationWarning: None})


# This process can be such a child itself, if only the child imports the package (not seen on PyPy).
# Threads that the threading module does not know, such as those of a debugger, look the same to the first
# comparison, so the second one counts what really runs. The first one has to stay: it keeps ordinary
# programs with threads away from sys._current_frames(), which can hang before Python 3.11.12.
if _thread._count() >= threading.active_count() and _thread._count() >= len(sys._current_frames()):
    _stay_silent_in_a_child_of_threads()
if hasattr(os, "register_at_fork"):  # missing where there is no fork(), such as on Windows
    os.register_at_fork(after_in_child=_stay_silent_in_a_child_of_threads)
    if sys.implementation.name == "pypy":  # elsewhere nothing of this package runs in a program that forks
        os.register_at_fork(before=_count_threads)


def _caller_stacklevel() -> int:
    """The stacklevel with which the function that calls this one warns about
    the first code outside this package. ``Suite.seal`` gets there through
    ``Suite.sender``, so the depth is not fixed."""
    level = 1
    frame = sys._getframe(level)
    while frame.f_back is not None and frame.f_globals.get("__package__") == __package__:
        frame = frame.f_back
        level += 1
    return level


def _warn_once(message: str, category: type[DeprecationWarning]) -> None:
    """Warn on the first call in this process, then do nothing.

    The record is our own: the default warning filter keeps one registry entry
    per call site, so it would repeat the warning for every new location.

    A call is recorded before it warns, and in one step, so only one call warns.
    Python can hold a lock while it shows a warning. If another thread warned too,
    the two could wait for each other for good.
    """
    if category in _given:
        return
    call = object()
    try:
        # Before the record: if a filter makes an error of the warning, a use in another
        # thread does not raise while this call is on record.
        stacklevel = _caller_stacklevel()
        # At exit Python stops the other threads, and a lock that one of them held stays locked.
        if sys.is_finalizing() or _given.setdefault(category, call) is not call:
            return
        warnings.warn(message, category, stacklevel=stacklevel)
    except category:
        # A filter made an exception of the warning, so the next use has to raise too.
        # No record is there yet if a signal handler raised it, which used the class too.
        _given.pop(category, None)
        raise
    except Exception:
        pass  # sys.stderr is closed or broken, or cannot encode the caller's line


def _warn_p256_once() -> None:
    """For new keys of ``ML_KEM_768_P256`` and for encrypting to one.

    Reading old data must not call this: NIST still allows that after 2027.
    """
    _warn_once(_P256_MESSAGE, CurveDeprecationWarning)


def _deprecated_kyber(func: _F) -> _F:
    """Decorate a Kyber entry point so its first use warns."""

    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        _warn_once(_MESSAGE, KyberDeprecationWarning)
        return func(*args, **kwargs)

    return cast(_F, wrapper)
