"""Deprecation warnings: for the legacy round-3 Kyber classes, and for the
P-256 half of ``ML_KEM_768_P256``."""

import functools
import sys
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

_warned = False
_p256_warned = False


class KyberDeprecationWarning(DeprecationWarning):
    """The legacy round-3 Kyber classes are deprecated in favor of ML-KEM."""


class CurveDeprecationWarning(DeprecationWarning):
    """The elliptic curve in a hybrid class is deprecated. Its ML-KEM half is not affected."""


def _warn_once() -> None:
    """Warn on the first call in this process, then do nothing.

    The flag is our own: the default warning filter keeps one registry entry per
    call site, so it would repeat the warning for every new location.
    """
    global _warned
    if _warned:
        return
    # No lock: a fork while another thread holds it would hang the child. So
    # threads that come here at the same moment may each warn.
    try:
        warnings.warn(_MESSAGE, KyberDeprecationWarning, stacklevel=_CALLER_STACKLEVEL)
    except ValueError:
        pass  # sys.stderr is closed, or cannot encode the caller's line
    _warned = True  # not reached if a filter made an exception of the warning, so every use raises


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


def _warn_p256_once() -> None:
    """Like ``_warn_once``, which gives the reasons for its steps, but for new
    keys of ``ML_KEM_768_P256`` and for encrypting to one.

    Reading old data must not call this: NIST still allows that after 2027.
    """
    global _p256_warned
    if _p256_warned:
        return
    try:
        warnings.warn(_P256_MESSAGE, CurveDeprecationWarning, stacklevel=_caller_stacklevel())
    except ValueError:
        pass
    _p256_warned = True


def _deprecated_kyber(func: _F) -> _F:
    """Decorate a Kyber entry point so its first use warns."""

    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        _warn_once()
        return func(*args, **kwargs)

    return cast(_F, wrapper)
