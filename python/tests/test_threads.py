"""The KEM classes used from several threads at once (issue #111).

The bindings release the GIL around the Rust call, so calls really overlap.
Every thread has to get its own correct answer.
"""

import threading

import pytest

import pykyber

THREADS = 8
ROUNDS_PER_THREAD = 20

CLASSES = [
    pykyber.ML_KEM_512,
    pykyber.ML_KEM_768,
    pykyber.ML_KEM_1024,
    pykyber.ML_KEM_768_X25519,
    pykyber.ML_KEM_768_P256,
    pykyber.ML_KEM_1024_P384,
    pykyber.TLS_X25519_ML_KEM_768,
    pykyber.TLS_P256_ML_KEM_768,
    pykyber.TLS_P384_ML_KEM_1024,
]


@pytest.mark.parametrize("cls", CLASSES, ids=lambda cls: cls.__name__)
def test_round_trips_from_many_threads(cls):
    shared = cls()  # one key pair used by every thread, as a server would
    start = threading.Barrier(THREADS)
    failures = []

    def work():
        try:
            start.wait()
            for _ in range(ROUNDS_PER_THREAD):
                own = cls()
                for pair in (shared, own):
                    result = cls.encapsulate(pair.public_key)
                    assert pair.decapsulate(result.ciphertext) == result.shared_secret
        except BaseException as error:  # an assert in a thread is otherwise lost
            failures.append(error)

    threads = [threading.Thread(target=work) for _ in range(THREADS)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not failures, failures[0]
