"""What both deprecation warnings have in common: giving one must never break or
hang the program that uses the class. Each case runs in a process of its own,
because a warning is given once per process."""

import os
import subprocess
import sys

import pytest

CHILD_TIMEOUT_SECONDS = 120

needs_fork = pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork")
each_use = pytest.mark.parametrize("use", ["pykyber.ML_KEM_768_P256()", "pykyber.Kyber768()"])

# The program forks while another thread shows a warning of any kind.
FORK_WHILE_SHOWN = """
import _thread, os, signal, threading, warnings
BEFORE
shown, forked = threading.Event(), threading.Event()
os.register_at_fork(after_in_parent=forked.set)
def show(*args, **kwargs):
    shown.set()
    forked.wait()
warnings.showwarning = show
thread = threading.Thread(target=warnings.warn, args=["not ours"])
thread.start()
shown.wait()
warnings.showwarning = lambda *args, **kwargs: None  # Python's own warning about this fork
child = os.fork()
if child == 0:
    signal.alarm(10)  # ends a child that hangs
    warnings.showwarning = lambda *args, **kwargs: os._exit(1)
    import pykyber
    USE
    os._exit(0)
thread.join()
assert os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) == 0
"""
FORK_WITHOUT_THREADS = """
import os, threading, warnings
BEFORE
import pykyber
child = os.fork()
if child == 0:
    warnings.showwarning = lambda *args, **kwargs: os._exit(0)
    USE
    os._exit(1)
assert os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]) == 0
"""
IMPORT_WITH_THREADS = """
import _thread, threading, warnings
running, done = threading.Semaphore(0), threading.Event()
def work():
    running.release()
    done.wait()
for _ in range(3): START
for _ in range(3): running.acquire()
import pykyber
warnings.showwarning = lambda *args, **kwargs: print("shown")
USE
done.set()
"""
# What a library does that makes its thread safe for a fork.
STOP_THREAD_BEFORE_FORK = """
stop = threading.Event()
thread = threading.Thread(target=stop.wait)
thread.start()
os.register_at_fork(before=lambda: (stop.set(), thread.join()))
"""
# PyPy counts the threads of a child from 0. CPython keeps the number of the parent.
AS_ON_PYPY = """
import sys
sys.implementation.name = "pypy"
os.register_at_fork(after_in_child=lambda: setattr(_thread, "_count", lambda: 0))
import pykyber
"""
# One thread gives the warning, and another one uses the class while it is being shown.
USE_WHILE_SHOWN = """
import threading, warnings
import pykyber
shown, used = threading.Event(), threading.Event()
in_time = []
def show(*args, **kwargs):
    shown.set()
    in_time.append(used.wait(10))
warnings.showwarning = show
thread = threading.Thread(target=lambda: USE)
thread.start()
shown.wait()
USE
used.set()
thread.join()
assert in_time == [True]
"""
# At exit Python clears the modules that are still in use, in the reverse order of their import.
USE_AT_EXIT = """
import os, sys, types
holder = sys.modules["holder"] = types.ModuleType("holder")
import pykyber
class Last:
    def __del__(self, make=pykyber.ML_KEM_768_P256, write=os.write):
        make()
        write(1, b"used")
holder.last = Last()
sys.excepthook = lambda *args: None  # keeps what this program uses until the end
"""
# Python destroys an object in a reference cycle at exit, after it has stopped the other threads.
USE_AFTER_THREADS_STOPPED = """
import gc, os, warnings
import pykyber
gc.disable()
warnings.showwarning = lambda *args, **kwargs: os.write(1, b"shown, ")
class Last:
    def __del__(self):
        pykyber.ML_KEM_768_P256()
        os.write(1, b"used")
last = Last()
last.itself = last
del last
"""
# A signal handler uses the class while the program does, just before the use is recorded.
USE_IN_SIGNAL_HANDLER = """
import signal
import pykyber
from pykyber import _deprecation
level = _deprecation._caller_stacklevel
def interrupted():
    _deprecation._caller_stacklevel = level
    signal.raise_signal(signal.SIGINT)
    return level()
signal.signal(signal.SIGINT, lambda *args: USE)
_deprecation._caller_stacklevel = interrupted
try:
    USE
except DeprecationWarning:
    print("raised")
"""


def run(code, use="", flags=("-W", "always")):
    command = [sys.executable, *flags, "-c", code.replace("USE", use)]
    proc = subprocess.run(command, capture_output=True, text=True, timeout=CHILD_TIMEOUT_SECONDS)
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


@each_use
@pytest.mark.parametrize(
    "before",
    [
        "import os, sys; sys.stderr = open(os.devnull, 'wb')",
        "import warnings; warnings.showwarning = lambda *args: USE",
    ],
    ids=["stderr that refuses text", "the class is used while its warning is shown"],
)
def test_showing_the_warning_breaks_nothing(before, use):
    run(f"import pykyber\n{before}\nUSE\nUSE", use)


@each_use
@needs_fork
@pytest.mark.parametrize(
    "before",
    ["import pykyber", "", AS_ON_PYPY],
    ids=["imported before", "imported late", "imported before, as on PyPy"],
)
def test_a_child_forked_while_a_warning_is_shown_does_not_hang(before, use):
    """Python holds locks while it shows a warning. They stay locked in the child for good."""
    run(FORK_WHILE_SHOWN.replace("BEFORE", before), use)


@each_use
@pytest.mark.parametrize(
    "start",
    ["threading.Thread(target=work).start()", "_thread.start_new_thread(work, ())"],
    ids=["threading", "threads that threading does not know, as under a debugger"],
)
def test_an_import_while_other_threads_run_still_warns(start, use):
    assert run(IMPORT_WITH_THREADS.replace("START", start), use) == "shown\n"


@each_use
@needs_fork
@pytest.mark.parametrize("before", ["", STOP_THREAD_BEFORE_FORK], ids=["never had one", "stopped before the fork"])
def test_a_child_of_a_program_without_threads_still_warns(before, use):
    run(FORK_WITHOUT_THREADS.replace("BEFORE", before), use)


@each_use
def test_a_thread_does_not_wait_for_another_one_that_shows_the_warning(use):
    """The other one may be waiting for it, for example for the lock of a log handler."""
    run(USE_WHILE_SHOWN, use)


# Not for the Kyber classes: they import the compiled module when they are used, which Python refuses at exit.
def test_a_use_at_exit_works():
    # -W would import the warnings module first, and Python would clear it too late to matter.
    assert run(USE_AT_EXIT, flags=()) == "used"


def test_a_use_after_the_threads_were_stopped_shows_nothing():
    """A thread that was stopped while it held a lock never gives it back, and the warning may need it."""
    assert run(USE_AFTER_THREADS_STOPPED) == "used"


@each_use
def test_a_signal_handler_that_uses_the_class_does_not_change_the_error(use):
    assert run(USE_IN_SIGNAL_HANDLER, use, flags=("-W", "error")) == "raised\n"
