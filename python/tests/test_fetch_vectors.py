"""scripts/fetch_vectors.py asks again when a server refuses a download for the
moment. In CI that used to fail the whole job before any test ran.

The tests use a real server on this machine that gives the listed answers in
order, so what is left in the list shows how often it was asked."""

import hashlib
import http.server
import importlib.util
import pathlib
import threading
import urllib.error
from http import HTTPStatus

import pytest

SCRIPT = pathlib.Path(__file__).parents[2] / "scripts" / "fetch_vectors.py"
CONTENT = b"a test vector"
HANG_UP = None  # an answer: close the connection without one
POLL_SECONDS = 0.01  # how often the server looks whether it should stop


@pytest.fixture
def script(monkeypatch, tmp_path):
    spec = importlib.util.spec_from_file_location("fetch_vectors", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "EXTERNAL", tmp_path)
    monkeypatch.setattr(module, "RETRY_WAITS", (0, 0))
    monkeypatch.setenv("no_proxy", "*")
    return module


@pytest.fixture
def server():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            status = self.server.answers.pop(0)
            if status is not HANG_UP:
                self.send_response(status)
                self.end_headers()
                self.wfile.write(CONTENT)

        def log_message(self, *args):
            pass

    with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
        threading.Thread(target=server.serve_forever, args=(POLL_SECONDS,), daemon=True).start()
        yield server
        server.shutdown()


def source(server, content=CONTENT):
    url = "http://127.0.0.1:%d/{path}" % server.server_port
    return {"url": url, "files": {"vector": hashlib.sha256(content).hexdigest()}}


@pytest.mark.parametrize(
    "refusal", [HTTPStatus.TOO_MANY_REQUESTS, HTTPStatus.SERVICE_UNAVAILABLE, HANG_UP]
)
def test_a_refused_download_is_tried_again(script, server, tmp_path, refusal):
    server.answers = [refusal, refusal, HTTPStatus.OK]
    assert script.fetch("name", source(server)) == 0
    assert (tmp_path / "name" / "vector").read_bytes() == CONTENT


@pytest.mark.parametrize("refusals", [[HTTPStatus.NOT_FOUND], [HTTPStatus.TOO_MANY_REQUESTS] * 3])
def test_it_gives_up(script, server, tmp_path, refusals):
    """At once if asking again cannot help, else after the last wait."""
    server.answers = [*refusals, HTTPStatus.OK]
    with pytest.raises(urllib.error.HTTPError) as raised:
        script.fetch("name", source(server))
    raised.value.close()
    assert server.answers == [HTTPStatus.OK]
    assert not list(tmp_path.iterdir())


def test_a_file_with_another_hash_is_not_tried_again(script, server, tmp_path):
    server.answers = [HTTPStatus.OK, HTTPStatus.OK]
    assert script.fetch("name", source(server, b"another vector")) == 1
    assert server.answers == [HTTPStatus.OK]
    assert not list(tmp_path.iterdir())
