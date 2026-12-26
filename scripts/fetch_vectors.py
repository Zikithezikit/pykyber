#!/usr/bin/env python3
"""Download the external test vectors named in tests/vectors/manifest.json.

External vectors are never committed. Each file is fetched from the pinned
commit of its upstream repository (a published document such as an RFC: from
the URL template in its "url" field) into tests/vectors/external/<source>/
(which is gitignored) and checked against the SHA-256 in the manifest. A file that is
already present and matches is left alone; a file that does not match is
never written and the script fails, so a changed upstream file or a changed
pin is never used silently. A server that is busy or does not answer is asked
again a few times. Standard library only.
"""
import hashlib
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "tests" / "vectors" / "manifest.json"
EXTERNAL = ROOT / "tests" / "vectors" / "external"
RAW_URL = "https://raw.githubusercontent.com/{repository}/{commit}/{directory}/{path}"
TIMEOUT_SECONDS = 60
# HTTP statuses of a server that is busy. raw.githubusercontent.com sometimes
# answers one machine with 429 or 503 for many minutes, and others at once.
BUSY = (429, 500, 502, 503, 504)
# Seconds before each further try, a quarter of an hour in all. Most refusals
# are over after the first wait, but some last longer than all of them.
RETRY_WAITS = (5, 20, 60, 120, 240, 480)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def download(url):
    for wait in (*RETRY_WAITS, None):
        try:
            with urllib.request.urlopen(url, timeout=TIMEOUT_SECONDS) as response:
                return response.read()
        except OSError as error:  # HTTPError is one too
            answered = isinstance(error, urllib.error.HTTPError)
            if wait is None or (answered and error.code not in BUSY):
                raise
            print("%s; trying again in %d seconds" % (error, wait), flush=True)
            if answered:
                error.close()
            time.sleep(wait)


def fetch(name, source):
    failures = 0
    for path, expected in source["files"].items():
        target = EXTERNAL / name / path
        if target.exists() and sha256(target.read_bytes()) == expected:
            continue
        url = source.get("url", RAW_URL).format(path=path, **source)
        print("fetching " + url)
        data = download(url)
        actual = sha256(data)
        if actual != expected:
            print("SHA-256 mismatch for %s: expected %s, got %s" % (url, expected, actual))
            failures += 1
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return failures


def main():
    manifest = json.loads(MANIFEST.read_text())
    failures = sum(fetch(name, source) for name, source in manifest.items())
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
