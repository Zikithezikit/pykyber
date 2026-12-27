"""What the release workflow must not do. `maturin generate-ci` wrote the first
version of CI.yml. Its release job also runs when somebody starts the workflow by
hand, so writing the file again with it would fail the second test."""

import pathlib
import re

import pytest

WORKFLOW = pathlib.Path(__file__).parents[2] / ".github" / "workflows" / "CI.yml"
OFF_ON_TAGS = "${{ !startsWith(github.ref, 'refs/tags/') }}"
RELEASE_TAGS_ONLY = "${{ startsWith(github.ref, 'refs/tags/v') }}"

pytestmark = pytest.mark.skipif(
    not WORKFLOW.is_file(), reason="the sdist has no workflows"
)


def test_no_cache_is_used_on_a_tag():
    """A tag can restore what a run on `main` stored in the Actions cache, and
    nobody checks that, so one changed tool would end up in the wheels."""
    text = WORKFLOW.read_text(encoding="utf-8")
    assert not re.findall(r"uses: \S*cache\S*", text)
    settings = re.findall(r"(?im)^ *([\w-]*cache[\w-]*): *(.*)$", text)
    assert ("sccache", OFF_ON_TAGS) in settings
    assert [setting for setting in settings if setting[1] != OFF_ON_TAGS] == []


def test_only_a_release_is_attested():
    """An attestation of a wheel from any other run looks the same to somebody
    who checks only the repository."""
    text = WORKFLOW.read_text(encoding="utf-8")
    jobs = re.split(r"^  (?=[\w-]+:$)", text, flags=re.MULTILINE)
    attesting = [job for job in jobs if re.search(r"uses: \S*attest", job)]
    assert len(attesting) == 1
    conditions = re.findall(r"^    if: (.*)$", attesting[0], re.MULTILINE)
    assert conditions == [RELEASE_TAGS_ONLY]


def test_every_wheel_is_built_with_pinned_tools():
    """The compiler decides whether constant-time code stays constant-time
    (SECURITY.md item 29), so it must not change without anybody noticing. A build
    image that is named by a tag is another one tomorrow, with another compiler:
    3.5.4 was built with two, and one of them had been released that day."""
    text = WORKFLOW.read_text(encoding="utf-8")
    for tool, version in (("RUST", r"\d+\.\d+\.\d+"), ("MATURIN", r"v\d+\.\d+\.\d+")):
        assert len(re.findall(rf"^  WHEEL_{tool}: '?{version}'?$", text, re.MULTILINE)) == 1
    jobs = re.split(r"^  (?=[\w-]+:$)", text, flags=re.MULTILINE)
    builds = [(job, step) for job in jobs for step in job.split("\n      - ") if "/maturin-action@" in step]
    assert builds
    for job, step in builds:
        assert "maturin-version: ${{ env.WHEEL_MATURIN }}" in step
        assert "rust-toolchain: ${{ env.WHEEL_RUST }}" in step
        if "runs-on: ${{ matrix.platform.runner }}" in job and "manylinux:" in step:
            # This one runs in an image. Every target has its own, named by what is in it.
            assert "container: ${{ matrix.platform.image }}" in step
            images = re.findall(r"^            image: \S+@sha256:[0-9a-f]{64}$", job, re.MULTILINE)
            assert len(images) == len(re.findall(r"^            target: ", job, re.MULTILINE))
