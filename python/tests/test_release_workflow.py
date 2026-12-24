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
    not WORKFLOW.is_file(), reason="needs the workflow of the repository"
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
