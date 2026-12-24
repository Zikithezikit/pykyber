"""What the release workflow must not do."""

import pathlib
import re

import pytest

WORKFLOW = pathlib.Path(__file__).parents[2] / ".github" / "workflows" / "CI.yml"
OFF_ON_TAGS = "${{ !startsWith(github.ref, 'refs/tags/') }}"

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
