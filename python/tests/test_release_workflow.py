"""A release takes nothing from the Actions cache.

A tag can restore what a run on `main` stored there, and nobody checks the
content of a cache, so one changed tool would end up in the wheels."""

import pathlib
import re

import pytest

WORKFLOW = pathlib.Path(__file__).parents[2] / ".github" / "workflows" / "CI.yml"
OFF_ON_TAGS = "${{ !startsWith(github.ref, 'refs/tags/') }}"


@pytest.mark.skipif(not WORKFLOW.is_file(), reason="the sdist has no workflows")
def test_no_cache_is_used_on_a_tag():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert not re.findall(r"uses: \S*cache\S*", text)
    settings = re.findall(r"(?im)^ *([\w-]*cache[\w-]*): *(.*)$", text)
    assert ("sccache", OFF_ON_TAGS) in settings
    assert [setting for setting in settings if setting[1] != OFF_ON_TAGS] == []
