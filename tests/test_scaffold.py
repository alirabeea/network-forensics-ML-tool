"""Verify that the installed analysis package exposes its planned modules."""

from importlib import import_module

import pytest


@pytest.mark.parametrize(
    "package_name",
    [
        "network_forensics",
        "network_forensics.data",
        "network_forensics.extraction",
        "network_forensics.preprocessing",
        "network_forensics.models",
        "network_forensics.evaluation",
        "network_forensics.inference",
        "network_forensics.forensics",
    ],
)
def test_scaffold_package_is_importable(package_name):
    package = import_module(package_name)

    assert package.__spec__.submodule_search_locations is not None
