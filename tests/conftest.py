from __future__ import annotations

import pytest
from hypothesis import HealthCheck, settings

from rarestack.evaluation import parse_truth
from rarestack.pipeline import analyze, analyze_with_stacks
from rarestack.synth import generate_fleet

settings.register_profile(
    "ci",
    derandomize=True,
    deadline=None,
    max_examples=150,
    suppress_health_check=[HealthCheck.too_slow],
)
settings.load_profile("ci")


@pytest.fixture(scope="session")
def fleet():
    return generate_fleet(138)


@pytest.fixture(scope="session")
def truth(fleet):
    return parse_truth(fleet.truth)


@pytest.fixture(scope="session")
def canon_run(fleet):
    return analyze_with_stacks(fleet.hosts, fleet.inventory, canonical=True)


@pytest.fixture(scope="session")
def canon_rows(canon_run):
    return canon_run[0]


@pytest.fixture(scope="session")
def raw_rows(fleet):
    return analyze(fleet.hosts, fleet.inventory, canonical=False)
