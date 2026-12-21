from datetime import datetime, timezone
from pathlib import Path

import pytest

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
# The sample logs were "collected" the day after they were written.
REFERENCE = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def reference():
    return REFERENCE


@pytest.fixture
def samples():
    return SAMPLES
