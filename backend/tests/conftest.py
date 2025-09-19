import os

import pytest

os.environ.setdefault("MA_MODE", "local")
os.environ.setdefault("MA_SEED_DEMO_DATA", "false")


@pytest.fixture()
def settings(tmp_path):
    from assurance.config import load_settings

    os.environ["MA_DATA_DIR"] = str(tmp_path)
    return load_settings()


@pytest.fixture()
def platform(settings):
    from assurance.demo import seed
    from assurance.platform import Platform

    p = Platform(settings)
    seed(p, reset=True)
    return p


@pytest.fixture()
def scenarios():
    from assurance.demo import scenarios

    return scenarios
