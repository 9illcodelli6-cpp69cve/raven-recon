import pytest

from .lab import Lab


@pytest.fixture
def lab(tmp_path, monkeypatch):
    made = []

    def make(**options):
        made.append(Lab(tmp_path, monkeypatch, **options))
        return made[-1]
    yield make
    for one in made:
        one.close()
