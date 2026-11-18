from pathlib import Path
from typing import Final

FIXTURE_FOLDER: Final = Path(__file__).resolve().parents[1] / "fixtures" / "sources"


def read_fixture(file_name: str) -> bytes:
    """The bytes of one fixture file."""
    return (FIXTURE_FOLDER / file_name).read_bytes()
