import io
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from phishing_radar.brands.models.brand import BrandId
from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch, MatchKind
from phishing_radar.training.feed_domain_name_file import FEED_DOMAIN_NAMES_FILE_NAME
from phishing_radar.training.phiusiil_url_file import PHIUSIIL_ARCHIVE_NAME, PHIUSIIL_MEMBER_NAME
from phishing_radar.training.risk_model_trainer import RiskModelTrainingSettings
from phishing_radar.training.tranco_archive import (
    TRANCO_ARCHIVE_NAME,
    TRANCO_LIST_ID_FILE_NAME,
    TRANCO_MEMBER_NAME,
)

SEEN_AT: Final = datetime(2026, 12, 9, 5, 0, tzinfo=UTC)
PHIUSIIL_HEADER: Final = "﻿FILENAME,URL,URLLength,Domain,TLD,label"
TRANCO_LIST_ID: Final = "TEST1"
LEGITIMATE_WORDS: Final = ("bakery", "garden", "library", "museum", "harbour", "orchard")
TRANCO_ROW_COUNT: Final = 200
OFFICIAL_TRANCO_RANK: Final = 5
POPULAR_PHISHING_NAME: Final = "popular-login.test"
SMALL_SETTINGS: Final = RiskModelTrainingSettings(
    seed=7,
    tranco_row_limit=150,
    num_threads=1,
    boosting_rounds=30,
    num_leaves=7,
    min_data_in_leaf=5,
    top_level_domain_min_count=1,
    max_top_level_domains=10,
)


def make_candidate(text: str) -> Candidate:
    """A candidate for ``text``, matched to the fictional Example Bank."""
    domain_name = DomainName.parse(text)
    return Candidate(
        domain_name=domain_name,
        lookalike_match=LookalikeMatch(
            domain_name=domain_name,
            brand_id=BrandId("example-bank"),
            match_kind=MatchKind.COMBO,
            matched_text="examplebank",
            similarity_ratio=1.0,
        ),
        first_seen_at=SEEN_AT,
        last_seen_at=SEEN_AT,
        sources=frozenset({SightingSource.CERTIFICATE_STREAM}),
        sighting_count=1,
    )


def phiusiil_csv_text() -> str:
    """A small file in PhiUSIIL's format: byte order mark, its column names, and 0 for phishing."""
    rows = [PHIUSIIL_HEADER]
    for index in range(120):
        rows.append(_phiusiil_row(f"http://secure-login{index}.freehost.test/signin", phishing=True))
        rows.append(_phiusiil_row(f"https://account-verify-update-{index}.example/login", phishing=True))
    for index in range(150):
        word = LEGITIMATE_WORDS[index % len(LEGITIMATE_WORDS)]
        rows.append(_phiusiil_row(f"https://www.{word}{index}.test/", phishing=False))
    rows.append(_phiusiil_row("http://192.0.2.10/login", phishing=True))
    rows.append(_phiusiil_row("http://bad_host.test/login", phishing=True))
    rows.append(_phiusiil_row(f"http://{POPULAR_PHISHING_NAME}/", phishing=True))
    rows.append(_phiusiil_row("https://www.bakery0.test/", phishing=True))
    rows.append(_phiusiil_row("http://login.secure-login0.freehost.test/", phishing=True))
    return "\n".join(rows) + "\n"


def tranco_csv_text() -> str:
    """A small ``rank,domain`` list; rank 5 is Example Bank's own name, and the last name is popular."""
    lines = [
        f"{rank},examplebank.test" if rank == OFFICIAL_TRANCO_RANK else f"{rank},museum-shop{rank}.test"
        for rank in range(1, TRANCO_ROW_COUNT + 1)
    ]
    lines.append(f"{TRANCO_ROW_COUNT + 1},{POPULAR_PHISHING_NAME}")
    return "\n".join(lines) + "\n"


def feed_domain_names_text() -> str:
    """Names the fictional feeds listed, with a comment, a bare IP address and a malformed line."""
    lines = ["# exported from the fictional feeds", "192.0.2.20", "not a name!"]
    lines.extend(f"examplebank-login-{index}.example" for index in range(60))
    return "\n".join(lines) + "\n"


def write_training_folder(folder: Path, *, with_feed_names: bool = True) -> Path:
    """Write the fictional training files into ``folder``, as the trainer expects them."""
    folder.mkdir(parents=True, exist_ok=True)
    _write_zip(folder / PHIUSIIL_ARCHIVE_NAME, PHIUSIIL_MEMBER_NAME, phiusiil_csv_text())
    _write_zip(folder / TRANCO_ARCHIVE_NAME, TRANCO_MEMBER_NAME, tranco_csv_text())
    (folder / TRANCO_LIST_ID_FILE_NAME).write_text(TRANCO_LIST_ID + "\n", encoding="utf-8")
    if with_feed_names:
        (folder / FEED_DOMAIN_NAMES_FILE_NAME).write_text(feed_domain_names_text(), encoding="utf-8")
    return folder


def write_zip(path: Path, member_name: str, text: str) -> None:
    """A zip archive holding one text file."""
    _write_zip(path, member_name, text)


def _phiusiil_row(url: str, *, phishing: bool) -> str:
    host = url.split("://", 1)[1].split("/", 1)[0]
    return f"page.txt,{url},{len(url)},{host},{host.rsplit('.', 1)[-1]},{0 if phishing else 1}"


def _write_zip(path: Path, member_name: str, text: str) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(member_name, text.encode("utf-8"))
    path.write_bytes(buffer.getvalue())
