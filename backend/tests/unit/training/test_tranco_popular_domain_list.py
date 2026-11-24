import logging
from pathlib import Path

import pytest

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.training.tranco_popular_domain_list import TrancoPopularDomainList


def test_load_reads_names_ranked_up_to_the_max_rank(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    csv_path = tmp_path / "tranco.csv"
    csv_path.write_text(
        "1,example.com\n2,Example.NET\n\n3,not a domain\nno comma here\n4,example.org\n", encoding="utf-8"
    )

    with caplog.at_level(logging.INFO):
        domain_names = TrancoPopularDomainList(csv_path, max_rank=3).load()

    assert domain_names == frozenset({DomainName("example.com"), DomainName("example.net")})
    assert "2 lines skipped" in caplog.text


def test_default_max_rank_keeps_the_top_100000(tmp_path: Path) -> None:
    csv_path = tmp_path / "tranco.csv"
    csv_path.write_text("100000,example.com\n100001,example.net\n", encoding="utf-8")

    assert TrancoPopularDomainList(csv_path).load() == frozenset({DomainName("example.com")})


def test_missing_file_gives_an_empty_set_and_a_warning(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        domain_names = TrancoPopularDomainList(tmp_path / "missing.csv").load()

    assert domain_names == frozenset()
    assert "not found" in caplog.text


def test_unreadable_file_is_a_configuration_error(tmp_path: Path) -> None:
    csv_path = tmp_path / "tranco.csv"
    csv_path.write_bytes(b"1,example.com\n2,\xff\xfe.test\n")

    with pytest.raises(ConfigurationError):
        TrancoPopularDomainList(csv_path).load()


def test_a_directory_is_a_configuration_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError):
        TrancoPopularDomainList(tmp_path).load()


def test_max_rank_must_be_positive(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError):
        TrancoPopularDomainList(tmp_path / "tranco.csv", max_rank=0)
