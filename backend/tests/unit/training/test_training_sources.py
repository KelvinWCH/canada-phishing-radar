from pathlib import Path

import pytest

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.training.feed_domain_name_file import FeedDomainNameFile
from phishing_radar.training.phiusiil_url_file import PHIUSIIL_MEMBER_NAME, PhiusiilUrlFile
from phishing_radar.training.training_example import TrainingSource
from phishing_radar.training.tranco_archive import TRANCO_MEMBER_NAME, TrancoArchive
from tests.examples.risk_model_examples import PHIUSIIL_HEADER, write_zip


def _phiusiil(tmp_path: Path, *rows: str) -> PhiusiilUrlFile:
    path = tmp_path / "phiusiil.zip"
    write_zip(path, PHIUSIIL_MEMBER_NAME, "\n".join([PHIUSIIL_HEADER, *rows]) + "\n")
    return PhiusiilUrlFile(path)


def test_phiusiil_label_zero_is_phishing_and_one_is_legitimate(tmp_path: Path) -> None:
    reading = _phiusiil(
        tmp_path,
        "a.txt,http://examplebank-login.test/x,33,examplebank-login.test,test,0",
        "b.txt,https://www.bakery.test/,24,www.bakery.test,test,1",
    ).read()

    assert reading.source is TrainingSource.PHIUSIIL
    assert [(example.domain_name.value, example.is_phishing) for example in reading.examples] == [
        ("examplebank-login.test", True),
        ("www.bakery.test", False),
    ]
    assert reading.rows_read == 2


def test_phiusiil_skips_ip_hosts_and_rows_that_dont_parse(tmp_path: Path) -> None:
    reading = _phiusiil(
        tmp_path,
        "a.txt,http://192.0.2.10/login,24,192.0.2.10,10,0",
        "b.txt,http://bad_host.test/,22,bad_host.test,test,0",
        "c.txt,http://shop.test/,17,shop.test,test,2",
        "d.txt,http://shop.test/,17,other.test,test,1",
    ).read()

    assert reading.rows_read == 4
    assert reading.ip_hosts_skipped == 1
    assert reading.unparseable_rows_skipped == 2
    assert reading.host_mismatch_count == 1
    assert [example.domain_name.value for example in reading.examples] == ["shop.test"]


def test_phiusiil_needs_its_columns(tmp_path: Path) -> None:
    path = tmp_path / "phiusiil.zip"
    write_zip(path, PHIUSIIL_MEMBER_NAME, "FILENAME,Address\nx.txt,http://shop.test/\n")

    with pytest.raises(ConfigurationError):
        PhiusiilUrlFile(path).read()


def test_phiusiil_reports_a_missing_archive(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError):
        PhiusiilUrlFile(tmp_path / "missing.zip").read()


def test_tranco_reads_the_best_ranked_names_and_lists_every_name(tmp_path: Path) -> None:
    path = tmp_path / "tranco.zip"
    write_zip(path, TRANCO_MEMBER_NAME, "1,example.test\n2,bakery.test\n3,bad..test\n\n4,shop.test\n")

    reading, listed_names = TrancoArchive(path).read(3)

    assert [example.domain_name.value for example in reading.examples] == ["example.test", "bakery.test"]
    assert all(not example.is_phishing for example in reading.examples)
    assert reading.rows_read == 3
    assert reading.unparseable_rows_skipped == 1
    assert DomainName("shop.test") in listed_names


def test_tranco_row_limit_must_be_positive(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError):
        TrancoArchive(tmp_path / "tranco.zip").read(0)


def test_feed_file_reads_phishing_names_and_counts_what_it_skips(tmp_path: Path) -> None:
    path = tmp_path / "feed-domain-names.txt"
    path.write_text(
        "# exported\nexamplebank-login.test\n\n192.0.2.7\n[2001:db8::1]\nnot a name!\nSHOP.example  # note\n",
        encoding="utf-8",
    )
    feed_file = FeedDomainNameFile(path)

    reading = feed_file.read()

    assert feed_file.exists()
    assert reading.source is TrainingSource.PHISHING_FEEDS
    assert [example.domain_name.value for example in reading.examples] == [
        "examplebank-login.test",
        "shop.example",
    ]
    assert all(example.is_phishing for example in reading.examples)
    assert reading.rows_read == 5
    assert reading.ip_hosts_skipped == 2
    assert reading.unparseable_rows_skipped == 1


def test_feed_file_that_was_never_exported_does_not_exist(tmp_path: Path) -> None:
    assert not FeedDomainNameFile(tmp_path / "feed-domain-names.txt").exists()
