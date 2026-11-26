import re
from datetime import UTC, datetime
from typing import Final

import pytest

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.site import contract
from phishing_radar.site.candidate_details_files import candidate_details_file_name, split_candidate_details

GENERATED_AT: Final = datetime(2026, 12, 9, 5, 0, tzinfo=UTC)
SITE_DATA_FILE_NAME: Final = re.compile(r"[a-z][a-z-]{0,40}\.json")


def _detail(candidate_id: str) -> contract.CandidateDetailRecord:
    return contract.CandidateDetailRecord(
        candidate_id=candidate_id, score_breakdown=None, name_variants=None, timeline=[], visual_check=None
    )


def _ids_in(file: contract.CandidateDetailsFile) -> list[str]:
    return [detail.candidate_id for detail in file.candidates]


@pytest.mark.parametrize(
    ("candidate_id", "file_name"),
    [
        ("0a1b2c3d4e5f", "candidate-details-a.json"),
        ("9fffffffffff", "candidate-details-j.json"),
        ("a00000000000", "candidate-details-k.json"),
        ("f00000000000", "candidate-details-p.json"),
    ],
)
def test_file_name_has_a_letter_for_the_first_hex_digit(candidate_id: str, file_name: str) -> None:
    assert candidate_details_file_name(candidate_id) == file_name


def test_there_are_sixteen_file_names_that_nginx_serves() -> None:
    file_names = contract.CANDIDATE_DETAILS_FILE_NAMES

    assert len(set(file_names)) == 16
    assert all(SITE_DATA_FILE_NAME.fullmatch(file_name) for file_name in file_names)
    assert [candidate_details_file_name(f"{digit}00000000000") for digit in "0123456789abcdef"] == list(
        file_names
    )


@pytest.mark.parametrize("candidate_id", ["", "g00000000000", "A00000000000", "-00000000000"])
def test_file_name_refuses_an_id_without_a_lowercase_hex_digit_first(candidate_id: str) -> None:
    with pytest.raises(InvalidValueError):
        candidate_details_file_name(candidate_id)


def test_split_puts_each_detail_in_its_digit_file_in_the_details_order() -> None:
    candidate_ids = ["f00000000001", "000000000001", "f00000000002", "100000000000", "000000000002"]
    details = contract.CandidateDetailsFile(
        generated_at=GENERATED_AT, candidates=[_detail(candidate_id) for candidate_id in candidate_ids]
    )

    file_by_name = split_candidate_details(details)

    assert list(file_by_name) == list(contract.CANDIDATE_DETAILS_FILE_NAMES)
    assert _ids_in(file_by_name["candidate-details-a.json"]) == ["000000000001", "000000000002"]
    assert _ids_in(file_by_name["candidate-details-b.json"]) == ["100000000000"]
    assert _ids_in(file_by_name["candidate-details-p.json"]) == ["f00000000001", "f00000000002"]
    assert sum(len(file.candidates) for file in file_by_name.values()) == len(candidate_ids)
    assert all(file.generated_at == GENERATED_AT for file in file_by_name.values())


def test_split_writes_an_empty_file_for_a_digit_no_id_starts_with() -> None:
    file_by_name = split_candidate_details(
        contract.CandidateDetailsFile(generated_at=GENERATED_AT, candidates=[])
    )

    assert list(file_by_name) == list(contract.CANDIDATE_DETAILS_FILE_NAMES)
    assert all(file.candidates == [] for file in file_by_name.values())
