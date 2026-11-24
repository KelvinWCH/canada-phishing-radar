from typing import Final

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.site import contract

_HEX_DIGITS: Final = "0123456789abcdef"


def candidate_details_file_name(candidate_id: str) -> str:
    """The file that holds the candidate's detail: ``candidate-details-a.json`` for an id starting ``0``."""
    first_digit = candidate_id[:1]
    if not first_digit or first_digit not in _HEX_DIGITS:
        raise InvalidValueError(f"a candidate id starts with a lowercase hex digit, not {candidate_id!r}")
    return contract.CANDIDATE_DETAILS_FILE_NAMES[_HEX_DIGITS.index(first_digit)]


def split_candidate_details(
    details: contract.CandidateDetailsFile,
) -> dict[str, contract.CandidateDetailsFile]:
    """Every candidate details file, in ``CANDIDATE_DETAILS_FILE_NAMES`` order, each in the details' order."""
    records_by_file_name: dict[str, list[contract.CandidateDetailRecord]] = {
        file_name: [] for file_name in contract.CANDIDATE_DETAILS_FILE_NAMES
    }
    for record in details.candidates:
        records_by_file_name[candidate_details_file_name(record.candidate_id)].append(record)
    return {
        file_name: contract.CandidateDetailsFile(generated_at=details.generated_at, candidates=records)
        for file_name, records in records_by_file_name.items()
    }
