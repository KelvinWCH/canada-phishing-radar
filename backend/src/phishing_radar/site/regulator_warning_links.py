from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping

from phishing_radar.candidates.models.candidate import Candidate, CandidateId
from phishing_radar.common.models.domain_name import MIN_LABEL_COUNT, DomainName
from phishing_radar.regulators.models.regulator_warning import RegulatorWarning


class RegulatorWarningLinks:
    """Which of the candidates the site shows each regulator warning names."""

    def __init__(self, warnings: Iterable[RegulatorWarning], candidates: Iterable[Candidate]) -> None:
        self._warnings = _newest_first_once_each(warnings)
        candidate_ids_by_name, candidate_ids_by_enclosing_name = _index_candidates(candidates)
        self._candidate_ids_by_warning_id: dict[str, list[CandidateId]] = {}
        self._warning_ids_by_candidate_id: defaultdict[CandidateId, list[str]] = defaultdict(list)
        for warning in self._warnings:
            linked_ids: set[CandidateId] = set()
            for named_domain_name in warning.named_domain_names:
                linked_ids.update(candidate_ids_by_enclosing_name.get(named_domain_name.value, ()))
                for name in _self_and_parent_names(named_domain_name):
                    linked_ids.update(candidate_ids_by_name.get(name, ()))
            self._candidate_ids_by_warning_id[warning.warning_id] = sorted(linked_ids)
            for candidate_id in linked_ids:
                self._warning_ids_by_candidate_id[candidate_id].append(warning.warning_id)

    @property
    def warnings(self) -> list[RegulatorWarning]:
        return list(self._warnings)

    def find_candidate_ids(self, warning_id: str) -> list[CandidateId]:
        return list(self._candidate_ids_by_warning_id.get(warning_id, ()))

    def find_warning_ids(self, candidate_id: CandidateId) -> list[str]:
        return list(self._warning_ids_by_candidate_id.get(candidate_id, ()))


def _newest_first_once_each(warnings: Iterable[RegulatorWarning]) -> list[RegulatorWarning]:
    ranked = sorted(
        warnings,
        key=lambda warning: (
            -warning.published_on.toordinal(),
            warning.warning_id,
            warning.kind,
            warning.title,
        ),
    )
    kept: dict[str, RegulatorWarning] = {}
    for warning in ranked:
        kept.setdefault(warning.warning_id, warning)
    return list(kept.values())


def _index_candidates(
    candidates: Iterable[Candidate],
) -> tuple[Mapping[str, list[CandidateId]], Mapping[str, list[CandidateId]]]:
    candidate_ids_by_name: defaultdict[str, list[CandidateId]] = defaultdict(list)
    candidate_ids_by_enclosing_name: defaultdict[str, list[CandidateId]] = defaultdict(list)
    for candidate in candidates:
        domain_name = candidate.domain_name
        candidate_ids_by_name[domain_name.value].append(candidate.candidate_id)
        for name in _self_and_parent_names(domain_name):
            candidate_ids_by_enclosing_name[name].append(candidate.candidate_id)
    return candidate_ids_by_name, candidate_ids_by_enclosing_name


def _self_and_parent_names(domain_name: DomainName) -> Iterator[str]:
    labels = domain_name.labels
    for start in range(len(labels) - MIN_LABEL_COUNT + 1):
        yield ".".join(labels[start:])
