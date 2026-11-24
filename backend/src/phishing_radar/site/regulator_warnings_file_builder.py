from datetime import datetime
from typing import Final

from phishing_radar.regulators.models.regulator_warning import RegulatorWarning
from phishing_radar.site import contract
from phishing_radar.site.defanged_free_text import defang_free_text
from phishing_radar.site.defanged_text import defang_domain_name
from phishing_radar.site.regulator_warning_links import RegulatorWarningLinks

SECURE_SCHEME: Final = "https"


class RegulatorWarningsFileBuilder:
    """One record per warning."""

    def __init__(self, generated_at: datetime) -> None:
        self._generated_at = generated_at

    def build(self, links: RegulatorWarningLinks) -> contract.RegulatorWarningsFile:
        return contract.RegulatorWarningsFile(
            generated_at=self._generated_at,
            warnings=[_record(warning, links) for warning in links.warnings],
        )


def _record(warning: RegulatorWarning, links: RegulatorWarningLinks) -> contract.RegulatorWarningRecord:
    return contract.RegulatorWarningRecord(
        warning_id=warning.warning_id,
        regulator=warning.regulator,
        kind=warning.kind,
        title=defang_free_text(warning.title),
        published_on=warning.published_on,
        url=_page_link(warning),
        named_domain_names=[
            defang_domain_name(domain_name)
            for domain_name in sorted(warning.named_domain_names, key=lambda name: name.value)
        ],
        candidate_ids=list(links.find_candidate_ids(warning.warning_id)),
    )


def _page_link(warning: RegulatorWarning) -> str | None:
    domain_name = warning.url.domain_name
    if warning.url.scheme != SECURE_SCHEME or domain_name is None:
        return None
    if any(domain_name.is_within(named_domain_name) for named_domain_name in warning.named_domain_names):
        return None
    return str(warning.url)
