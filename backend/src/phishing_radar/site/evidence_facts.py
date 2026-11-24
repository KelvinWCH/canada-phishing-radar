import re
from collections.abc import Sequence
from datetime import date
from typing import Final

from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.default_page import DefaultPage
from phishing_radar.evidence.models.evidence import (
    HostingRecord,
    PageCodeRecord,
    PageRecord,
    RegistrationRecord,
)
from phishing_radar.evidence.models.page_code_sign import PageCodeSign
from phishing_radar.evidence.models.page_destination_kind import PageDestinationKind
from phishing_radar.site import contract
from phishing_radar.site.defanged_free_text import defang_optional_free_text

URLSCAN_DOMAIN_NAME: Final = DomainName("urlscan.io")
SIMILARITY_DECIMALS: Final = 4
_URLSCAN_RESULT_PATH_PATTERN: Final = re.compile(
    r"/result/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/?"
)


def build_registration_facts(
    registration: RegistrationRecord | None, today: date
) -> contract.RegistrationFacts | None:
    """When and through whom the name was registered; its age counts to ``today``."""
    if registration is None:
        return None
    return contract.RegistrationFacts(
        registered_on=registration.registered_on,
        registrar=defang_optional_free_text(registration.registrar_name),
        age_days=registration.age_days(today),
    )


def build_hosting_facts(hosting: HostingRecord | None) -> contract.HostingFacts | None:
    """The hosting network and country."""
    if hosting is None:
        return None
    return contract.HostingFacts(
        asn=hosting.asn,
        asn_name=defang_optional_free_text(hosting.asn_name),
        country=hosting.country_code,
    )


def build_certificate_facts(certificate: Certificate | None) -> contract.CertificateFacts | None:
    """The certificate's issuer, start date and how many names it covers (never the names themselves)."""
    if certificate is None:
        return None
    return contract.CertificateFacts(
        issuer=defang_optional_free_text(certificate.issuer_name),
        not_before=certificate.not_before,
        san_count=len(certificate.domain_names),
    )


def build_page_facts(  # noqa: PLR0913
    page: PageRecord | None,
    screenshot: str | None,
    destination: contract.PageDestinationFacts | None,
    *,
    form_targets: Sequence[contract.PageSiteFacts] = (),
    code: contract.PageCodeFacts | None = None,
    site_builders: Sequence[contract.SiteBuilderFacts] = (),
    redirects: Sequence[contract.RedirectStepFacts] | None = None,
) -> contract.PageFacts | None:
    """What the page showed, where it ended up and how, where its forms send and what its code does."""
    if page is None:
        return None
    match = page.visual_brand_match
    return contract.PageFacts(
        title=defang_optional_free_text(page.title),
        has_login_form=page.has_login_form,
        destination=destination,
        form_targets=list(form_targets[: contract.MAX_FORM_TARGETS]),
        code=code,
        brand_match=None
        if match is None
        else contract.BrandMatchFacts(
            brand_id=match.brand_id, similarity=round(match.similarity_ratio, SIMILARITY_DECIMALS)
        ),
        screenshot=screenshot,
        captured_at=page.captured_at,
        urlscan_result_url=build_urlscan_result_link(page.urlscan_result_url),
        default_page=build_default_page_facts(page),
        site_builders=list(site_builders),
        redirects=None if redirects is None else list(redirects),
    )


def build_default_page_facts(page: PageRecord) -> contract.DefaultPageFacts | None:
    """The kind of default page the page is, and whose."""
    final_domain_name = None if page.final_url is None else page.final_url.domain_name
    default_page = DefaultPage.find(page.title, final_domain_name)
    if default_page is not None:
        return contract.DefaultPageFacts(kind=default_page.kind, product_name=default_page.product_name)
    if page.visual_default_page is not None:
        return contract.DefaultPageFacts(
            kind=page.visual_default_page.kind,
            product_name=page.visual_default_page.product_name,
            from_screenshot=True,
        )
    return None


def build_page_code_facts(
    page_code: PageCodeRecord | None, loaded_from: Sequence[contract.PageSiteFacts]
) -> contract.PageCodeFacts | None:
    """The page's signs in the enum's order, and the sites it loaded files from other than its own."""
    if page_code is None:
        return None
    other_sites = [site for site in loaded_from if site.kind is not PageDestinationKind.OWN_SITE]
    return contract.PageCodeFacts(
        signs=None if page_code.signs is None else [sign for sign in PageCodeSign if sign in page_code.signs],
        loaded_from=other_sites[: contract.MAX_LOADED_FROM_SITES],
        loaded_from_count=len(other_sites),
    )


def build_urlscan_result_link(url: Url | None) -> str | None:
    """The urlscan.io result page as a link, the only link the site shows for a candidate."""
    if url is None:
        return None
    is_result_page = (
        url.scheme == "https"
        and url.domain_name == URLSCAN_DOMAIN_NAME
        and url.port is None
        and not url.query
        and _URLSCAN_RESULT_PATH_PATTERN.fullmatch(url.path) is not None
    )
    return str(url) if is_result_page else None
