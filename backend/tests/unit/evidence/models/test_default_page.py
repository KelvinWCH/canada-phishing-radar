import pytest

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.evidence.models.default_page import DefaultPage, DefaultPageKind

Kind = DefaultPageKind


@pytest.mark.parametrize(
    ("title", "kind", "product_name"),
    [
        ("Apache2 Debian Default Page: It works", Kind.SERVER_DEFAULT, "Apache"),
        ("Welcome to nginx!", Kind.SERVER_DEFAULT, "nginx"),
        ("IIS Windows Server", Kind.SERVER_DEFAULT, "Microsoft IIS"),
        ("Apache Tomcat/10.1.30", Kind.SERVER_DEFAULT, "Apache Tomcat"),
        ("The install worked successfully! Congratulations!", Kind.SERVER_DEFAULT, "Django"),
        ("Index of /files", Kind.SERVER_DEFAULT, None),
        ("404 Not Found", Kind.ERROR, None),
        ("403", Kind.ERROR, None),
        ("examplebank.test | 522: Connection timed out", Kind.ERROR, "Cloudflare"),
        ("Just a moment...", Kind.BROWSER_CHECK, "Cloudflare"),
        ("Accès refusé | Access Denied | Example Bank", Kind.BROWSER_CHECK, None),
        ("Suspected phishing site | Cloudflare", Kind.PHISHING_WARNING, "Cloudflare"),
        ("Account Suspended", Kind.SUSPENDED, None),
        ("Reconnect Your Domain | Wix.com", Kind.PLACEHOLDER, "Wix"),
        ("Coming Soon", Kind.PLACEHOLDER, None),
        ("examplebank.test is available for purchase - Sedo.com", Kind.PARKED, "Sedo"),
        ("examplebank.de steht zum Verkauf - Sedo.com", Kind.PARKED, "Sedo"),
        ("examplebank.test is registered at Namecheap", Kind.PARKED, "Namecheap"),
        ("cPanel Login", Kind.SHARED_SIGN_IN, "cPanel"),
    ],
)
def test_find_names_the_kind_and_whose_page_it_is_from_the_title(
    title: str, kind: DefaultPageKind, product_name: str | None
) -> None:
    assert DefaultPage.find(title) == DefaultPage(kind=kind, product_name=product_name)


def test_find_ignores_case_and_runs_of_spaces() -> None:
    assert DefaultPage.find("  WELCOME   to\tNGINX! ") == DefaultPage(
        kind=Kind.SERVER_DEFAULT, product_name="nginx"
    )


@pytest.mark.parametrize(
    "title", [None, "", "Example Bank | Sign In", "Welcome", "Create Next App", "examplebank.test", "Sign in"]
)
def test_an_ordinary_or_missing_title_is_no_default_page(title: str | None) -> None:
    assert DefaultPage.find(title) is None


@pytest.mark.parametrize(
    ("final_domain_name", "product_name"),
    [("sedo.com", "Sedo"), ("forsale.godaddy.com", "GoDaddy"), ("www.hugedomains.com", "HugeDomains")],
)
def test_a_page_that_ended_on_a_domain_marketplace_is_parked_whatever_its_title(
    final_domain_name: str, product_name: str
) -> None:
    found = DefaultPage.find("Example Bank", DomainName(final_domain_name))

    assert found == DefaultPage(kind=Kind.PARKED, product_name=product_name)


def test_the_title_wins_over_the_site_and_other_sites_say_nothing() -> None:
    assert DefaultPage.find("404 Not Found", DomainName("sedo.com")) == DefaultPage(
        kind=Kind.ERROR, product_name=None
    )
    assert DefaultPage.find("Example Bank", DomainName("notsedo.com")) is None
