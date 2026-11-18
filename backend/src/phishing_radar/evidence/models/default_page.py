import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, Self

from phishing_radar.common.models.domain_name import DomainName


class DefaultPageKind(StrEnum):
    """What sort of default page a page is."""

    SERVER_DEFAULT = "server_default"
    PLACEHOLDER = "placeholder"
    PARKED = "parked"
    SUSPENDED = "suspended"
    ERROR = "error"
    BROWSER_CHECK = "browser_check"
    PHISHING_WARNING = "phishing_warning"
    SHARED_SIGN_IN = "shared_sign_in"


@dataclass(frozen=True, slots=True)
class _Rule:
    """A title text that marks a default page of ``kind``, and whose page it is when that is known."""

    text: str
    kind: DefaultPageKind
    product_name: str | None = None


_SERVER: Final = DefaultPageKind.SERVER_DEFAULT
_PLACEHOLDER: Final = DefaultPageKind.PLACEHOLDER
_PARKED: Final = DefaultPageKind.PARKED
_SUSPENDED: Final = DefaultPageKind.SUSPENDED
_ERROR: Final = DefaultPageKind.ERROR
_CHECK: Final = DefaultPageKind.BROWSER_CHECK
_WARNING: Final = DefaultPageKind.PHISHING_WARNING
_SIGN_IN: Final = DefaultPageKind.SHARED_SIGN_IN

TITLE_RULES: Final[tuple[_Rule, ...]] = (
    _Rule("apache tomcat", _SERVER, "Apache Tomcat"),
    _Rule("apache2 debian default page: it works", _SERVER, "Apache"),
    _Rule("apache2 ubuntu default page: it works", _SERVER, "Apache"),
    _Rule("default page", _SERVER),
    _Rule("default web site page", _SERVER),
    _Rule("domain default page", _SERVER, "Plesk"),
    _Rule("eclipse glassfish - server running", _SERVER, "GlassFish"),
    _Rule("iis windows server", _SERVER, "Microsoft IIS"),
    _Rule("it works!", _SERVER, "Apache"),
    _Rule("test page", _SERVER),
    _Rule("the install worked successfully! congratulations!", _SERVER, "Django"),
    _Rule("welcome to jboss", _SERVER, "JBoss"),
    _Rule("welcome to nginx!", _SERVER, "nginx"),
    _Rule("welcome to nuxt!", _SERVER, "Nuxt"),
    _Rule("welcome to openresty!", _SERVER, "OpenResty"),
    _Rule("welcome to wildfly", _SERVER, "WildFly"),
    _Rule("index of /", _SERVER),
    _Rule("403 forbidden", _ERROR),
    _Rule("404 not found", _ERROR),
    _Rule("access forbidden", _ERROR),
    _Rule("bad gateway", _ERROR),
    _Rule("error", _ERROR),
    _Rule("forbidden", _ERROR),
    _Rule("not found", _ERROR),
    _Rule("page not found", _ERROR),
    _Rule("service unavailable", _ERROR),
    _Rule("site not found", _ERROR),
    _Rule("the page is temporarily unavailable", _ERROR),
    _Rule("unauthorized", _ERROR),
    _Rule("access denied", _CHECK),
    _Rule("attention required! | cloudflare", _CHECK, "Cloudflare"),
    _Rule("attention required!", _CHECK),
    _Rule("checking your browser", _CHECK),
    _Rule("just a moment...", _CHECK, "Cloudflare"),
    _Rule("lws protection ddos - erreur rencontrée", _CHECK, "LWS"),
    _Rule("one moment, please...", _CHECK),
    _Rule("security check", _CHECK),
    _Rule("suspected phishing | cloudflare", _WARNING, "Cloudflare"),
    _Rule("suspected phishing site | cloudflare", _WARNING, "Cloudflare"),
    _Rule("warning: suspected phishing site ahead!", _WARNING, "Cloudflare"),
    _Rule("account suspended", _SUSPENDED),
    _Rule("this account has been suspended", _SUSPENDED),
    _Rule("this website has been seized", _SUSPENDED),
    _Rule("coming soon", _PLACEHOLDER),
    _Rule("domain has been assigned", _PLACEHOLDER),
    _Rule("domain has been assigned.", _PLACEHOLDER),
    _Rule("reconnect your domain | wix.com", _PLACEHOLDER, "Wix"),
    _Rule("under construction", _PLACEHOLDER),
    _Rule("website coming soon", _PLACEHOLDER),
    _Rule("domain for sale", _PARKED),
    _Rule("parked domain", _PARKED),
    _Rule("this domain is for sale", _PARKED),
    _Rule("cpanel login", _SIGN_IN, "cPanel"),
    _Rule("login - authelia", _SIGN_IN, "Authelia"),
    _Rule("minio console", _SIGN_IN, "MinIO"),
    _Rule("sign in - google accounts", _SIGN_IN, "Google"),
    _Rule("sign in ・ cloudflare access", _SIGN_IN, "Cloudflare Access"),
)

TITLE_PREFIX_RULES: Final[tuple[_Rule, ...]] = (
    _Rule("index of ", _SERVER),
    _Rule("error ", _ERROR),
    _Rule("apache tomcat/", _SERVER, "Apache Tomcat"),
    _Rule("eclipse glassfish", _SERVER, "GlassFish"),
    _Rule("lws protection ddos", _CHECK, "LWS"),
    _Rule("test page for ", _SERVER),
    _Rule("ruby on rails ", _SERVER, "Ruby on Rails"),
    _Rule("suspected phishing", _WARNING),
    _Rule("warning: suspected phishing", _WARNING),
)

TITLE_PHRASE_RULES: Final[tuple[_Rule, ...]] = (
    _Rule("access denied", _CHECK),
    _Rule("available for purchase", _PARKED),
    _Rule("cpanel", _SIGN_IN, "cPanel"),
    _Rule("domain has been assigned", _PLACEHOLDER),
    _Rule("domain welcome page", _PLACEHOLDER),
    _Rule("is for sale", _PARKED),
    _Rule("is registered at namecheap", _PARKED, "Namecheap"),
    _Rule("is te koop", _PARKED),
    _Rule("jest na sprzedaż", _PARKED),
    _Rule("steht zum verkauf", _PARKED),
)

PRODUCT_NAME_MARKS: Final[tuple[tuple[str, str], ...]] = (
    ("sedo.com", "Sedo"),
    ("godaddy", "GoDaddy"),
    ("namecheap", "Namecheap"),
    ("cloudflare", "Cloudflare"),
    ("wix.com", "Wix"),
)

PARKING_SITE_PRODUCT_NAMES: Final[dict[DomainName, str]] = {
    DomainName("afternic.com"): "Afternic",
    DomainName("atom.com"): "Atom",
    DomainName("dan.com"): "Dan.com",
    DomainName("godaddy.com"): "GoDaddy",
    DomainName("hugedomains.com"): "HugeDomains",
    DomainName("sedo.com"): "Sedo",
}

_HTTP_STATUS_TITLE: Final = re.compile(r"[1-5]\d\d\b")
_PROXY_ERROR_TITLE: Final = re.compile(r"\|\s*[1-5]\d\d:")
_PROXY_ERROR_RULE: Final = _Rule("| 5xx:", _ERROR, "Cloudflare")
_HTTP_STATUS_RULE: Final = _Rule("4xx", _ERROR)
_TITLE_RULE_BY_TEXT: Final = {rule.text: rule for rule in TITLE_RULES}


@dataclass(frozen=True, slots=True, kw_only=True)
class DefaultPage:
    """A page that stands in for a site and that unrelated sites serve as is."""

    kind: DefaultPageKind
    product_name: str | None

    @classmethod
    def find(cls, title: str | None, final_domain_name: DomainName | None = None) -> Self | None:
        rule = None if title is None else _find_title_rule(" ".join(title.split()).casefold())
        if rule is not None:
            return cls(kind=rule.kind, product_name=rule.product_name or _find_product_name(title or ""))
        parking_site = None if final_domain_name is None else _find_parking_site(final_domain_name)
        if parking_site is not None:
            return cls(kind=DefaultPageKind.PARKED, product_name=parking_site)
        return None


def _find_title_rule(title_key: str) -> _Rule | None:
    found = _TITLE_RULE_BY_TEXT.get(title_key)
    found = found or next((rule for rule in TITLE_PREFIX_RULES if title_key.startswith(rule.text)), None)
    found = found or next((rule for rule in TITLE_PHRASE_RULES if rule.text in title_key), None)
    if found is None and _PROXY_ERROR_TITLE.search(title_key) is not None:
        found = _PROXY_ERROR_RULE
    if found is None and _HTTP_STATUS_TITLE.match(title_key) is not None:
        found = _HTTP_STATUS_RULE
    return found


def _find_product_name(title: str) -> str | None:
    title_key = title.casefold()
    return next((name for mark, name in PRODUCT_NAME_MARKS if mark in title_key), None)


def _find_parking_site(domain_name: DomainName) -> str | None:
    return next(
        (name for site, name in PARKING_SITE_PRODUCT_NAMES.items() if domain_name.is_within(site)), None
    )
