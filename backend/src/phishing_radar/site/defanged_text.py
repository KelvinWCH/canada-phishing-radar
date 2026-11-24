from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.url import Url
from phishing_radar.site.defanged_free_text import bracket_dots, defang_free_text


def defang_domain_name(domain_name: DomainName) -> str:
    """The readable (Unicode) form with every dot bracketed: ``login[.]examp1ebank[.]test``."""
    return bracket_dots(domain_name.unicode_form)


def defang_url(url: Url) -> str:
    """The URL with ``hxxp`` and bracketed dots: ``hxxps://login[.]examp1ebank[.]test/verify``."""
    return defang_free_text(url.defanged())


def defang_ip_text(ip_text: str) -> str:
    """An IP address with bracketed dots (``192[.]0[.]2[.]7``); IPv6 colons are left alone."""
    return bracket_dots(ip_text)
