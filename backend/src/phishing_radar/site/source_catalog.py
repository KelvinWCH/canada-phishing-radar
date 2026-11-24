from dataclasses import dataclass
from typing import Final

from phishing_radar.candidates.models.sighting import SightingSource

OSC_INVESTOR_WARNINGS_SOURCE_ID: Final = "osc_investor_warnings"
OSC_INVESTOR_ALERTS_SOURCE_ID: Final = "osc_investor_alerts"
RDAP_SOURCE_ID: Final = "rdap"
URLSCAN_SOURCE_ID: Final = "urlscan"


@dataclass(frozen=True, slots=True, kw_only=True)
class SourceDescription:
    """What the site says about one external source: its id, name, home page and license."""

    source_id: str
    display_name: str
    home_page_url: str
    license_text: str


SOURCE_CATALOG: Final = (
    SourceDescription(
        source_id=SightingSource.CERTIFICATE_STREAM.value,
        display_name="Certificate Transparency",
        home_page_url="https://certificate.transparency.dev/",
        license_text="Public logs",
    ),
    SourceDescription(
        source_id=SightingSource.PHISHUNT.value,
        display_name="Phishunt",
        home_page_url="https://phishunt.io/",
        license_text="CC0",
    ),
    SourceDescription(
        source_id=SightingSource.OPENPHISH.value,
        display_name="OpenPhish community feed",
        home_page_url="https://openphish.com/",
        license_text="Free community feed (OpenPhish terms)",
    ),
    SourceDescription(
        source_id=SightingSource.PHISHTANK.value,
        display_name="PhishTank",
        home_page_url="https://phishtank.org/",
        license_text="Free with attribution",
    ),
    SourceDescription(
        source_id=SightingSource.PHISHING_DATABASE.value,
        display_name="Phishing.Database",
        home_page_url="https://github.com/Phishing-Database/Phishing.Database",
        license_text="MIT",
    ),
    SourceDescription(
        source_id=SightingSource.CRT_SH.value,
        display_name="crt.sh",
        home_page_url="https://crt.sh/",
        license_text="Public",
    ),
    SourceDescription(
        source_id=SightingSource.CERTIFICATE_BACKFILL.value,
        display_name="Certificate Transparency, sampled backfill",
        home_page_url="https://certificate.transparency.dev/",
        license_text="Public logs",
    ),
    SourceDescription(
        source_id=OSC_INVESTOR_WARNINGS_SOURCE_ID,
        display_name="OSC investor warnings",
        home_page_url="https://www.osc.ca/",
        license_text="Public RSS",
    ),
    SourceDescription(
        source_id=OSC_INVESTOR_ALERTS_SOURCE_ID,
        display_name="OSC investor alerts",
        home_page_url="https://www.osc.ca/",
        license_text="Public RSS",
    ),
    SourceDescription(
        source_id=RDAP_SOURCE_ID,
        display_name="RDAP (IANA bootstrap)",
        home_page_url="https://rdap.org/",
        license_text="Public",
    ),
    SourceDescription(
        source_id=URLSCAN_SOURCE_ID,
        display_name="urlscan.io search",
        home_page_url="https://urlscan.io/",
        license_text="Personal use, no republishing",
    ),
)
