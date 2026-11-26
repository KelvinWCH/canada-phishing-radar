from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.site.source_catalog import (
    OSC_INVESTOR_ALERTS_SOURCE_ID,
    OSC_INVESTOR_WARNINGS_SOURCE_ID,
    RDAP_SOURCE_ID,
    SOURCE_CATALOG,
    URLSCAN_SOURCE_ID,
)


def test_the_catalog_describes_every_source_once() -> None:
    source_ids = [source.source_id for source in SOURCE_CATALOG]

    assert len(source_ids) == len(set(source_ids))
    assert set(source_ids) == {
        *(source.value for source in SightingSource),
        OSC_INVESTOR_WARNINGS_SOURCE_ID,
        OSC_INVESTOR_ALERTS_SOURCE_ID,
        RDAP_SOURCE_ID,
        URLSCAN_SOURCE_ID,
    }


def test_every_source_has_a_name_an_https_home_page_and_a_license() -> None:
    for source in SOURCE_CATALOG:
        assert source.display_name.strip()
        assert source.home_page_url.startswith("https://")
        assert source.license_text.strip()
