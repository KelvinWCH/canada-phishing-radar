import io
import json
from functools import cache
from ipaddress import IPv4Address
from pathlib import Path
from typing import Final

import pytest
from PIL import Image

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.public_site.folder_public_site_files import (
    DATA_CACHE_CONTROL,
    LIVE_ACTIVITY_CACHE_CONTROL,
    SCREENSHOT_CACHE_CONTROL,
    FolderPublicSiteFiles,
)
from phishing_radar.public_site.models.public_screenshot import find_site_screenshot_path
from phishing_radar.public_site.models.public_screenshot_policy import PublicScreenshotPolicy
from phishing_radar.public_site.models.public_site_file_set import PublicSiteFileSet
from phishing_radar.public_site.private_detail_scanner import PrivateDetailScanner
from phishing_radar.public_site.public_site_redactor import PublicSiteRedactor
from phishing_radar.public_site.webp_screenshot_encoder import WebpScreenshotEncoder
from phishing_radar.site import contract
from phishing_radar.site.demo_site_data import DemoSiteData
from phishing_radar.site.site_file_writer import SiteFileWriter
from tests.examples.demo_dataset import build_demo

LAN_ADDRESS: Final = IPv4Address("10.99.0.5")
NO_SCREENSHOTS: Final[frozenset[str]] = frozenset()


@cache
def _demo() -> DemoSiteData:
    return build_demo()


def _publish_demo(tmp_path: Path) -> tuple[Path, Path]:
    site_data_folder = tmp_path / "site-data"
    live_activity_folder = tmp_path / "site-live"
    demo = _demo()
    SiteFileWriter(site_data_folder).write(demo.model_by_file_name, demo.png_bytes_by_file_name)
    live_activity_folder.mkdir()
    (site_data_folder / "live.json").rename(live_activity_folder / "live.json")
    return site_data_folder, live_activity_folder


def _files(
    tmp_path: Path,
    *,
    screenshot_policy: PublicScreenshotPolicy = PublicScreenshotPolicy.NONE,
    secret_values: tuple[str, ...] = (),
) -> FolderPublicSiteFiles:
    site_data_folder, live_activity_folder = _publish_demo(tmp_path)
    return FolderPublicSiteFiles(
        site_data_folder=site_data_folder,
        live_activity_folder=live_activity_folder,
        redactor=PublicSiteRedactor(),
        scanner=PrivateDetailScanner(private_addresses=[LAN_ADDRESS], secret_values=secret_values),
        screenshot_policy=screenshot_policy,
        screenshot_encoder=WebpScreenshotEncoder(),
    )


def _candidates_file(file_set: PublicSiteFileSet) -> contract.CandidatesFile:
    candidates_file = next(
        data_file for data_file in file_set.data_files if data_file.key == "candidates.json"
    )
    return contract.CandidatesFile.model_validate_json(candidates_file.body)


def _shown_screenshots(file_set: PublicSiteFileSet) -> set[str]:
    return {
        candidate.page.screenshot
        for candidate in _candidates_file(file_set).candidates
        if candidate.page is not None and candidate.page.screenshot is not None
    }


def test_read_site_files_gives_every_listed_file_but_live_activity(tmp_path: Path) -> None:
    file_set = _files(tmp_path).read_site_files(screenshot_keys=NO_SCREENSHOTS)

    assert file_set is not None
    manifest = json.loads(file_set.manifest.body)
    expected_keys = [name for name in manifest["files"] if name != "live.json"]
    assert [data_file.key for data_file in file_set.data_files] == expected_keys
    assert {data_file.cache_control for data_file in file_set.data_files} == {DATA_CACHE_CONTROL}
    assert file_set.manifest.content_type == "application/json; charset=utf-8"


def test_read_site_files_redacts_pipeline_health(tmp_path: Path) -> None:
    file_set = _files(tmp_path).read_site_files(screenshot_keys=NO_SCREENSHOTS)

    assert file_set is not None
    health_file = next(
        data_file for data_file in file_set.data_files if data_file.key == "pipeline-health.json"
    )
    health = contract.PipelineHealthFile.model_validate_json(health_file.body)
    assert health.is_public_copy
    assert health.storage is None
    assert health.vpn.exit_city is None
    assert health.vpn.preflight.checks == []
    assert b"Montreal" not in health_file.body


def test_read_site_files_keeps_unredacted_files_byte_for_byte(tmp_path: Path) -> None:
    files = _files(tmp_path)

    file_set = files.read_site_files(screenshot_keys=NO_SCREENSHOTS)

    assert file_set is not None
    model_file = next(data_file for data_file in file_set.data_files if data_file.key == "model.json")
    assert model_file.body == (tmp_path / "site-data" / "model.json").read_bytes()


def test_find_screenshots_without_public_screenshots_gives_none(tmp_path: Path) -> None:
    assert _files(tmp_path, screenshot_policy=PublicScreenshotPolicy.NONE).find_screenshots() == []


def test_find_screenshots_gives_the_webp_key_and_capture_time_of_each_shown_screenshot(
    tmp_path: Path,
) -> None:
    files = _files(tmp_path, screenshot_policy=PublicScreenshotPolicy.WEBP)
    candidates_file = _demo().model_by_file_name["candidates.json"]
    assert isinstance(candidates_file, contract.CandidatesFile)
    captured_at_by_path = {
        candidate.page.screenshot: candidate.page.captured_at
        for candidate in candidates_file.candidates
        if candidate.page is not None and candidate.page.screenshot is not None
    }

    screenshots = files.find_screenshots()

    assert screenshots
    assert {
        find_site_screenshot_path(screenshot.key): screenshot.captured_at for screenshot in screenshots
    } == captured_at_by_path
    assert all(screenshot.key.endswith(".webp") for screenshot in screenshots)


def test_find_screenshots_leaves_out_an_empty_screenshot(tmp_path: Path) -> None:
    files = _files(tmp_path, screenshot_policy=PublicScreenshotPolicy.WEBP)
    emptied, *others = files.find_screenshots()
    site_path = find_site_screenshot_path(emptied.key)
    assert site_path is not None
    (tmp_path / "site-data" / site_path).write_bytes(b"")

    assert files.find_screenshots() == others


def test_find_screenshots_before_the_first_publish_gives_none(tmp_path: Path) -> None:
    files = _files(tmp_path, screenshot_policy=PublicScreenshotPolicy.WEBP)
    (tmp_path / "site-data" / "manifest.json").unlink()

    assert files.find_screenshots() == []


def test_read_site_files_without_screenshot_keys_shows_none(tmp_path: Path) -> None:
    files = _files(tmp_path, screenshot_policy=PublicScreenshotPolicy.WEBP)

    file_set = files.read_site_files(screenshot_keys=NO_SCREENSHOTS)

    assert file_set is not None
    assert file_set.screenshot_keys == frozenset()
    assert _shown_screenshots(file_set) == set()


def test_read_site_files_shows_only_the_screenshots_it_is_given(tmp_path: Path) -> None:
    files = _files(tmp_path, screenshot_policy=PublicScreenshotPolicy.WEBP)
    kept, *pruned = files.find_screenshots()

    file_set = files.read_site_files(screenshot_keys=frozenset({kept.key}))

    assert pruned
    assert file_set is not None
    assert file_set.screenshot_keys == frozenset({kept.key})
    assert _shown_screenshots(file_set) == {kept.key}


def test_read_site_files_without_public_screenshots_shows_none_even_when_given_keys(tmp_path: Path) -> None:
    files = _files(tmp_path, screenshot_policy=PublicScreenshotPolicy.NONE)
    keys = frozenset(
        screenshot.key
        for screenshot in _files(
            tmp_path / "webp", screenshot_policy=PublicScreenshotPolicy.WEBP
        ).find_screenshots()
    )

    file_set = files.read_site_files(screenshot_keys=keys)

    assert keys
    assert file_set is not None
    assert file_set.screenshot_keys == frozenset()
    assert _shown_screenshots(file_set) == set()


def test_read_screenshot_gives_the_webp_of_the_lan_png(tmp_path: Path) -> None:
    files = _files(tmp_path, screenshot_policy=PublicScreenshotPolicy.WEBP)
    screenshot = files.find_screenshots()[0]
    site_path = find_site_screenshot_path(screenshot.key)
    assert site_path is not None
    png_bytes = (tmp_path / "site-data" / site_path).read_bytes()

    public_file = files.read_screenshot(screenshot.key)

    assert public_file.key == screenshot.key
    assert public_file.content_type == "image/webp"
    assert public_file.cache_control == SCREENSHOT_CACHE_CONTROL
    assert public_file.body[:4] == b"RIFF"
    assert public_file.body[8:12] == b"WEBP"
    with Image.open(io.BytesIO(public_file.body)) as webp, Image.open(io.BytesIO(png_bytes)) as png:
        assert webp.size == png.size


def test_read_screenshot_refuses_one_that_is_gone(tmp_path: Path) -> None:
    files = _files(tmp_path, screenshot_policy=PublicScreenshotPolicy.WEBP)
    screenshot = files.find_screenshots()[0]
    site_path = find_site_screenshot_path(screenshot.key)
    assert site_path is not None
    (tmp_path / "site-data" / site_path).unlink()

    with pytest.raises(InvalidValueError, match="no longer"):
        files.read_screenshot(screenshot.key)


def test_read_screenshot_refuses_one_that_is_not_a_png(tmp_path: Path) -> None:
    files = _files(tmp_path, screenshot_policy=PublicScreenshotPolicy.WEBP)
    screenshot = files.find_screenshots()[0]
    site_path = find_site_screenshot_path(screenshot.key)
    assert site_path is not None
    (tmp_path / "site-data" / site_path).write_bytes(b"GIF89a")

    with pytest.raises(InvalidValueError, match="not a PNG"):
        files.read_screenshot(screenshot.key)


def test_read_screenshot_without_public_screenshots_refuses_every_key(tmp_path: Path) -> None:
    files = _files(tmp_path, screenshot_policy=PublicScreenshotPolicy.NONE)

    with pytest.raises(InvalidValueError):
        files.read_screenshot("screenshots/0000000000000001.webp")


def test_read_site_files_refuses_a_file_that_breaks_the_contract(tmp_path: Path) -> None:
    files = _files(tmp_path)
    (tmp_path / "site-data" / "overview.json").write_text('{"generated_at": 1}', encoding="utf-8")

    with pytest.raises(InvalidValueError, match=r"overview\.json doesn't match the contract"):
        files.read_site_files(screenshot_keys=NO_SCREENSHOTS)


def test_read_site_files_refuses_a_listed_file_that_is_missing(tmp_path: Path) -> None:
    files = _files(tmp_path)
    (tmp_path / "site-data" / "graph.json").unlink()

    with pytest.raises(InvalidValueError, match=r"graph\.json"):
        files.read_site_files(screenshot_keys=NO_SCREENSHOTS)


def test_read_site_files_refuses_a_file_holding_a_private_detail(tmp_path: Path) -> None:
    files = _files(tmp_path)
    brands_path = tmp_path / "site-data" / "brands.json"
    brands = json.loads(brands_path.read_text(encoding="utf-8"))
    brands["brands"][0]["display_name"] = "Seen from 10.99.0.77"
    brands_path.write_text(json.dumps(brands), encoding="utf-8")

    with pytest.raises(InvalidValueError, match="home-network") as caught:
        files.read_site_files(screenshot_keys=NO_SCREENSHOTS)

    assert "10.99.0.77" not in str(caught.value)


def test_read_site_files_before_the_first_publish_gives_none(tmp_path: Path) -> None:
    files = _files(tmp_path)
    (tmp_path / "site-data" / "manifest.json").unlink()

    assert files.read_site_files(screenshot_keys=NO_SCREENSHOTS) is None
    assert files.find_publish_fingerprint() is None


def test_find_publish_fingerprint_changes_with_the_manifest(tmp_path: Path) -> None:
    files = _files(tmp_path)
    before = files.find_publish_fingerprint()
    manifest_path = tmp_path / "site-data" / "manifest.json"
    manifest_path.write_bytes(manifest_path.read_bytes() + b" ")

    assert before is not None
    assert files.find_publish_fingerprint() not in {None, before}


def test_read_live_activity_file_gives_the_watchers_file(tmp_path: Path) -> None:
    files = _files(tmp_path)

    live_activity_file = files.read_live_activity_file()

    assert live_activity_file is not None
    assert live_activity_file.key == "live.json"
    assert live_activity_file.cache_control == LIVE_ACTIVITY_CACHE_CONTROL
    contract.LiveActivityFile.model_validate_json(live_activity_file.body)


def test_read_live_activity_file_without_one_gives_none(tmp_path: Path) -> None:
    files = _files(tmp_path)
    (tmp_path / "site-live" / "live.json").unlink()

    assert files.read_live_activity_file() is None


@pytest.mark.parametrize(
    "key", ["screenshots/../manifest.json", "screenshots/0000000000000001.png", "manifest.json"]
)
def test_read_screenshot_refuses_a_key_outside_the_public_screenshots(tmp_path: Path, key: str) -> None:
    files = _files(tmp_path, screenshot_policy=PublicScreenshotPolicy.WEBP)

    with pytest.raises(InvalidValueError):
        files.read_screenshot(key)


def test_read_site_files_allows_a_hosting_address_in_a_private_range(tmp_path: Path) -> None:
    files = _files(tmp_path)
    campaigns_path = tmp_path / "site-data" / "campaigns.json"
    original = campaigns_path.read_bytes()
    campaigns_path.write_bytes(original.replace(b"192[.]0[.]2[.]", b"10[.]99[.]0[.]"))

    assert b"192[.]0[.]2[.]" in original
    assert files.read_site_files(screenshot_keys=NO_SCREENSHOTS) is not None


def test_read_site_files_refuses_the_vpn_name_even_in_candidate_facts(tmp_path: Path) -> None:
    files = _files(tmp_path)
    candidates_path = tmp_path / "site-data" / "candidates.json"
    candidates = json.loads(candidates_path.read_text(encoding="utf-8"))
    candidates["candidates"][0]["matched_text"] = "mullvad"
    candidates_path.write_text(json.dumps(candidates), encoding="utf-8")

    with pytest.raises(InvalidValueError, match="VPN"):
        files.read_site_files(screenshot_keys=NO_SCREENSHOTS)
