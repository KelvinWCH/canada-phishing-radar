from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Final, override

from phishing_radar.brand_matching.interfaces.screenshot_brand_matcher import ScreenshotBrandMatcher
from phishing_radar.brand_matching.models.visual_brand_check import VisualBrandCheck
from phishing_radar.captures.interfaces.capture_queue import CaptureQueue
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.interfaces.job import Job
from phishing_radar.common.models.job_run import JobOutcome
from phishing_radar.evidence.models.evidence import CaptureId, PageRecord
from phishing_radar.storage.interfaces.record_store import RecordStore

MATCH_SCREENSHOTS_JOB_NAME: Final = "match-screenshots"
MAX_CHECKS_PER_RUN: Final = 40
MAX_MAPS_PER_RUN: Final = 3
MIN_MAPPED_SIMILARITY: Final = 0.70


@dataclass(frozen=True, slots=True, kw_only=True)
class ScreenshotMatchingStores:
    """The stores the matching job reads and writes: sandbox pages in, visual brand checks out."""

    pages: RecordStore[PageRecord]
    checks: RecordStore[VisualBrandCheck]


class MatchScreenshotsJob(Job):
    """Gives every sandbox screenshot a ``VisualBrandCheck`` from the current matcher; maps the close ones."""

    def __init__(
        self,
        *,
        stores: ScreenshotMatchingStores,
        capture_queue: CaptureQueue,
        matcher: ScreenshotBrandMatcher,
        clock: Clock,
    ) -> None:
        self._stores = stores
        self._capture_queue = capture_queue
        self._matcher = matcher
        self._clock = clock

    @property
    @override
    def name(self) -> str:
        return MATCH_SCREENSHOTS_JOB_NAME

    @override
    def run(self, *, last_success_at: datetime | None) -> JobOutcome:
        version = self._matcher.version
        if version is None:
            return JobOutcome(item_count=0, message="brand matching is off: no CLIP model is installed")
        check_by_capture_id = _find_newest_checks(self._stores.checks.find_all(), version)
        waiting_pages = _find_unchecked_pages(self._stores.pages.find_all(), set(check_by_capture_id))
        new_checks, unreadable_count = self._check_pages(waiting_pages, version)
        check_by_capture_id.update((check.capture_id, check) for check in new_checks)
        mapped_checks = self._map_closest(check_by_capture_id.values())
        mapped_capture_ids = {check.capture_id for check in mapped_checks}
        self._stores.checks.save(
            [check for check in new_checks if check.capture_id not in mapped_capture_ids] + mapped_checks
        )
        matched_count = sum(1 for check in new_checks if check.visual_brand_match is not None)
        later_count = len(waiting_pages) - len(new_checks) - unreadable_count
        return JobOutcome(
            item_count=len(new_checks),
            message=(
                f"{len(new_checks)} screenshots checked, {matched_count} look like a brand, "
                f"{len(mapped_checks)} mapped; {unreadable_count} unreadable, {later_count} left for later"
            ),
        )

    def _check_pages(self, pages: list[PageRecord], version: str) -> tuple[list[VisualBrandCheck], int]:
        screenshot_by_capture_id, unreadable_count = self._read_screenshots(pages)
        page_by_capture_id = {page.capture_id: page for page in pages if page.capture_id is not None}
        closenesses = (
            self._matcher.compare_screenshots(list(screenshot_by_capture_id.values()))
            if screenshot_by_capture_id
            else []
        )
        checked_at = self._clock.now()
        checks = [
            VisualBrandCheck(
                capture_id=capture_id,
                candidate_id=page_by_capture_id[capture_id].candidate_id,
                checked_at=checked_at,
                matcher_version=version,
                closeness=closeness,
            )
            for capture_id, closeness in zip(screenshot_by_capture_id, closenesses, strict=True)
        ]
        return checks, unreadable_count

    def _map_closest(self, checks: Iterable[VisualBrandCheck]) -> list[VisualBrandCheck]:
        waiting = sorted(
            (
                check
                for check in checks
                if check.resemblance_map is None
                and check.closeness.closest.similarity_ratio >= MIN_MAPPED_SIMILARITY
            ),
            key=lambda check: (check.visual_brand_match is None, -check.closeness.closest.similarity_ratio),
        )
        mapped: list[VisualBrandCheck] = []
        for check in waiting:
            if len(mapped) >= MAX_MAPS_PER_RUN:
                break
            screenshot = self._capture_queue.read_screenshot(check.capture_id)
            if screenshot is None:
                continue
            resemblance_map = self._matcher.map_resemblance(screenshot, check.closeness)
            mapped.append(replace(check, checked_at=self._clock.now(), resemblance_map=resemblance_map))
        return mapped

    def _read_screenshots(self, pages: list[PageRecord]) -> tuple[dict[CaptureId, bytes], int]:
        screenshot_by_capture_id: dict[CaptureId, bytes] = {}
        unreadable_count = 0
        for page in pages:
            if len(screenshot_by_capture_id) >= MAX_CHECKS_PER_RUN:
                break
            if page.capture_id is None:
                continue
            screenshot = self._capture_queue.read_screenshot(page.capture_id)
            if screenshot is None:
                unreadable_count += 1
            else:
                screenshot_by_capture_id[page.capture_id] = screenshot
        return screenshot_by_capture_id, unreadable_count


def _find_newest_checks(
    checks: Iterable[VisualBrandCheck], version: str
) -> dict[CaptureId, VisualBrandCheck]:
    check_by_capture_id: dict[CaptureId, VisualBrandCheck] = {}
    for check in checks:
        if check.matcher_version != version:
            continue
        known = check_by_capture_id.get(check.capture_id)
        if known is None or check.checked_at >= known.checked_at:
            check_by_capture_id[check.capture_id] = check
    return check_by_capture_id


def _find_unchecked_pages(pages: list[PageRecord], checked_capture_ids: set[CaptureId]) -> list[PageRecord]:
    page_by_capture_id: dict[CaptureId, PageRecord] = {}
    for page in pages:
        if page.capture_id is not None and page.capture_id not in checked_capture_ids:
            page_by_capture_id[page.capture_id] = page
    return sorted(page_by_capture_id.values(), key=lambda page: page.captured_at, reverse=True)
