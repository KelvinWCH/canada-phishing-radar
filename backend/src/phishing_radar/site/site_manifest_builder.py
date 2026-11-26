import logging
from collections.abc import Iterable, Sequence
from datetime import datetime
from typing import Final

from phishing_radar.common.models.job_run import SourceFetch, SourceState
from phishing_radar.site import contract
from phishing_radar.site.source_catalog import SOURCE_CATALOG, SourceDescription

_LOGGER: Final = logging.getLogger(__name__)


class SiteManifestBuilder:
    """Describes one publish of real pipeline data (``dataset_kind`` is ``live``)."""

    def __init__(self, pipeline_version: str) -> None:
        self._pipeline_version = pipeline_version

    def build(
        self,
        *,
        generated_at: datetime,
        model_version: str,
        file_names: Sequence[str],
        source_fetches: Iterable[SourceFetch],
    ) -> contract.SiteManifest:
        return contract.SiteManifest(
            schema_version=contract.SCHEMA_VERSION,
            dataset_kind="live",
            generated_at=generated_at,
            pipeline_version=self._pipeline_version,
            model_version=model_version,
            files=list(file_names),
            sources=build_source_statuses(source_fetches),
        )


def build_source_statuses(source_fetches: Iterable[SourceFetch]) -> list[contract.SourceStatus]:
    """Every catalog source with its latest fetch, in catalog order; a source never fetched shows ``never``.

    Fetches of sources the catalog doesn't know are logged and left out, because the site needs a name,
    home page and license for every source it lists.
    """
    latest_fetch_by_source_id: dict[str, SourceFetch] = {}
    for fetch in source_fetches:
        current = latest_fetch_by_source_id.get(fetch.source_id)
        if current is None or _fetch_order(fetch) > _fetch_order(current):
            latest_fetch_by_source_id[fetch.source_id] = fetch
    known_source_ids = {description.source_id for description in SOURCE_CATALOG}
    for unknown_source_id in sorted(set(latest_fetch_by_source_id) - known_source_ids):
        _LOGGER.warning(
            "Left source %r out of the manifest: it isn't in the source catalog", unknown_source_id
        )
    return [
        _source_status(description, latest_fetch_by_source_id.get(description.source_id))
        for description in SOURCE_CATALOG
    ]


def _fetch_order(fetch: SourceFetch) -> tuple[datetime, int]:
    return fetch.fetched_at, fetch.item_count


def _source_status(description: SourceDescription, fetch: SourceFetch | None) -> contract.SourceStatus:
    return contract.SourceStatus(
        id=description.source_id,
        name=description.display_name,
        url=description.home_page_url,
        license=description.license_text,
        last_fetched_at=None if fetch is None else fetch.fetched_at,
        last_status=SourceState.NEVER if fetch is None else fetch.state,
        item_count=0 if fetch is None else fetch.item_count,
    )
