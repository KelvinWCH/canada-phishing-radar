from datetime import UTC, datetime
from typing import Final

from phishing_radar.common.models.job_run import JobState
from phishing_radar.public_site.public_site_redactor import PublicSiteRedactor
from phishing_radar.site import contract
from tests.examples.demo_dataset import build_demo

CHECKED_AT: Final = datetime(2026, 12, 9, 5, 0, tzinfo=UTC)


def _health() -> contract.PipelineHealthFile:
    preflight = contract.PreflightResult(
        passed=True,
        checked_at=CHECKED_AT,
        checks=[contract.PreflightCheck(name="Tunnel up", passed=True, detail="wg0 is up")],
    )
    return contract.PipelineHealthFile(
        generated_at=CHECKED_AT,
        jobs=[
            contract.JobStatus(
                name="collect-feeds",
                state=JobState.OK,
                last_started_at=CHECKED_AT,
                last_finished_at=CHECKED_AT,
                duration_seconds=1.0,
                items=3,
                message="3 of 3 due feeds fetched",
            ),
            contract.JobStatus(
                name="enrich-candidates",
                state=JobState.FAILED,
                last_started_at=CHECKED_AT,
                last_finished_at=CHECKED_AT,
                duration_seconds=1.0,
                items=None,
                message="OSError: /data/cache/http is read-only",
            ),
        ],
        vpn=contract.VpnStatus(
            status="up",
            exit_city="Exampleton",
            exit_country="Canada",
            checked_at=CHECKED_AT,
            preflight=preflight,
        ),
        sandbox=contract.SandboxStatus(enabled=True, reason=None, captures_24h=12, preflight=preflight),
        certificate_stream=contract.CertificateStreamStatus(
            connected=True,
            certificates_per_minute=9_000.0,
            bandwidth_mbps=3.0,
            last_certificate_at=CHECKED_AT,
        ),
        storage=contract.StorageStatus(data_bytes=100, disk_free_bytes=200),
        device=contract.DeviceStatus(name="Example board", memory_total_bytes=800, memory_used_bytes=500),
    )


def _redactor() -> PublicSiteRedactor:
    return PublicSiteRedactor()


def _demo_candidates() -> contract.CandidatesFile:
    candidates_file = build_demo().model_by_file_name["candidates.json"]
    assert isinstance(candidates_file, contract.CandidatesFile)
    return candidates_file


def _screenshots(candidates_file: contract.CandidatesFile) -> list[str | None]:
    return [None if c.page is None else c.page.screenshot for c in candidates_file.candidates]


def test_redact_marks_pipeline_health_as_the_public_copy_and_drops_storage() -> None:
    health = _redactor().redact(_health())

    assert isinstance(health, contract.PipelineHealthFile)
    assert health.is_public_copy
    assert health.storage is None


def test_redact_keeps_the_machines_name_and_memory() -> None:
    health = _redactor().redact(_health())

    assert isinstance(health, contract.PipelineHealthFile)
    assert health.device == _health().device


def test_redact_drops_the_vpn_exit_and_every_preflight_check_but_keeps_the_verdicts() -> None:
    health = _redactor().redact(_health())

    assert isinstance(health, contract.PipelineHealthFile)
    assert (health.vpn.status, health.vpn.exit_city, health.vpn.exit_country) == ("up", None, None)
    for preflight in (health.vpn.preflight, health.sandbox.preflight):
        assert preflight.checks == []
        assert preflight.passed
        assert preflight.checked_at == CHECKED_AT


def test_redact_drops_failed_jobs_messages_and_keeps_good_ones() -> None:
    health = _redactor().redact(_health())

    assert isinstance(health, contract.PipelineHealthFile)
    assert [job.message for job in health.jobs] == ["3 of 3 due feeds fetched", None]
    assert [job.state for job in health.jobs] == [JobState.OK, JobState.FAILED]


def test_redact_keeps_the_stream_and_sandbox_counts() -> None:
    original = _health()

    health = _redactor().redact(original)

    assert isinstance(health, contract.PipelineHealthFile)
    assert health.certificate_stream == original.certificate_stream
    assert health.sandbox.captures_24h == original.sandbox.captures_24h


def test_redacted_pipeline_health_still_matches_the_contract() -> None:
    health = _redactor().redact(_health())

    contract.PipelineHealthFile.model_validate_json(health.model_dump_json())


def test_redact_without_screenshot_keys_clears_every_candidate_screenshot() -> None:
    candidates_file = _demo_candidates()

    redacted = _redactor().redact(candidates_file)

    assert isinstance(redacted, contract.CandidatesFile)
    assert any(_screenshots(candidates_file))
    assert not any(_screenshots(redacted))
    assert [c.page is None for c in redacted.candidates] == [
        c.page is None for c in candidates_file.candidates
    ]


def test_redact_shows_the_webp_key_of_each_screenshot_the_public_copy_carries() -> None:
    candidates_file = _demo_candidates()
    site_paths = [path for path in _screenshots(candidates_file) if path is not None]
    kept_path, *pruned_paths = site_paths
    kept_key = kept_path.removesuffix(".png") + ".webp"

    redacted = _redactor().redact(candidates_file, screenshot_keys=frozenset({kept_key}))

    assert isinstance(redacted, contract.CandidatesFile)
    assert pruned_paths
    assert [path for path in _screenshots(redacted) if path is not None] == [kept_key]
    kept_index = _screenshots(candidates_file).index(kept_path)
    original_page = candidates_file.candidates[kept_index].page
    redacted_page = redacted.candidates[kept_index].page
    assert original_page is not None
    assert redacted_page is not None
    assert redacted_page.model_copy(update={"screenshot": kept_path}) == original_page


def test_redact_leaves_candidates_without_screenshots_as_they_are() -> None:
    candidates_file = _demo_candidates()
    without_screenshots = _redactor().redact(candidates_file)

    assert _redactor().redact(without_screenshots, screenshot_keys=frozenset({"x"})) is without_screenshots


def test_redact_leaves_model_files_without_doc_references_alone() -> None:
    model_file = build_demo().model_by_file_name["model.json"]

    assert _redactor().redact(model_file) is model_file


def test_redact_drops_pointers_to_docs_the_public_repo_lacks_from_model_files() -> None:
    model_file = build_demo().model_by_file_name["model.json"]
    assert isinstance(model_file, contract.ModelFile)
    first_source = model_file.data_sources[0]
    with_references = model_file.model_copy(
        update={
            "description": "Fine-tuned on reviewed names.",
            "data_sources": [
                first_source.model_copy(update={"license": "Each feed's own terms"}),
                *model_file.data_sources[1:],
            ],
        }
    )

    redacted = _redactor().redact(with_references)

    assert isinstance(redacted, contract.ModelFile)
    assert redacted.description == "Fine-tuned on reviewed names."
    assert redacted.data_sources[0].license == "Each feed's own terms"
    assert redacted.data_sources[1:] == model_file.data_sources[1:]
    assert "docs/" not in redacted.model_dump_json()
