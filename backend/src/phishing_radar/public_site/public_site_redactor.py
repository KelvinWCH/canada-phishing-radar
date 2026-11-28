import json
import re
from typing import Final

from phishing_radar.common.models.job_run import JobState
from phishing_radar.public_site.models.public_screenshot import find_public_screenshot_key
from phishing_radar.site import contract

DOC_REFERENCE_PATTERN: Final = re.compile(r"\s*\(see docs/[\w./-]+\.md\)|[;,]\s*see docs/[\w./-]+\.md")

type JsonValue = str | int | float | bool | list[JsonValue] | dict[str, JsonValue] | None


class PublicSiteRedactor:
    """Leaves out of each contract file what only the LAN site may show."""

    def redact(
        self, model: contract.ContractModel, *, screenshot_keys: frozenset[str] = frozenset()
    ) -> contract.ContractModel:
        if isinstance(model, contract.PipelineHealthFile):
            return redact_pipeline_health(model)
        if isinstance(model, contract.CandidatesFile):
            return publish_screenshots(model, screenshot_keys)
        if isinstance(model, contract.ModelFile):
            return remove_doc_references(model)
        return model


def redact_pipeline_health(health: contract.PipelineHealthFile) -> contract.PipelineHealthFile:
    """``pipeline-health.json`` without the VPN exit, preflight checks, failed jobs' messages or disk use."""
    return health.model_copy(
        update={
            "is_public_copy": True,
            "jobs": [_redact_job(job) for job in health.jobs],
            "vpn": health.vpn.model_copy(
                update={
                    "exit_city": None,
                    "exit_country": None,
                    "preflight": _withhold_checks(health.vpn.preflight),
                }
            ),
            "sandbox": health.sandbox.model_copy(
                update={"preflight": _withhold_checks(health.sandbox.preflight)}
            ),
            "storage": None,
        }
    )


def publish_screenshots(
    candidates_file: contract.CandidatesFile, screenshot_keys: frozenset[str]
) -> contract.CandidatesFile:
    """``candidates.json`` whose pages show their screenshot's public key if it is in ``screenshot_keys``."""
    if not any(
        candidate.page is not None and candidate.page.screenshot is not None
        for candidate in candidates_file.candidates
    ):
        return candidates_file
    return candidates_file.model_copy(
        update={
            "candidates": [
                _publish_screenshot(candidate, screenshot_keys) for candidate in candidates_file.candidates
            ]
        }
    )


def _publish_screenshot(
    candidate: contract.CandidateRecord, screenshot_keys: frozenset[str]
) -> contract.CandidateRecord:
    page = candidate.page
    if page is None or page.screenshot is None:
        return candidate
    public_key = find_public_screenshot_key(page.screenshot)
    screenshot = public_key if public_key is not None and public_key in screenshot_keys else None
    return candidate.model_copy(update={"page": page.model_copy(update={"screenshot": screenshot})})


def remove_doc_references(model_file: contract.ModelFile) -> contract.ModelFile:
    """``model.json`` without "(see docs/SOURCES.md)" and the like: those docs are not public."""
    raw: JsonValue = json.loads(model_file.model_dump_json())
    cleaned = _without_doc_references(raw)
    if cleaned == raw:
        return model_file
    return contract.ModelFile.model_validate_json(json.dumps(cleaned))


def _without_doc_references(value: JsonValue) -> JsonValue:
    if isinstance(value, str):
        return DOC_REFERENCE_PATTERN.sub("", value)
    if isinstance(value, list):
        return [_without_doc_references(item) for item in value]
    if isinstance(value, dict):
        return {key: _without_doc_references(item) for key, item in value.items()}
    return value


def _redact_job(job: contract.JobStatus) -> contract.JobStatus:
    if job.state is JobState.OK:
        return job
    return job.model_copy(update={"message": None})


def _withhold_checks(preflight: contract.PreflightResult) -> contract.PreflightResult:
    return preflight.model_copy(update={"checks": []})
