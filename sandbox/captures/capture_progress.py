from dataclasses import dataclass
from datetime import datetime

from captures.capture_id import CandidateId, CaptureId
from captures.capture_result import CaptureResult, CaptureStatus, shorten_error
from captures.redirect_steps import RedirectStep


@dataclass(slots=True, kw_only=True)
class CaptureProgress:
    """Facts filled in step by step while a capture runs."""

    capture_id: CaptureId | None
    candidate_id: CandidateId | None
    requested_url: str | None
    started_at: datetime
    final_url: str | None = None
    title: str | None = None
    has_login_form: bool | None = None
    form_action_domain_names: tuple[str, ...] = ()
    page_code_signs: tuple[str, ...] | None = None
    site_builders: tuple[str, ...] | None = None
    loaded_from_domain_names: tuple[str, ...] = ()
    redirect_steps: tuple[RedirectStep, ...] | None = None
    html_sha256: str | None = None
    screenshot_file: str | None = None

    def to_result(self, *, status: CaptureStatus, error: str | None, finished_at: datetime) -> CaptureResult:
        return CaptureResult(
            capture_id=self.capture_id,
            candidate_id=self.candidate_id,
            status=status,
            error=None if error is None else shorten_error(error),
            requested_url=self.requested_url,
            final_url=self.final_url,
            title=self.title,
            has_login_form=self.has_login_form,
            form_action_domain_names=self.form_action_domain_names,
            page_code_signs=self.page_code_signs,
            site_builders=self.site_builders,
            loaded_from_domain_names=self.loaded_from_domain_names,
            redirect_steps=self.redirect_steps,
            html_sha256=self.html_sha256,
            perceptual_hash=None,
            screenshot_file=self.screenshot_file,
            started_at=self.started_at,
            finished_at=max(finished_at, self.started_at),
        )
