from phishing_radar.assessments.models.assessment import Assessment
from phishing_radar.site import contract
from phishing_radar.site.defanged_free_text import defang_free_text


def defang_assessment(assessment: Assessment) -> contract.AssessmentRecord:
    """The assessment's contract record, reasons in order, every detail defanged."""
    return contract.AssessmentRecord(
        outcome=assessment.outcome,
        reasons=[
            contract.AssessmentReasonRecord(
                kind=reason.kind, points_to=reason.points_to, detail=defang_free_text(reason.detail)
            )
            for reason in assessment.reasons
        ],
    )
