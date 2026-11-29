from phishing_radar.common.jobs.failure_description import describe_failure
from phishing_radar.common.models.errors import SourceUnavailableError
from phishing_radar.common.models.job_run import MAX_MESSAGE_LENGTH


def test_describe_failure_defangs_web_addresses_and_domain_names() -> None:
    error = SourceUnavailableError("GET https://login.examplebank.test/a.php failed")

    message = describe_failure(error)

    assert message == "SourceUnavailableError: GET hxxps://login[.]examplebank[.]test/a[.]php failed"


def test_describe_failure_fits_the_message_limit() -> None:
    message = describe_failure(ValueError("x" * 1000))

    assert len(message) == MAX_MESSAGE_LENGTH
