import pytest

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.public_site.models.public_bucket_limit import PublicBucketLimit


def test_the_default_limit_stays_under_r2s_free_10_gb() -> None:
    limit = PublicBucketLimit()

    assert limit.max_bytes < 10_000_000_000
    assert limit.max_screenshot_count > 0


def test_limit_refuses_no_room_or_a_negative_count() -> None:
    with pytest.raises(InvalidValueError):
        PublicBucketLimit(max_bytes=0)
    with pytest.raises(InvalidValueError):
        PublicBucketLimit(max_screenshot_count=-1)
