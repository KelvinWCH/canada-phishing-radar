from datetime import UTC, datetime

from phishing_radar.regulators.models.regulator_warning import RegulatorWarning


def time_of_regulator_warning(warning: RegulatorWarning) -> datetime:
    """Midnight UTC on the day the warning was published."""
    published_on = warning.published_on
    return datetime(published_on.year, published_on.month, published_on.day, tzinfo=UTC)
