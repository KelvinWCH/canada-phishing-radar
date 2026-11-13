from phishing_radar.common.models.errors import PhishingRadarError


class UnsupportedSchemaVersionError(PhishingRadarError):
    """A stored Parquet file has an unknown schema version, or columns that don't match it, so it isn't read.

    It usually means a newer build wrote the file. Reads fail instead of guessing at the rows.
    """
