from enum import StrEnum


class SegmentKind(StrEnum):
    """A way of cutting the test split, to see where the model does worse."""

    LABEL_COUNT = "label_count"
    TOP_LEVEL_DOMAIN_GROUP = "top_level_domain_group"
    FREE_HOSTING = "free_hosting"
    PUNYCODE = "punycode"
    SOURCE = "source"
