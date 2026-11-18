from enum import StrEnum


class PageCodeSign(StrEnum):
    """One thing our sandbox found in a captured page's HTML or the scripts written into it."""

    SENDS_TO_CHAT_APP = "sends_to_chat_app"
    ASKS_FOR_CARD_NUMBER = "asks_for_card_number"
    ASKS_FOR_ONE_TIME_CODE = "asks_for_one_time_code"
    BLOCKS_RIGHT_CLICK = "blocks_right_click"
    HIDES_ITS_CODE = "hides_its_code"
    CHECKS_FOR_AUTOMATION = "checks_for_automation"
    HIDES_FROM_SEARCH_ENGINES = "hides_from_search_engines"
