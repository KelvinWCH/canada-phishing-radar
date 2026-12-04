import time
from pathlib import Path
from typing import Final

import pytest
from hypothesis import given
from hypothesis import strategies as st

from captures.capture_errors import InvalidValueError
from captures.page_code import MAX_FIELD_ATTRIBUTE_CHARACTERS, PageCode
from captures.page_code_sign import PageCodeSign
from captures.page_forms import MAX_HTML_CHARACTERS
from captures.site_builder import SiteBuilder

FIXTURE_FOLDER: Final = Path(__file__).resolve().parent.parent / "fixtures"
MAX_HOSTILE_SCAN_SECONDS: Final = 10.0
HOSTILE_LENGTH: Final = 1_000_000


def _signs(html: str) -> tuple[PageCodeSign, ...]:
    return PageCode.scan(html).signs


def _scan_fixture(name: str) -> PageCode:
    return PageCode.scan((FIXTURE_FOLDER / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    "html",
    [
        '<script>fetch("https://api.telegram.org/bot000000:TEST/sendMessage", {method: "POST"});</script>',
        '<form action="https://discord.com/api/webhooks/1/TEST"></form>',
        '<a href="HTTPS://DISCORDAPP.COM/API/WEBHOOKS/1/TEST">report</a>',
        '<script>var hook = "https:\\/\\/discordapp.com\\/api\\/webhooks\\/1\\/TEST";</script>',
        "<!-- api.telegram.org/bot000000:TEST -->",
    ],
)
def test_telegram_bot_or_discord_webhook_address_anywhere_sends_to_a_chat_app(html: str) -> None:
    assert _signs(html) == (PageCodeSign.SENDS_TO_CHAT_APP,)


@pytest.mark.parametrize(
    "html",
    [
        "<p>Follow us on api.telegram.org</p>",
        '<a href="https://discord.com/invite/example">Chat</a>',
        '<a href="https://api.telegram.org.example.test/bot">Help</a>',
    ],
)
def test_chat_app_addresses_that_take_no_messages_are_not_a_sign(html: str) -> None:
    assert _signs(html) == ()


@pytest.mark.parametrize(
    "html",
    [
        '<input autocomplete="cc-number">',
        '<input autocomplete="section-payment billing CC-CSC">',
        '<input autocomplete="cc-exp">',
        '<input name="cardNumber">',
        '<input id="cc_num">',
        '<input name="CCNumber">',
        '<input name="cvv2">',
        '<input name="txtCVC">',
        '<input name="credit-card">',
        '<input name="card_no">',
        '<input name="payment[cardnumber]">',
        '<input type="password" name="cvv">',
        '<input type="hidden " name="cardNumber">',
    ],
)
def test_visible_input_for_a_payment_card_asks_for_a_card_number(html: str) -> None:
    assert _signs(html) == (PageCodeSign.ASKS_FOR_CARD_NUMBER,)


@pytest.mark.parametrize(
    "html",
    [
        '<input type="hidden" name="cardNumber">',
        '<input type="HIDDEN" autocomplete="cc-number">',
        '<input name="discard">',
        '<input name="cardholder">',
        '<input name="card_holder_name">',
        '<input name="scorecard_number">',
        '<input name="client-card">',
        '<input name="card" id="number">',
        '<input autocomplete="cc-name cc-exp-month">',
        '<select name="cardNumber"></select>',
    ],
)
def test_inputs_that_only_look_like_card_fields_are_not_a_sign(html: str) -> None:
    assert _signs(html) == ()


@pytest.mark.parametrize(
    "html",
    [
        '<input autocomplete="one-time-code">',
        '<input name="otp">',
        '<input name="OTPCode">',
        '<input id="totp_value">',
        '<input name="2fa_code">',
        '<input name="mfaToken">',
        '<input name="smsCode">',
        '<input id="verification-code">',
        '<input name="authCode">',
        '<input name="oneTimePin">',
    ],
)
def test_visible_input_for_a_one_time_code_asks_for_one(html: str) -> None:
    assert _signs(html) == (PageCodeSign.ASKS_FOR_ONE_TIME_CODE,)


@pytest.mark.parametrize(
    "html",
    [
        '<input type="hidden" name="otp">',
        '<input name="footprint">',
        '<input id="optimal">',
        '<input name="code">',
        '<input name="sms_number">',
        '<input name="time_one">',
    ],
)
def test_names_that_only_contain_the_letters_of_a_code_word_are_not_a_sign(html: str) -> None:
    assert _signs(html) == ()


@pytest.mark.parametrize(
    "html",
    [
        '<body oncontextmenu="return false">',
        '<body oncontextmenu="RETURN   False;">',
        '<div oncontextmenu="event.preventDefault();">',
        '<script>document.addEventListener("contextmenu", (event) => event.preventDefault());</script>',
        "<script>document.oncontextmenu = function () { return false; };</script>",
    ],
)
def test_turning_off_the_right_click_menu_blocks_right_click(html: str) -> None:
    assert _signs(html) == (PageCodeSign.BLOCKS_RIGHT_CLICK,)


@pytest.mark.parametrize(
    "html",
    [
        '<div oncontextmenu="openMenu(event)">',
        "<script>form.addEventListener('submit', (event) => event.preventDefault());</script>",
        "<script>menu.dataset.kind = 'contextmenu';</script>",
        "<script>document.oncontextmenu = stop;</script><script>function stop() { return false; }</script>",
        '<script src="/menu.js">document.oncontextmenu = () => { return false; };</script>',
        "<p>oncontextmenu return false</p>",
    ],
)
def test_menus_and_cancelled_events_alone_are_not_a_sign(html: str) -> None:
    assert _signs(html) == ()


@pytest.mark.parametrize(
    "html",
    [
        '<script>eval(atob("dGVzdA=="));</script>',
        "<script>eval( window . atob ( payload ) );</script>",
        "<script>eval(unescape('%61%62'));</script>",
        "<script>eval(decodeURIComponent(payload));</script>",
        "<script>eval(decodeURI(payload));</script>",
        "<script>eval(String.fromCharCode(97, 98));</script>",
        "<script>eval(function(p,a,c,k,e,d){return p}('0',1,1,'x'.split('|'),0,{}));</script>",
        "<script>eval( function ( p , a , c , k , e , r ) {});</script>",
        "<script>document.write(unescape('%3Cp%3E'));</script>",
        "<script>document . write ( atob(payload) );</script>",
        "<script>document.write(decodeURIComponent(payload));</script>",
        '<script src=" DATA:text/javascript;base64,dGVzdA=="></script>',
        '<script src="da&#x0A;ta:text/javascript,void(0)"></script>',
    ],
)
def test_decoding_code_to_run_it_or_loading_a_script_from_data_hides_its_code(html: str) -> None:
    assert _signs(html) == (PageCodeSign.HIDES_ITS_CODE,)


@pytest.mark.parametrize(
    "html",
    [
        "<script>eval(payload);</script>",
        "<script>var text = atob(payload);</script>",
        "<script>JSON.parse(atob(payload));</script>",
        '<script>document.write("<p>Welcome</p>");</script>',
        "",
        "<script>EVAL(ATOB(payload));</script>",
        '<script src="/app.js">eval(atob("dGVzdA=="));</script>',
        '<script src="https://cdn.example.com/data:app.js"></script>',
        '<img src="data:image/png;base64,iVBORw0KGgo=">',
        "<p>eval(atob(payload))</p>",
    ],
)
def test_decoding_without_running_and_text_that_is_not_inline_script_are_not_a_sign(html: str) -> None:
    assert _signs(html) == ()


@pytest.mark.parametrize(
    "html",
    [
        "<script>if (navigator.webdriver) { location.replace('/'); }</script>",
        '<script>var isAutomated = navigator["webdriver"];</script>',
        "<script>var isAutomated = window.navigator [ 'webdriver' ];</script>",
        "<script>if (navigator . webdriver === true) {}</script>",
    ],
)
def test_reading_navigator_webdriver_checks_for_automation(html: str) -> None:
    assert _signs(html) == (PageCodeSign.CHECKS_FOR_AUTOMATION,)


@pytest.mark.parametrize(
    "html",
    [
        "<script>var agent = navigator.userAgent;</script>",
        "<script>var webdriver = false;</script>",
        '<script src="/detect.js">navigator.webdriver</script>',
        "<p>navigator.webdriver</p>",
    ],
)
def test_other_browser_facts_and_text_outside_scripts_are_not_a_sign(html: str) -> None:
    assert _signs(html) == ()


@pytest.mark.parametrize(
    "html",
    [
        '<meta name="robots" content="noindex, nofollow">',
        '<meta name="GoogleBot" content="NOINDEX">',
        '<meta name=" robots " content="none, noindex">',
    ],
)
def test_robots_meta_tag_with_noindex_hides_from_search_engines(html: str) -> None:
    assert _signs(html) == (PageCodeSign.HIDES_FROM_SEARCH_ENGINES,)


@pytest.mark.parametrize(
    "html",
    [
        '<meta name="robots" content="index, follow">',
        '<meta name="description" content="noindex">',
        '<meta name="bingbot" content="noindex">',
        '<meta content="noindex">',
    ],
)
def test_other_meta_tags_are_not_a_sign(html: str) -> None:
    assert _signs(html) == ()


def _builders(html: str) -> tuple[SiteBuilder, ...]:
    return PageCode.scan(html).site_builders


@pytest.mark.parametrize(
    ("html", "expected"),
    [
        ('<meta name="generator" content="v0.app">', SiteBuilder.V0),
        ('<meta name="generator" content="v0.dev">', SiteBuilder.V0),
        ('<meta name="author" content="Lovable" />', SiteBuilder.LOVABLE),
        ('<script type="module" src="https://cdn.gpteng.co/gptengineer.js"></script>', SiteBuilder.LOVABLE),
        ('<a id="lovable-badge" href="#">Edit with Lovable</a>', SiteBuilder.LOVABLE),
        ('<a href="https://bolt.new/?rid=abc">Built with Bolt</a>', SiteBuilder.BOLT),
        ('<script src="https://app.base44.com/sdk.js"></script>', SiteBuilder.BASE44),
        ('<script src="https://replit.com/public/js/replit-dev-banner.js"></script>', SiteBuilder.REPLIT),
        ('<meta name="generator" content="Wix.com Website Builder">', SiteBuilder.WIX),
        ('<meta content="WordPress 6.8.1" name="generator">', SiteBuilder.WORDPRESS),
        ('<meta name="generator" content="Webflow">', SiteBuilder.WEBFLOW),
        ('<meta name="generator" content="Framer 2f8a1b2">', SiteBuilder.FRAMER),
        ('<script src="//static1.squarespace.com/static/x.js"></script>', SiteBuilder.SQUARESPACE),
        ('<script src="https://cdn.shopify.com/s/files/x.js"></script>', SiteBuilder.SHOPIFY),
        ('<meta name="generator" content="Tilda.cc">', SiteBuilder.TILDA),
        (
            '<meta name="generator" content="Starfield Technologies; Go Daddy Website Builder 8.0.0000">',
            SiteBuilder.GODADDY,
        ),
    ],
)
def test_a_services_own_marks_name_it_as_the_site_builder(html: str, expected: SiteBuilder) -> None:
    assert _builders(html) == (expected,)
    assert _signs(html) == ()


@pytest.mark.parametrize(
    "html",
    [
        '<meta name="description" content="v0.app">',
        '<meta name="author" content="Lovable Studio">',
        '<script src="https://cdn.gpteng.co.example.test/gptengineer.js"></script>',
        '<script src="https://example.test/gpteng.co/gptengineer.js"></script>',
        '<script src="https://replit.com/@someone/app.js"></script>',
        '<a href="https://example.test/?next=https://bolt.new/">a link</a>',
        '<link rel="stylesheet" href="https://static1.squarespace.com/x.css">',
        "<p>Made with Lovable and v0.app</p>",
    ],
)
def test_text_that_only_mentions_a_service_is_not_its_mark(html: str) -> None:
    assert _builders(html) == ()


def test_marks_of_several_services_come_in_declaration_order() -> None:
    html = '<meta name="generator" content="WordPress 6.8"><meta name="author" content="Lovable">'

    assert _builders(html) == (SiteBuilder.LOVABLE, SiteBuilder.WORDPRESS)


def test_combined_with_joins_the_site_builders_of_a_page_and_its_frame() -> None:
    page = PageCode((), (SiteBuilder.WIX,))
    frame = PageCode((), (SiteBuilder.V0, SiteBuilder.WIX))

    assert page.combined_with(frame) == PageCode((), (SiteBuilder.V0, SiteBuilder.WIX))


def test_site_builders_repeated_or_out_of_order_cannot_exist() -> None:
    with pytest.raises(InvalidValueError):
        PageCode((), (SiteBuilder.WIX, SiteBuilder.LOVABLE))


def test_kit_page_shows_every_sign_in_declaration_order() -> None:
    assert _scan_fixture("kit_page_code.html").signs == tuple(PageCodeSign)


@pytest.mark.parametrize(
    "name",
    [
        "near_miss_page_code.html",
        "login_absolute_action.html",
        "no_login.html",
        "odd_actions.html",
        "relative_action_with_base.html",
        "script_login_without_form.html",
    ],
)
def test_plain_pages_show_no_sign(name: str) -> None:
    assert _scan_fixture(name).signs == ()


def test_combined_with_joins_a_page_and_its_frame_in_declaration_order() -> None:
    page = PageCode((PageCodeSign.BLOCKS_RIGHT_CLICK, PageCodeSign.HIDES_FROM_SEARCH_ENGINES))
    frame = PageCode((PageCodeSign.SENDS_TO_CHAT_APP, PageCodeSign.BLOCKS_RIGHT_CLICK))

    combined = page.combined_with(frame)

    assert combined == PageCode(
        (
            PageCodeSign.SENDS_TO_CHAT_APP,
            PageCodeSign.BLOCKS_RIGHT_CLICK,
            PageCodeSign.HIDES_FROM_SEARCH_ENGINES,
        )
    )
    assert PageCode(()).combined_with(PageCode(())) == PageCode(())


@pytest.mark.parametrize(
    "signs",
    [
        (PageCodeSign.BLOCKS_RIGHT_CLICK, PageCodeSign.BLOCKS_RIGHT_CLICK),
        (PageCodeSign.HIDES_FROM_SEARCH_ENGINES, PageCodeSign.SENDS_TO_CHAT_APP),
    ],
)
def test_signs_repeated_or_out_of_order_cannot_exist(signs: tuple[PageCodeSign, ...]) -> None:
    with pytest.raises(InvalidValueError):
        PageCode(signs)


def test_scan_reads_only_the_first_max_html_characters() -> None:
    padding = " " * (MAX_HTML_CHARACTERS - 10)
    robots_tag = '<meta name="robots" content="noindex">'

    assert _signs(padding + robots_tag) == ()
    assert _signs(robots_tag + padding) == (PageCodeSign.HIDES_FROM_SEARCH_ENGINES,)


def test_script_the_character_cap_cuts_off_is_read_as_far_as_it_goes() -> None:
    html = "<script>if (navigator.webdriver) {}" + " " * MAX_HTML_CHARACTERS + "</script>"

    assert _signs(html) == (PageCodeSign.CHECKS_FOR_AUTOMATION,)


def test_padded_input_name_is_read_only_up_to_its_limit() -> None:
    padding = "x" * MAX_FIELD_ATTRIBUTE_CHARACTERS

    assert _signs(f'<input name="{padding}_otp">') == ()
    assert _signs(f'<input name="otp_{padding}">') == (PageCodeSign.ASKS_FOR_ONE_TIME_CODE,)


@pytest.mark.parametrize(
    "hostile",
    [
        "<script>eval(" + " " * HOSTILE_LENGTH + "</script>",
        "<script>eval( window" + " " * HOSTILE_LENGTH + "</script>",
        "<script>" + "eval( " * (HOSTILE_LENGTH // 6) + "</script>",
        "<script>document.write(" + "\t" * HOSTILE_LENGTH + "</script>",
        "<script>navigator" + " " * HOSTILE_LENGTH + "</script>",
        "<script>contextmenu return" + " " * HOSTILE_LENGTH + "true</script>",
        '<input name="' + "aB" * (HOSTILE_LENGTH // 2) + '">',
        '<body oncontextmenu="' + "return " * (HOSTILE_LENGTH // 7) + '">',
        "\\" * HOSTILE_LENGTH,
    ],
)
def test_scan_of_hostile_text_takes_time_in_proportion_to_its_length(hostile: str) -> None:
    started = time.monotonic()

    PageCode.scan(hostile)

    assert time.monotonic() - started < MAX_HOSTILE_SCAN_SECONDS


@given(html=st.text())
def test_scan_never_raises_whatever_the_text(html: str) -> None:
    signs = PageCode.scan(html).signs

    assert signs == tuple(sign for sign in PageCodeSign if sign in signs)


_HTML_FRAGMENTS: Final = st.sampled_from(
    [
        "<script>",
        "</script>",
        '<script src="',
        "<input ",
        'name="',
        "type=hidden ",
        '<meta name=robots content="',
        "oncontextmenu='",
        '"',
        "'",
        ">",
        "/>",
        "<!--",
        "-->",
        "<![CDATA[",
        "&#",
        "eval(",
        "atob(",
        "navigator.webdriver",
        "contextmenu",
        "return false",
        "data:",
        "api.telegram.org/bot",
        "cardNumber",
        "\\/",
    ]
)


@given(parts=st.lists(_HTML_FRAGMENTS | st.text(max_size=8), max_size=60))
def test_scan_never_raises_on_html_shaped_text(parts: list[str]) -> None:
    signs = PageCode.scan("".join(parts)).signs

    assert signs == tuple(sign for sign in PageCodeSign if sign in signs)
