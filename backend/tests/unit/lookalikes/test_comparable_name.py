from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.lookalikes.comparable_name import ComparableNameReader, decode_label
from phishing_radar.lookalikes.confusable_skeleton import ConfusableSkeleton
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList


def test_decode_label_turns_punycode_into_unicode() -> None:
    assert decode_label("xn--bcher-kva") == "b\u00fccher"
    assert decode_label("example") == "example"


def test_read_label_gives_every_compared_form(
    fictional_public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton
) -> None:
    reader = ComparableNameReader(fictional_public_suffix_list, confusable_skeleton)

    label = reader.read_label("examp1e-bank2")

    assert label.text == "examp1e-bank2"
    assert label.tokens == ("examp1e", "bank2")
    assert label.lookalike_tokens == ("example", "bank2")
    assert label.joined == "examp1ebank2"
    assert label.letters == "exampebank"
    assert label.lookalike_form == "examplebank2"


def test_read_splits_at_the_public_suffix_and_keeps_it_out_of_the_search_text(
    fictional_public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton
) -> None:
    reader = ComparableNameReader(fictional_public_suffix_list, confusable_skeleton)

    name = reader.read(DomainName("secure.login-page.example.freehost.test"))

    assert name is not None
    assert name.registrable_domain_name == DomainName("example.freehost.test")
    assert name.registrable_label.text == "example"
    assert [label.text for label in name.labels] == ["example", "secure", "login-page"]
    assert "freehost" not in name.search_text
    assert {"login", "page", "secure", "example"} <= name.token_set


def test_read_gives_none_for_a_name_that_is_a_public_suffix(
    fictional_public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton
) -> None:
    reader = ComparableNameReader(fictional_public_suffix_list, confusable_skeleton)

    assert reader.read(DomainName("freehost.test")) is None


def test_read_decodes_punycode_labels(
    fictional_public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton
) -> None:
    reader = ComparableNameReader(fictional_public_suffix_list, confusable_skeleton)

    name = reader.read(DomainName.parse("ex\u0430mple.test"))

    assert name is not None
    assert name.registrable_label.text == "ex\u0430mple"
    assert name.registrable_label.lookalike_form == "example"
