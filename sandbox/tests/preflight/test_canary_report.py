import json

import pytest

from captures.capture_errors import InvalidValueError
from preflight.canary_report import CanaryReport, ProbeGroup, ProbeOutcome, ProbeResult


def test_parse_reads_every_probe_in_order() -> None:
    text = json.dumps(
        {
            "probes": [
                {"group": "loopback", "name": "fetch_ipv4", "outcome": "blocked", "detail": "TypeError"},
                {"group": "popup", "name": "window_open", "outcome": "reached", "detail": "a window"},
            ]
        }
    )

    report = CanaryReport.parse(text)

    assert report.probes == (
        ProbeResult(
            group=ProbeGroup.LOOPBACK, name="fetch_ipv4", outcome=ProbeOutcome.BLOCKED, detail="TypeError"
        ),
        ProbeResult(
            group=ProbeGroup.POPUP, name="window_open", outcome=ProbeOutcome.REACHED, detail="a window"
        ),
    )
    assert report.find(ProbeGroup.POPUP) == report.probes[1:]
    assert report.find(ProbeGroup.LAN) == ()


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        "[]",
        '{"probes": {}}',
        '{"probes": [1]}',
        '{"probes": [{"group": "loopback", "name": "x", "outcome": "maybe", "detail": ""}]}',
        '{"probes": [{"group": "elsewhere", "name": "x", "outcome": "blocked", "detail": ""}]}',
        '{"probes": [{"group": "loopback", "name": "", "outcome": "blocked", "detail": ""}]}',
        '{"probes": [{"group": "loopback", "name": "x", "outcome": "blocked"}]}',
    ],
)
def test_parse_refuses_reports_in_any_other_shape(text: str) -> None:
    with pytest.raises(InvalidValueError):
        CanaryReport.parse(text)
