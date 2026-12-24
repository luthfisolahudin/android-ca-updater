import pytest

from android_ca_updater.errors import ToolError
from android_ca_updater.probe import Probe


@pytest.mark.parametrize(
    "response", ["", "INSTRUMENTATION_CODE: 0", "INSTRUMENTATION_RESULT: roots=bad"]
)
def test_incomplete_inventory_is_not_empty(monkeypatch: pytest.MonkeyPatch, response: str) -> None:
    probe = Probe("adb", "test")
    monkeypatch.setattr(probe, "query", lambda: response)
    with pytest.raises(ToolError):
        probe.fingerprints()


def test_inventory_across_all_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    probe = Probe("adb", "test")
    ids = {f"{i:064x}" for i in range(80)}
    monkeypatch.setattr(
        probe, "query", lambda: "INSTRUMENTATION_RESULT: roots=" + ",".join(ids) + ",\n"
    )
    assert probe.fingerprints() == ids


@pytest.mark.parametrize(
    ("response", "status"),
    [
        ("", None),
        ("http=200", True),
        ("http=301", True),
        ("error=SSLHandshakeException", False),
        ("http=-1", None),
    ],
)
def test_requires_positive_http_result(
    monkeypatch: pytest.MonkeyPatch, response: str, status: bool | None
) -> None:
    probe = Probe("adb", "test")
    monkeypatch.setattr(probe, "query", lambda *args: "INSTRUMENTATION_RESULT: " + response)
    assert probe.https("example.com", 5)[0] is status
