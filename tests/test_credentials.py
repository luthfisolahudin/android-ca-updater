from __future__ import annotations

import pytest

from android_ca_updater.config import CREDENTIAL_ACTIVITIES
from android_ca_updater.credentials import (
    open_credential_manager,
    remove_user_ca,
    select_user_tab,
)
from android_ca_updater.errors import NeedsUnlock, ToolError
from fakes import FakeDevice

ACTIVITY_1, ACTIVITY_2 = CREDENTIAL_ACTIVITIES
NAME = "My Root"

TAB = (
    '<hierarchy><node class="android.widget.TextView" text="User" '
    'bounds="[0,0][100,100]"/></hierarchy>'
)
LIST_WITH = (
    f'<hierarchy><node class="android.widget.TextView" text="{NAME}" '
    'bounds="[0,0][100,100]"/></hierarchy>'
)
LIST_WITHOUT = (
    '<hierarchy><node class="android.widget.TextView" text="Other" '
    'bounds="[0,0][100,100]"/></hierarchy>'
)
REMOVE_DIALOG = (
    '<hierarchy><node class="android.widget.Button" text="Remove" '
    'bounds="[0,0][100,100]"/></hierarchy>'
)
CONFIRM_DIALOG = (
    '<hierarchy><node class="android.widget.Button" text="OK" bounds="[0,0][100,100]"/></hierarchy>'
)
ENTRY = (
    '<hierarchy><node class="android.widget.TextView" text="Certificates" '
    'bounds="[0,0][100,100]"/></hierarchy>'
)


def test_open_credential_manager_uses_the_first_activity() -> None:
    device = FakeDevice()
    open_credential_manager(device)
    starts = [command for command in device.commands if command.startswith("am start -S")]
    assert len(starts) == 1
    assert ACTIVITY_1 in starts[0]


def test_open_credential_manager_falls_back_to_the_second_activity() -> None:
    device = FakeDevice()
    device.start_responses[ACTIVITY_1] = "Error: Activity class does not exist."
    open_credential_manager(device)
    starts = [command for command in device.commands if command.startswith("am start -S")]
    assert len(starts) == 2
    assert ACTIVITY_1 in starts[0]
    assert ACTIVITY_2 in starts[1]


def test_open_credential_manager_falls_back_to_security_settings(
    no_sleep: None,
) -> None:
    device = FakeDevice(dumps=[ENTRY])
    device.start_responses[ACTIVITY_1] = "Error: Activity class does not exist."
    device.start_responses[ACTIVITY_2] = "Error: Activity class does not exist."

    open_credential_manager(device)

    assert any("android.settings.SECURITY_SETTINGS" in command for command in device.commands)
    assert device.taps


def test_open_credential_manager_reports_missing_screen(no_sleep: None) -> None:
    device = FakeDevice()
    device.start_responses[ACTIVITY_1] = "Error: Activity class does not exist."
    device.start_responses[ACTIVITY_2] = "Error: Activity class does not exist."
    with pytest.raises(ToolError, match="does not expose a trusted-credentials screen"):
        open_credential_manager(device)


def test_select_user_tab_taps_the_tab() -> None:
    device = FakeDevice(dumps=[TAB])
    select_user_tab(device)
    assert device.taps == ["input tap 50 50"]


FP = "ab" * 32
DETAIL = REMOVE_DIALOG.replace("<hierarchy>", f'<hierarchy><node text="{FP}"/>')


def test_remove_user_ca_happy_path(no_sleep: None, monkeypatch: pytest.MonkeyPatch) -> None:
    device = FakeDevice(dumps=[TAB, LIST_WITH, DETAIL, CONFIRM_DIALOG])
    reads = iter([{FP}, set()])
    monkeypatch.setattr(device, "user_fingerprints", lambda: next(reads))
    remove_user_ca(device, NAME, FP)
    assert len(device.taps) == 4


@pytest.mark.parametrize(
    "name,detail", [("My", DETAIL), (NAME, REMOVE_DIALOG), (NAME, DETAIL.replace(FP, "cd" * 32))]
)
def test_reject_unverified_removal(no_sleep: None, name: str, detail: str) -> None:
    device = FakeDevice(dumps=[TAB, LIST_WITH, detail])
    device.roots.add(FP)
    with pytest.raises(ToolError):
        remove_user_ca(device, name, FP)
    assert len(device.taps) <= 2


def test_remove_user_ca_requires_an_unlocked_device() -> None:
    with pytest.raises(NeedsUnlock):
        remove_user_ca(FakeDevice(locked=True), NAME, FP)


def test_missing_fingerprint_stops_before_any_tap() -> None:
    device = FakeDevice()
    with pytest.raises(ToolError, match="absent"):
        remove_user_ca(device, NAME, FP)
    assert not device.taps
