"""Android's trusted-credentials screens: inspect and remove user CAs."""

from __future__ import annotations

import re
import shlex
import time

from .adb import AdbDevice
from .config import (
    CREDENTIAL_ACTIVITIES,
    CREDENTIAL_LABELS,
    OK_LABELS,
    REMOVE_LABELS,
    SECURITY_SETTINGS_ACTION,
    USER_TAB_LABELS,
)
from .errors import ToolError
from .uiautomator import (
    current_focus,
    find_node,
    find_node_by_text,
    find_node_exact,
    tap_node,
    ui_dump,
    wait_for,
)


def open_credential_manager(device: AdbDevice) -> None:
    for activity in CREDENTIAL_ACTIVITIES:
        started = device.shell(f"am start -S -n {shlex.quote(activity)}")
        if "does not exist" in started or "Error" in started:
            continue
        if wait_for(lambda: "com.android.settings" in current_focus(device), timeout=10):
            return
    device.shell(f"am start -a {SECURITY_SETTINGS_ACTION}")
    if not wait_for(lambda: "settings" in current_focus(device), timeout=10):
        raise ToolError("cannot open Android security settings")
    entry = find_node_by_text(ui_dump(device), CREDENTIAL_LABELS)
    if entry is None:
        raise ToolError(
            "this ROM does not expose a trusted-credentials screen; remove the CA manually "
            "from Settings > Security > Trusted credentials"
        )
    tap_node(device, entry, "the trusted credentials entry")
    time.sleep(1.2)


def select_user_tab(device: AdbDevice) -> None:
    tab = find_node_exact(ui_dump(device), USER_TAB_LABELS)
    if tab is None:
        raise ToolError("cannot verify user certificate tab")
    tap_node(device, tab, "the user certificate tab")
    time.sleep(1.0)


def remove_user_ca(device: AdbDevice, name: str, fingerprint: str) -> None:
    device.ensure_unlocked()
    if fingerprint not in device.user_fingerprints():
        raise ToolError("expected fingerprint is absent from the user store")
    open_credential_manager(device)
    select_user_tab(device)
    seen: set[tuple[str, ...]] = set()
    target = None
    for _ in range(50):
        page = ui_dump(device)
        if page is None:
            break
        target = find_node_exact(page, (name.lower(),))
        if target is not None:
            break
        rows = tuple(node.get("text", "") for node in page.iter("node"))
        view = page.find(".//node[@scrollable='true']")
        if rows in seen or view is None:
            break
        seen.add(rows)
        bounds = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", view.get("bounds", ""))
        if not bounds:
            break
        left, top, right, bottom = map(int, bounds.groups())
        x = (left + right) // 2
        margin = (bottom - top) // 4
        device.shell(f"input swipe {x} {bottom - margin} {x} {top + margin} 400")
        time.sleep(0.7)
    if target is None:
        raise ToolError(f"certificate {name!r} is not listed on this page")
    tap_node(device, target, f"certificate {name!r}")
    time.sleep(1.0)
    detail = ui_dump(device)
    if detail is None or not any(
        re.sub(r"[:\s]", "", node.get("text", "")).lower() == fingerprint
        for node in detail.iter("node")
    ):
        raise ToolError("cannot confirm SHA-256 in certificate details. Remove manually.")
    confirm = find_node(detail, class_name="Button", labels=REMOVE_LABELS)
    tap_node(device, confirm, "the remove button")
    time.sleep(1.0)
    final = find_node(ui_dump(device), class_name="Button", labels=OK_LABELS)
    if final is not None:
        tap_node(device, final, "the confirmation button")
        time.sleep(1.0)
    if fingerprint in device.user_fingerprints():
        raise ToolError(f"certificate {name!r} is still listed after removal")
