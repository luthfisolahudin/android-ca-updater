"""Ephemeral, self-targeted Android instrumentation for app-visible trust and TLS."""

from __future__ import annotations

import os
import re
import secrets
import tempfile
import zipfile
from pathlib import Path

from .errors import ToolError
from .process import run

ACTIVITY = "org.androidca.probe.Probe"


def build_probe(tmp: Path, package: str) -> Path:
    sdk = Path(os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or "")
    try:
        platform = max(
            sdk.glob("platforms/android-[0-9]*/android.jar"),
            key=lambda f: int(f.parent.name.split("-")[1]),
        )
        tools = max(
            (d for d in (sdk / "build-tools").iterdir() if re.fullmatch(r"[0-9.]+", d.name)),
            key=lambda d: tuple(map(int, d.name.split("."))),
        )
    except (OSError, ValueError) as exc:
        raise ToolError("Set ANDROID_HOME to an SDK with platforms and build-tools") from exc
    manifest = tmp / "AndroidManifest.xml"
    manifest.write_text(
        f"""<manifest xmlns:android="http://schemas.android.com/apk/res/android"
        package="{package}">
        <uses-sdk android:minSdkVersion="16" android:targetSdkVersion="23"/>
        <uses-permission android:name="android.permission.INTERNET"/>
        <application android:label="Temporary CA check"/>
        <instrumentation android:name="{ACTIVITY}" android:targetPackage="{package}"/>
    </manifest>""",
        encoding="utf-8",
    )
    source = Path(__file__).with_name("Probe.java")
    run(["javac", "--release", "8", "-cp", str(platform), "-d", str(tmp), str(source)])
    jar = str(platform)
    run(
        [
            "java",
            "-cp",
            str(tools / "lib/d8.jar"),
            "com.android.tools.r8.D8",
            "--min-api",
            "16",
            "--lib",
            jar,
            "--output",
            str(tmp),
            str(tmp / "org/androidca/probe/Probe.class"),
        ]
    )
    apk = tmp / "probe.apk"
    run(
        [
            str(tools / ("aapt.exe" if os.name == "nt" else "aapt")),
            "package",
            "-M",
            str(manifest),
            "-I",
            jar,
            "-F",
            str(apk),
        ]
    )
    with zipfile.ZipFile(apk, "a") as archive:
        archive.write(tmp / "classes.dex", "classes.dex")
    key = str(tmp / "temp.jks")
    password = secrets.token_hex(16)
    run(
        [
            "keytool",
            "-genkeypair",
            "-alias",
            "probe",
            "-keystore",
            key,
            "-storepass",
            password,
            "-keypass",
            password,
            "-keyalg",
            "RSA",
            "-validity",
            "2",
            "-dname",
            "CN=Temporary CA check",
        ]
    )
    run(
        [
            "java",
            "-jar",
            str(tools / "lib/apksigner.jar"),
            "sign",
            "--ks",
            key,
            "--ks-pass",
            "pass:" + password,
            str(apk),
        ]
    )
    return apk


class Probe:
    def __init__(self, adb: str, serial: str) -> None:
        self.adb = [adb, "-s", serial]
        self.package = "org.androidca.check.p" + secrets.token_hex(8)
        self.installed = False

    def close(self) -> None:
        if self.installed:
            run([*self.adb, "uninstall", self.package])
            self.installed = False

    def query(self, host: str = "", wait: float = 10) -> str:
        if not self.installed:
            with tempfile.TemporaryDirectory() as directory:
                apk = build_probe(Path(directory), self.package)
                result = run([*self.adb, "install", str(apk)])
                if b"Success" not in result.stdout + result.stderr:
                    raise ToolError("Android refused the temporary CA check app")
                self.installed = True
        args = []
        if host:
            if not re.fullmatch(r"[A-Za-z0-9.-]+", host) or not 0 < wait <= 120:
                raise ToolError("invalid probe host or timeout")
            args = ["-e", "host", host, "-e", "timeout", str(max(1, int(wait * 1000)))]
        out = run(
            [*self.adb, "shell", "am", "instrument", "-w", *args, self.package + "/" + ACTIVITY],
            timeout=int(2 * wait + 30),
        ).stdout.decode()
        return out.replace("\r", "")

    def fingerprints(self) -> set[str]:
        result = re.search(
            r"^INSTRUMENTATION_RESULT: roots=((?:[a-f0-9]{64},)*)$", self.query(), re.M
        )
        if result is None:
            raise ToolError("Android user certificate inventory unavailable")
        return set(result[1].split(",")) - {""}

    def https(self, host: str, wait: float) -> tuple[bool | None, str]:
        output = self.query(host, wait)
        if re.search(r"^INSTRUMENTATION_RESULT: http=[1-5][0-9]{2}$", output, re.M):
            return True, ""
        error = re.search(r"^INSTRUMENTATION_RESULT: error=(\w+)$", output, re.M)
        if error:
            return False, error[1]
        return None, "no verified HTTP response"
