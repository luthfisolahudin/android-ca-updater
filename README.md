# android-ca-updater

Install modern root CAs on legacy Android devices over adb — no root required.

Old Android releases ship a frozen system trust store. Android 6.0.1 (2015) and
earlier have **no CA update mechanism at all**, so every site that chains to a
root issued after that ROM was built fails with `NET::ERR_CERT_AUTHORITY_INVALID`.
In practice that means most of today's web: Let's Encrypt, Google Trust Services,
Amazon, and the newer Sectigo/GlobalSign hierarchies.

This tool finds exactly which roots are missing, downloads the current Mozilla
CA bundle, and installs the missing ones as user CAs by driving Android's own
certificate installer through `uiautomator` — no root, no custom ROM, no
`/system` remount.

## Why not just "install the CA bundle"?

Because Android installs user CAs one at a time through a system dialog, and a
phone only needs a handful. Installing all ~120 roots would mean ~120 dialogs.
`android-ca-updater` verifies real TLS chains, so it only touches what your
device actually needs — usually one to three roots.

## How it works

1. **Reads the device trust store.** Pulls `/system/etc/security/cacerts` and
   indexes every root by public key.
2. **Checks server identity.** OpenSSL checks the TLS chain, server purpose and
   hostname or IP. The tool reads user root SHA-256 fingerprints from
   AndroidCAStore using a temporary Android instrumentation APK.
3. **Finds the anchor.** It resolves a missing issuer against the Mozilla bundle
   and checks current TLS policy in [Mozilla NSS](https://github.com/mozilla/nss/blob/master/lib/ckfw/builtins/certdata.txt).
4. **Installs and verifies.** Android's installer adds the certificate. The tool
   records success only after the expected fingerprint appears in the user store.

## Where the CAs come from

The bundle is *Mozilla's* trust store, not a list maintained by this project:

| Order | Source                                                                               | What it is                                                |
| ----- | ------------------------------------------------------------------------------------ | --------------------------------------------------------- |
| 1     | `https://curl.se/ca/cacert.pem`                                                      | Mozilla NSS `certdata.txt`, published by the curl project |
| 2     | `https://raw.githubusercontent.com/certifi/python-certifi/master/certifi/cacert.pem` | The same Mozilla data, published by python-certifi        |

Guarantees enforced in code:

- **HTTPS only, hostname allowlisted.** `assert_trusted_url()` rejects any
  other scheme or host, so a tampered `CA_SOURCES` entry cannot downgrade to
  plain HTTP or an arbitrary mirror.

- **Every download is validated before use.** A bundle is rejected unless it
  contains at least 50 roots, every entry is a self-signed root (subject ==
  issuer), there are no duplicates, and no root is expired. A rejected bundle
  never replaces the last valid cached copy.

- **Only self-signed roots can be installed.** `install_root()` refuses
  anything else, even if it somehow reached the bundle.

- **Fresh by default.** The cache lives for 24 hours, is refreshed with a
  conditional `GET` (`ETag` / `If-Modified-Since`), and `--refresh` forces a
  re-download. `--max-age-days N` changes the window.

- **Provenance is recorded and shown.** `~/.cache/android-ca-updater/cacert.json`
  stores source, URL, fetch time, `ETag` and the SHA-256 of the exact bytes
  used; `doctor` prints them:

  ```
  ca bundle   118 roots | curl.se | 0d old | sha256 796f1389bfea13c0
  ```

- **Offline / pinned bundles.** `--bundle ./cacert.pem` skips the download and
  validates the local file with the same rules — useful for reproducible runs
  or air-gapped machines.

The tool never edits `/system`. Roots are installed as *user* CAs through the
platform installer, so they are always removable from Settings.

## Auditing and revoking

A frozen trust store is not only *missing* new roots — it also still trusts old
ones that the ecosystem has withdrawn. `audit` classifies every root on the
device against **Mozilla's `certdata.txt`**, which carries the authoritative
trust bits and `CKA_NSS_SERVER_DISTRUST_AFTER` dates:

```bash
android-ca-updater audit
android-ca-updater audit --all          # print every finding
```

```
system CAs  158 roots | 49 fine | 18 distrusted | 44 removed | 47 expired

DISTRUSTED  18 root(s) - not trusted for TLS by Mozilla - highest risk
  - AffirmTrust Commercial  distrust after 2024-11-30
  - Entrust Root Certification Authority - G2  distrust after 2024-11-30
  ...
```

Categories:

| Category     | Meaning                                                                                                                                   |
| ------------ | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `distrusted` | Mozilla does not trust this root for TLS: either the trust bit is not `CKT_NSS_TRUSTED_DELEGATOR` or its `distrust after` date has passed |
| `removed`    | The root is gone from Mozilla's program entirely (retired, replaced, or removed for cause)                                                |
| `expired`    | The certificate's `notAfter` has passed; it is inert but still shipped                                                                    |

Two hard limits, stated plainly:

- **System roots cannot be removed over adb on a user build.** They live in
  `/system/etc/security/cacerts` (read-only, dm-verity) and Android's
  `cacerts-removed` directory is root-only. `audit` reports them; removing them
  needs root, a custom ROM, or a supported device.
- **Only user CAs can be revoked.** `revoke` removes the roots this tool
  installed through the device's own trusted-credentials screen:

```bash
android-ca-updater revoke --stale            # roots now distrusted/expired/removed
android-ca-updater revoke --name "ISRG Root X1"        # match by name
android-ca-updater revoke --stale --dry-run
```

`revoke` restarts the credentials screen (so the list is never a cached view),
switches to the *User* tab, opens the certificate, taps remove, and checks that
the entry is gone afterwards. It tries both activity names used across Android
versions:

- `com.android.settings/.Settings$TrustedCredentialsSettingsActivity` (Android 6)
- `com.android.settings/.TrustedCredentialsSettings` (Android 7+)

and falls back to Settings > Security if neither opens. If the ROM has no
certificate-management screen at all, it stops and prints the manual path
instead of guessing.

`fix` reads the live user store, including manually added roots. Revocation
requires an exact name and a matching SHA-256 fingerprint in the Android
details dialog. If Android hides the row or fingerprint, remove it manually.
The post-removal check reads the entire user store. Old policy caches from
the archived gecko-dev mirror are ignored. Failed policy refreshes stop the operation.

## Requirements

- `python3` (3.13+), no third-party packages
- `openssl` in `PATH`
- JDK 17+ with java, javac and keytool in PATH. Set `ANDROID_HOME` to an Android SDK with a platform and current stable build-tools.
- `adb` in `PATH` (or `adb` from the Android SDK at the usual locations, or `$ADB`)
- a device with USB debugging enabled and a screen lock set (Android requires
  one before user CAs can be installed)

## Install

```bash
git clone https://github.com/luthfisolahudin/android-ca-updater.git
cd android-ca-updater

# run it straight from the checkout
uv run android-ca-updater doctor

# or install the `android-ca-updater` command
uv tool install .
```

## Usage

```bash
android-ca-updater doctor                 # what is broken, and which root fixes it
android-ca-updater doctor --browser       # also confirm using Android HTTPS
android-ca-updater fix                    # install the missing roots
android-ca-updater fix --dry-run          # show what would be installed
android-ca-updater verify                 # check HTTPS from Android
android-ca-updater audit                  # expired / distrusted / removed roots on the device
android-ca-updater revoke --stale         # remove user CAs this tool installed
android-ca-updater list                   # every bundle root and its status
```

Bundle options (available on every command):

```bash
android-ca-updater doctor --refresh            # force a fresh download
android-ca-updater doctor --max-age-days 7     # accept a cache up to 7 days old
android-ca-updater doctor --bundle ./ca.pem    # validate and use a local bundle
```

Point it at your own hosts:

```bash
android-ca-updater doctor --hosts github.com,raw.githubusercontent.com,pypi.org
android-ca-updater doctor --hosts hosts.txt      # one host or URL per line
```

Sample output on an Android 6.0.1 device:

```
device      vivo 1606 | Android 6.0.1 (API 23)
system CAs  158 roots
user CAs    0 roots installed by this tool
ca bundle   118 roots | 0d old

github.com                  ok
raw.githubusercontent.com   MISSING          ISRG Root X1
f-droid.org                 MISSING          ISRG Root X1
x.com                       MISSING          ISRG Root X1
notion.so                   ok

1 root(s) missing: ISRG Root X1
run: android-ca-updater fix
```

## What this does not do

- **It does not modify the system store.** User CAs live in the user trust store,
  so they are removable from Settings at any time.
- **It does not make every app work.** Since Android 7 (API 24), apps that target
  API 24+ ignore user CAs unless their network security config opts in. Browsers
  and apps built against older APIs (including most apps that can still run on
  Android 6) do honor them. Certificate-pinned apps ignore them too.
- **It does not survive a factory reset.** Re-run `fix` afterwards.
- `verify` requires a real HTTPS response. Redirects count as a completed
  handshake. The app does not follow redirects or sign into services.

## Notes and limitations

- Chrome on Android 6 tops out at version 106 and Play Store no longer ships
  newer WebView builds for it. This tool fixes the trust problem, not the
  end-of-life problem.
- Commands that inspect live trust, including `fix --dry-run`, temporarily install
  an app built locally from the bundled Java source and remove it on exit.
  It uses the Android platform trust manager with target API 23. A dry run
  leaves credentials unchanged. If disconnected, check for a leftover package
  beginning with `org.androidca.check.p` before retrying.
- Everything the tool installs is recorded in
  `~/.local/state/android-ca-updater/state.json`.
- The CA bundle is cached for 24 hours; `--refresh` forces a fresh download.

## Development

```bash
uv sync                 # or: task setup
uv run pytest --cov
task check              # ruff, codespell, bandit, vulture, mdformat, mypy, pytest
task fix                # apply ruff/codespell/mdformat fixes
```

The toolchain is a dev-only dependency group in `pyproject.toml`:

| Tool        | Role                             |
| ----------- | -------------------------------- |
| `ruff`      | formatter and linter             |
| `mypy`      | strict static type checker       |
| `bandit`    | security static analysis         |
| `vulture`   | dead-code detection              |
| `codespell` | typo checker                     |
| `mdformat`  | Markdown formatter               |
| `pip-audit` | dependency advisory audit        |
| `prek`      | git hook runner (`prek install`) |

`mise.toml` pins `uv` and enables `.python-version` through mise's idiomatic
version files, so `task setup` and `uv sync` always agree on the
interpreter.

## License

MIT
