# android-ca-updater

Fix missing HTTPS certificates on older Android phones over USB. No root required.

If a site works on your laptop but your phone says **“Trust anchor for certification path not found”**, the phone may be missing a root certificate. This tool checks the site, finds a matching root, and uses Android’s certificate installer to add it to your user profile.

**Start with one site that fails.** Adding a root affects every app that trusts user certificates. You do not need every certificate in the bundle.

## Set up

On your computer, install these tools.

- [uv](https://docs.astral.sh/uv/getting-started/installation/) to run the Python CLI. The project requires Python 3.13 or newer.
- OpenSSL and a JDK 17 or newer. Make sure `openssl`, `java`, `javac`, and `keytool` are on your PATH.
- [Android SDK](https://developer.android.com/tools) with Platform-Tools, a recent SDK Platform, and stable Build-Tools. Set `ANDROID_HOME` to the SDK directory and put its `platform-tools` directory on your PATH.

On the phone, check the date and time, set a screen lock, and enable **Developer options → USB debugging**. Connect it with a data cable, unlock it, and accept the debugging prompt for your computer.

```sh
git clone https://github.com/luthfisolahudin/android-ca-updater.git
cd android-ca-updater
adb devices
uv run android-ca-updater --help
```

Your phone should appear as `device`. If it says `unauthorized`, unlock the phone and accept the prompt. If several devices are connected, add `--serial SERIAL` after the command name.

## Fix one site

Replace `f-droid.org` with the hostname you care about. Keep the phone unlocked and connected.

```sh
uv run android-ca-updater verify --hosts f-droid.org
uv run android-ca-updater doctor --hosts f-droid.org
uv run android-ca-updater fix --dry-run --hosts f-droid.org
```

- **If verification passes**, Android completed an HTTPS request. If only one app fails, check that app’s compatibility and trust settings.
- **If the preview lists a missing root**, review its name. Run the next two commands to install it and check the same site again.
- **If the result is unknown or unreachable**, check DNS, connectivity, the phone’s clock, and the server certificate before adding anything.

```sh
uv run android-ca-updater fix --hosts f-droid.org
uv run android-ca-updater verify --hosts f-droid.org
```

The installer asks for confirmation. The tool records an installation only after Android reports the expected SHA-256 fingerprint. Android may display a network monitoring warning while user roots are installed.

To check several hosts, use `--hosts github.com pypi.org` or `--hosts hosts.txt` with one hostname or URL per line. The tool checks HTTPS on port 443. It ignores URL paths. Omit `--hosts` to check the [default sites](src/android_ca_updater/config.py).

## Understand the results

| Command       | What it tells you                                                                                                                          |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `verify`      | Whether a temporary Android app gets an HTTPS response. A redirect or HTTP error still means the TLS handshake succeeded.                  |
| `doctor`      | Which root could establish trust, based on the chain served to your computer. Add `--browser` to recheck apparent gaps with Android HTTPS. |
| `list`        | Which roots in the Mozilla bundle appear in the system files or Android user store.                                                        |
| `audit --all` | How the phone’s system certificates and tracked user roots compare with Mozilla’s TLS policy.                                              |

In `doctor`, `ok` means OpenSSL found a chain to a system root. `ok*` means the matching root is in the user store. `ok?` means Android connected even though the local check could not match a root. `MISSING` identifies a candidate for installation.

**Use `verify` to check the phone.** System certificate files can remain on disk after you disable a root in Settings. The desktop check can still count those files. Apps can also have their own trust rules. On Android 7 and later, apps targeting API 24 or newer generally ignore user roots unless they opt in.

## Review or undo changes

```sh
uv run android-ca-updater audit --refresh
uv run android-ca-updater revoke --stale --dry-run
uv run android-ca-updater revoke --name "ISRG Root X1" --dry-run
```

Remove `--dry-run` only after reviewing the proposed changes. `revoke` can remove user roots recorded by this tool on this computer. It checks the exact name and the fingerprint shown by Android. If the phone hides the fingerprint, use **Settings → Security → Trusted credentials → User** to inspect the certificate yourself. Menu names vary by manufacturer.

**System roots are different.** Some phones let you disable individual roots under **Trusted credentials → System** without root access. The CLI leaves these switches alone. An expired certificate, a root missing from Mozilla’s current list, and a policy cutoff for newly issued certificates have different implications. Disabling a root blocks every chain that depends on it. Keep a record of any changes so you can re-enable a root if an app stops connecting.

## What runs on the phone

Commands that read the live trust store or test HTTPS build a [small Android app](src/android_ca_updater/Probe.java) locally. This includes `fix --dry-run`. The tool installs the app temporarily and removes it on exit. A dry run leaves certificates unchanged. If the USB connection drops, check for a leftover package beginning with `org.androidca.check.p`.

The tool uses [curl’s Mozilla CA bundle](https://curl.se/ca/cacert.pem) with [certifi](https://github.com/certifi/python-certifi) as a fallback. It checks installation candidates against [Mozilla NSS policy](https://github.com/mozilla/nss/blob/master/lib/ckfw/builtins/certdata.txt). Downloads are cached for 24 hours by default. Use `--refresh` to fetch updates.

Keep the installation history in `~/.local/state/android-ca-updater/state.json` if you want to revoke roots later. The default cache is `~/.cache/android-ca-updater`. Both locations respect XDG directory settings.

## Development

```sh
uv sync --locked
uv run pytest
```

With [Task](https://taskfile.dev/) installed, run `task check` for linting, type checks, and tests, or `task audit` to check dependencies.

[MIT license](LICENSE)
