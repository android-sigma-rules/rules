# Android SIGMA Rules

The first open SIGMA-compatible detection rule set for Android mobile security.

## What is this?

SIGMA rules for detecting threats on Android devices — stalkerware, banking trojans, RATs, mercenary spyware, and device misconfiguration. Rules are evaluated on-device by [AndroDR](https://github.com/yasirhamza/AndroDR) or can be converted for SIEM use.

## Rule format

Standard SIGMA YAML with `product: androdr`:

```yaml
title: Sideloaded app with system-impersonating name
id: androdr-016
status: production
logsource:
    product: androdr
    service: app_scanner
detection:
    selection_untrusted:
        is_system_app: false
        from_trusted_store: false
    selection_name:
        app_name|contains:
            - System
            - Google
    condition: selection_untrusted and selection_name
level: high
remediation:
    - "Uninstall unless you specifically installed it."
```

## Services

| Service | What it scans |
|---------|--------------|
| `app_scanner` | Installed app metadata (packages, permissions, certs) |
| `device_auditor` | Device security posture (ADB, bootloader, patch level) |
| `dns_monitor` | DNS queries intercepted by local VPN |

## Field vocabulary

### `service: app_scanner`

| Field | Type | Description |
|-------|------|-------------|
| `package_name` | String | Android package name |
| `app_name` | String | Display name |
| `cert_hash` | String | SHA-256 of signing cert |
| `is_system_app` | Boolean | FLAG_SYSTEM set |
| `from_trusted_store` | Boolean | Play Store / Galaxy Store |
| `installer` | String | Installer package name |
| `is_sideloaded` | Boolean | Untrusted source |
| `permissions` | List | Dangerous permissions |
| `surveillance_permission_count` | Int | Count of surveillance perms |
| `has_accessibility_service` | Boolean | Declares AccessibilityService |
| `has_device_admin` | Boolean | Declares DeviceAdminReceiver |

### `service: device_auditor`

| Field | Type | Description |
|-------|------|-------------|
| `check_id` | String | Check identifier |
| `adb_enabled` | Boolean | USB debugging on |
| `screen_lock_enabled` | Boolean | Lock configured |
| `patch_age_days` | Int | Days since patch |
| `bootloader_unlocked` | Boolean | Bootloader unlocked |

### `service: dns_monitor`

| Field | Type | Description |
|-------|------|-------------|
| `domain` | String | Queried domain |
| `is_blocked` | Boolean | Blocked by IOC list |

## Contributing

1. Fork this repo
2. Add a rule YAML in the appropriate `service/` directory
3. Follow the naming convention: `androdr_NNN_short_description.yml`
4. Tag with MITRE ATT&CK techniques
5. Submit a PR

Any edit to `ioc-data/*.yml` must also regenerate `ioc-data.sha256`. CI fails if the manifest is stale; app versions that verify the manifest drop files whose hashes do not match. Regenerate it with:

```bash
for f in $(ls ioc-data/*.yml | sort); do printf '%s  %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$f"; done > ioc-data.sha256
```

An `ioc-data` entry checked by hand (its reference is a PDF, or could not be fetched) carries a record of who checked it, inside the entry or directly above it:

```yaml
    # verified manually: <who>, <YYYY-MM-DD>, <how, e.g. pdftotext>
```

`validate-ioc-data.py` rejects a malformed record and a PDF reference without one.

## Publishing (signed releases)

Every change to delivered content (the rules listed in `rules.txt`, `ioc-data/*.yml`, and the
two manifests) ships only with a `release.json` signed by the maintainer's hardware key. The
AndroDR app refuses unsigned, tampered or older releases.

One-time setup: install the trusted signing tool from main. Never run the copy inside the
repo; the tool refuses to.

    mkdir -p ~/.local/share/androdr-signing && for f in scripts/sign-release.py validation/release_index.py; do git show origin/main:$f > ~/.local/share/androdr-signing/$(basename $f); done

To sign, on the PR branch, after reviews pass and rebased on main, naming the commit the
reviews approved (the full sha, or at least its first 12 characters):

    python3 ~/.local/share/androdr-signing/sign-release.py --repo . --expect-head <reviewed sha>

The tool fetches origin first and refuses unless `HEAD` is that commit, so a push made after
the review cannot be signed by accident. Read the summary (HEAD, version, and every changed
file vs main with exact added/deleted line counts and mode changes), type `y`, then use the
fingerprint or PIN.

Rules:
- Sign last. Re-sign after any rebase.
- Only touch the key for a signing you started.
- If signed content turns out bad, publish a fresh signed release immediately (a re-sign
  with no content change is enough).

On the device, a refused release fails closed and is recorded per feed. The app emits two
facts on its `device_auditor` record: `intel_integrity_failure_ms` (how long an invalid
signature, rollback or release mismatch has been re-observed) and `intel_critical_failure_ms`
(how long a critical feed has been failing in any way since its last success).
`device_auditor/androdr_114_intel_integrity.yml` owns the policy: it fires at 1 hour of
integrity failure (long enough to outlast the CDN's per-file caching right after a publish) or
36 hours of any failure (three missed 12-hour refreshes).

CI (`Validate rules.sha256 manifest`) re-verifies the signature against the signing keys on
main. It catches mistakes, not a hostile PR. The security boundary is the keys built into
the app.

There are two keys: primary (fingerprint) and backup (PIN), both listed in
`validation/allowed_signers` and both built into the app. Adding or removing a key is a PR
signed by an existing key, plus an AndroDR app release.

### Key rotation runbook

- **Primary lost or broken.** Sign the next release with the backup key (PIN):
  `--key ~/.ssh/id_ed25519_sk_androdr_release_backup`. Every installed app already trusts it,
  so publishing continues with no app release. Then rotate (next item) so you have two keys
  again.
- **Adding a key (rotation).** Order matters, because installed apps only trust the keys
  built into them:
  1. Ship an AndroDR app release that trusts the new key (alongside a key you still hold).
  2. Keep signing with a key that both old and new app versions trust until the fleet has
     updated. Never sign with a key only the new app trusts early: every older install would
     refuse that release and stay on its last content.
  3. Only then add the new key to `validation/allowed_signers` (a PR signed by an existing
     key) and, later, drop the retired key from the app.
- **Both keys lost.** No release can be signed that existing installs accept. They keep the
  last content they verified (spec 5.7: a key change needs an app release). Publish an app
  release with new keys; content updates resume only for installs that take it.

## License

CC-BY-4.0

`ioc-data/trackers.yml` is the exception: it is a normalised mirror of the
[Exodus Privacy](https://exodus-privacy.eu.org) tracker database (plus a few
entries of AndroDR's own, described below), which is
licensed under the [Open Database License 1.0](https://opendatacommons.org/licenses/odbl/1-0/)
(ODbL-1.0). Derived copies stay under ODbL-1.0 with attribution to Exodus
Privacy. The file is regenerated by `validation/mirror-exodus-trackers.py` as a
step of AndroDR's `/update-rules` (`full`, or `source trackers`) and reviewed as
one change from the output of `validation/summarize-tracker-changes.py`. It is
never edited by hand; a signature that is too broad is fixed by adding the host
to `validation/first_party_hosts.txt` (network signatures) or the package to
`validation/common_packages.txt` (code signatures) and running the refresh
again. The mirror sets aside what breaks a limit in `validation/tracker_guards.py`
and the validator refuses it, so every name, website and signature the summary
prints is printed whole.

Exodus does not list every kind of SDK the privacy scan should name
(residential-proxy SDKs, for example). Those entries are AndroDR's own: they are
kept in `validation/tracker-supplement.yml`, carry ids from 900001, and are
appended to `ioc-data/trackers.yml` by the mirror on every run, so a refresh
never loses them. To add or change one, edit the supplement and regenerate
`ioc-data/trackers.yml` and `ioc-data.sha256` in the same pull request (the
tests fail if the two disagree); `/update-rules` refreshes Exodus's part only.
As part of the combined file they are distributed under ODbL-1.0 too.
