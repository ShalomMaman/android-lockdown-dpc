# Update metadata expiry

`updates/pilot/latest.json` is a signed envelope with an `expiresAt` time
(30 days by default, set by `tools/publish_update.py --valid-for-hours`).
Devices refuse an expired envelope, so a device that has not yet installed the
advertised version stops updating once it expires. Nothing on the device
announces this.

## Early warning

- The scheduled workflow [`metadata-expiry.yml`](../.github/workflows/metadata-expiry.yml)
  runs daily. When fewer than 10 days remain (or the envelope is unreadable or
  already expired) it fails and opens one issue titled
  "Pilot update metadata expires soon". GitHub also e-mails the owner about the
  failed scheduled run.
- Android CI prints the remaining lifetime on every run as a non-blocking
  warning, so ordinary pull requests are never failed by the calendar.
- Check by hand at any time:

  ```bash
  python3 tools/check_metadata_expiry.py --manifest updates/pilot/latest.json --min-days 10
  ```

## Renewal

Renewal needs the metadata signing key, which stays outside the repository, so
it cannot be fully automated. Pick one:

1. **Publish the next pilot release** through the protected workflow
   ([pilot release automation](pilot-release-automation.md)). Its new envelope
   starts a fresh validity period. Preferred whenever a release is due anyway.
2. **Re-sign the envelope for the current APK** on a trusted machine with the
   offline metadata key:

   ```bash
   curl -fL -o current.apk "<apkUrl from the current envelope>"
   python3 tools/publish_update.py --apk current.apk \
     --apk-url "<same apkUrl>" \
     --expected-package com.example.lockdowndpc \
     --expected-signer-sha256 "$(python3 -c 'import json;print(json.load(open("updates/pilot/channel.json"))["apkSignerSha256"])')" \
     --private-key /secure/offline/device-guard-pilot-update.pem \
     --expected-metadata-key-sha256 c83816c000a61a600d90b8d4dab4a63aa27585292d605938ba8104b6559955cc \
     --key-passphrase-env DEVICE_GUARD_UPDATE_KEY_PASSWORD \
     --output updates/pilot/latest.json --force
   python3 tools/check_metadata_expiry.py --manifest updates/pilot/latest.json
   ```

   Verify the APK's SHA-256 and size against the old envelope before signing,
   then open a PR with only `updates/pilot/latest.json`. The version is
   unchanged, so devices that are already current are unaffected and lagging
   devices can update again.

Close the reminder issue once the renewed envelope is merged.
