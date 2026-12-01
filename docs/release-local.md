# Local release fallback

**Use it only when GitHub Actions is unavailable.** The normal path is still
`Actions → Publish Pilot Release` ([pilot-release-automation.md](pilot-release-automation.md)).
This tool implements [ADR 44](adr/0044-local-release-fallback.md).

`tools/release_local.py` runs the same gates as the workflow, with the same
tools and in the same order:

1. keystore identity;
2. `pilotChannelRelease`: tests, lint, the signed APK and the channel checks;
3. the release plan, and a refusal of any existing release, tag or metadata branch;
4. signing the envelope and verifying it independently;
5. the offline in-place update drill;
6. a draft release;
7. the metadata PR, with the metadata-only check and `local-verified`;
8. publishing the release;
9. merging the metadata and reading it back from `main`.

A test (`tools/test_release_local.py`) fails if the tool and the workflow stop
calling the same release tools.

## Where the keys live

- **Windows:** Credential Manager holds them as generic credentials, protected
  with DPAPI for this user on this machine, under
  `DeviceGuard/pilot-release/*`.
- **macOS:** the Keychain holds them as generic passwords, with service
  `DeviceGuard/pilot-release`.
- **Never in a file at rest.** During one run, Gradle and openssl need files.
  The tool writes the keystore and the PEM to a fresh private temp folder,
  deletes the PEM right after signing, and overwrites and deletes the folder in
  a `finally` block. This matches what the workflow does on its ephemeral
  runner.
- The tool refuses to run if any entry is missing.

## One-time owner step: import the keys

Only the owner does this, on their own machine and never inside a chat
session. You need the same pilot keystore and encrypted metadata PEM as the
`pilot-release` environment secrets, from your offline backup.

```powershell
powershell -ExecutionPolicy Bypass -File tools\release-local.ps1 -ImportKeys -Keystore <path-to-pilot.keystore> -MetadataKey <path-to-pilot-update.pem>
```

```bash
tools/release-local.sh --import-keys <path-to-pilot.keystore> <path-to-pilot-update.pem>
```

The tool asks for the keystore password, the key alias, the key password and the
metadata passphrase. Afterwards, delete the source files unless they are your
offline backup. To check that the entries are present:
`tools\release-local.ps1 -CheckKeys` or `tools/release-local.sh --check-keys`.

## Releasing

1. Bump `versionCode` and `versionName` and merge the bump to `main`, as
   usual.
2. On a clean checkout of the current `main`, run
   `tools\release-local.ps1 -DryRun` first. It runs every gate and publishes
   nothing.
3. Run `tools\release-local.ps1 -Notes "..."` (or `tools/release-local.sh`).
   The release notes record that the build was local, on which machine, and the
   source commit.
4. When Actions is available again, run `Android CI` on `main`.

## בעברית

**משתמשים בזה רק כש-GitHub Actions לא זמין.** הדרך הרגילה נשארת ה-workflow
`Publish Pilot Release`. הכלי `tools/release_local.py` מריץ את אותן בדיקות, עם
אותם כלים ובאותו סדר. בדיקה אוטומטית נכשלת אם הכלי וה-workflow מתחילים לקרוא
לכלים שונים.

**איפה המפתחות:**
- ב-Windows: ב-Credential Manager, מוגנים ב-DPAPI למשתמש הזה על המחשב הזה.
- ב-macOS: ב-Keychain.
- **אף פעם לא בקובץ קבוע.** בזמן ריצה הם נכתבים לתיקייה זמנית פרטית, שנמחקת בסוף
  בכל מקרה, בדיוק כמו בשרת החד-פעמי של ה-workflow.
- אם חסר מפתח, הכלי מסרב לרוץ.

**צעד חד-פעמי של הבעלים:** מייבאים את ה-keystore ואת קובץ ה-PEM המוצפן מהגיבוי
הלא-מקוון, עם `tools\release-local.ps1 -ImportKeys -Keystore <...> -MetadataKey <...>`.
הכלי מבקש את הסיסמאות. אחר כך מוחקים את קובצי המקור, אלא אם הם הגיבוי. עושים
את זה רק על המחשב שלך, ואף פעם לא בתוך שיחה.

**שחרור:**
1. קודם `-DryRun`, שמריץ את כל השערים ולא מפרסם כלום.
2. אחר כך מריצים בלעדיו.
3. כש-Actions חוזר, מריצים `Android CI` על `main`.
