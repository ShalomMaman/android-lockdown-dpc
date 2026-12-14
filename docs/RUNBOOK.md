# Operations runbook · מדריך תפעול

Procedures for the people who look after the school tablets. Each procedure is
given in English and then in Hebrew. The commands are shared and appear once,
after both texts. For how the system is built, see
[ARCHITECTURE.md](ARCHITECTURE.md). For background on each topic, see the
linked documents.

<div dir="rtl">

נהלים לאנשים שמטפלים בטאבלטים של בית הספר. כל נוהל כתוב באנגלית ואחר כך
בעברית. הפקודות משותפות לשתי השפות ומופיעות פעם אחת, אחרי שני הטקסטים. על
מבנה המערכת: [ARCHITECTURE.md](ARCHITECTURE.md).

</div>

| # | Procedure | נוהל |
| --- | --- | --- |
| 0 | [Before you start](#0-before-you-start) | הכנה |
| 1 | [A tablet is stuck or shows an error](#1-a-tablet-is-stuck-or-shows-an-error) | טאבלט תקוע או מציג שגיאה |
| 2 | [A student found a way out](#2-a-student-found-a-way-out) | תלמיד מצא דרך לצאת |
| 3 | [Re-enroll a tablet](#3-re-enroll-a-tablet) | רישום מחדש של טאבלט |
| 4 | [Roll back a bad release](#4-roll-back-a-bad-release) | חזרה מגרסה פגומה |
| 5 | [Rotate a signing key, or the admin PIN is lost](#5-rotate-a-signing-key-or-the-admin-pin-is-lost) | החלפת מפתח חתימה, או אובדן קוד המנהל |
| 6 | [A lost or stolen tablet](#6-a-lost-or-stolen-tablet) | טאבלט שאבד או נגנב |
| 7 | [Collect a health report](#7-collect-a-health-report) | איסוף דוח תקינות |
| 8 | [Update remote-managed lab tablets](#8-update-remote-managed-lab-tablets) | עדכון טאבלטים בניהול מרחוק |

**Ground rules for every procedure**

- Never write a PIN, recovery code, keystore password or Wi-Fi password into a
  file, a ticket, a chat or a photo. Keep them in Windows Credential Manager or
  in the school's password manager. The commands below read secrets from a
  masked prompt.
- Record the case: the tablet's serial number, the app version, the time, and
  the reason text shown on screen. When you photograph the screen, never
  include a PIN, a recovery code, or the full address of a kiosk site.
- The pilot app ID is `com.example.lockdowndpc`. A production build uses its own
  ID; substitute it wherever the commands use the pilot one.

<div dir="rtl">

**כללי יסוד לכל נוהל**

- לעולם אין לרשום קוד מנהל (PIN), קוד שחזור, סיסמת keystore או סיסמת Wi-Fi
  בקובץ, בכרטיס תקלה, בצ'אט או בתמונה. שומרים אותם ב-Windows Credential
  Manager או במנהל הסיסמאות של בית הספר. הפקודות כאן קוראות סודות מהקלדה
  מוסתרת.
- מתעדים כל מקרה: מספר סידורי של הטאבלט, גרסת האפליקציה, השעה, וטקסט הסיבה
  שמוצג על המסך. בצילום מסך לא מצלמים קוד מנהל, קוד שחזור או כתובת מלאה של
  אתר הקיוסק.
- מזהה האפליקציה בפיילוט הוא `com.example.lockdowndpc`. לגרסת ייצור יש מזהה
  משלה, ויש להחליף אותו בכל מקום שבו הפקודות משתמשות במזהה הפיילוט.

</div>

---

## 0. Before you start

You need a Windows PC with `adb` (Android platform-tools) on the same network
as the tablet. Any copy of platform-tools works. If adb came bundled with
another tool, point an alias at it. Today the pilot's management path is
**wireless debugging**, so set it up on each tablet once, while you have
console access.

<div dir="rtl">

## 0. הכנה

צריך מחשב Windows עם `adb` (Android platform-tools) באותה רשת שבה נמצא
הטאבלט. כל עותק של platform-tools מתאים. אם adb הגיע כחלק מתוכנה אחרת, מגדירים
אליו כינוי (alias). כרגע ניהול הפיילוט עובר דרך **ניפוי באגים אלחוטי**
(Wireless debugging), ולכן מגדירים אותו פעם אחת בכל טאבלט, כשיש גישה לקונסולה.

</div>

```powershell
# Point "adb" at your platform-tools. Example only: a copy bundled with another
# tool (here QuestStation) works as well as the official download.
Set-Alias adb "$env:LOCALAPPDATA\QuestStation\platform-tools\adb.exe"

# Pair once (Developer options > Wireless debugging > Pair device with pairing code),
# then connect. IP and ports are shown on the tablet's Wireless debugging screen.
adb pair 192.168.1.50:37123
adb connect 192.168.1.50:41234
adb devices -l

# Keep an inventory row per tablet (needed for procedure 6).
adb shell getprop ro.serialno
adb shell getprop ro.product.model
adb shell getprop ro.build.fingerprint
adb shell dumpsys package com.example.lockdowndpc | Select-String -Pattern 'versionName|versionCode'
```

Read the admin PIN into memory without leaving it in shell history. Use the same
snippet wherever a procedure says *"read the PIN"*:

```powershell
$sec = Read-Host 'Admin PIN' -AsSecureString
$pin = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
# ... use "pin:s:$pin" in the command ...
Remove-Variable pin, sec
```

> The PIN still crosses the adb connection and is briefly visible in the
> tablet's process list. Use the shell PIN commands only on a trusted network.

---

## 1. A tablet is stuck or shows an error

**English**

1. Read the screen. The kiosk host never falls back to a launcher; it shows a
   safe error instead. The errors are: a certificate (TLS) error, site
   unavailable, renderer crashed, target unavailable, or a stored profile that
   is no longer valid (state `FAULT`).
2. Check the network first. The site errors are usually Wi-Fi or a site
   outage. Fix the network, then tap the site tile again.
3. Reboot the tablet (hold the power key, or use the reboot command below).
   Kiosk restores itself after a reboot without a PIN.
4. If the error stays, open the console with the corner gesture: **7 taps
   within 3 seconds in the top start corner** (top-right in Hebrew), then enter
   the PIN. Under *Device Health*, check **Policy verification** and **Last
   reconciliation**. Exit the kiosk and enter it again.
5. If the PIN is locked out, wait. Every wrong attempt extends the wait, which
   can reach 60 minutes. Then use the recovery code (procedure 5).
6. Collect logs (commands below) and attach them to the case.
7. Last resort: re-enroll (procedure 3). Photograph the *Administration audit
   log* first, because a reset erases it.

<div dir="rtl">

**עברית**

1. קוראים מה כתוב על המסך. מסך הקיוסק אף פעם לא חוזר למסך הבית של אנדרואיד;
   הוא מציג שגיאה בטוחה. השגיאות האפשריות: שגיאת תעודה (TLS), אתר לא זמין,
   קריסת מנוע התצוגה, יעד לא זמין, או פרופיל שמור שכבר אינו תקין (מצב `FAULT`).
2. קודם בודקים את הרשת. שגיאות אתר נובעות בדרך כלל מ-Wi-Fi או מתקלה באתר
   עצמו. מתקנים את הרשת ולוחצים שוב על אריח האתר.
3. מפעילים מחדש (לחיצה ארוכה על מקש ההפעלה, או בפקודה למטה). הקיוסק חוזר
   לבד אחרי הפעלה מחדש, בלי קוד.
4. אם השגיאה נשארת, נכנסים לקונסולה במחווה: **7 הקשות תוך 3 שניות בפינה
   העליונה בצד ההתחלה** (בעברית: למעלה מימין), ואז מקלידים את קוד המנהל.
   במסך *תקינות המכשיר* בודקים **אימות מדיניות** ו**סנכרון אחרון**. יוצאים
   מהקיוסק ונכנסים אליו שוב.
5. אם הקוד ננעל, מחכים. כל ניסיון שגוי מאריך את ההמתנה, שיכולה להגיע ל-60
   דקות. אחר כך משתמשים בקוד השחזור (נוהל 5).
6. אוספים לוגים (פקודות למטה) ומצרפים אותם לתיעוד המקרה.
7. מוצא אחרון: רישום מחדש (נוהל 3). לפני כן מצלמים את *יומן פעולות הניהול*,
   כי איפוס מוחק אותו.

</div>

```powershell
adb devices -l
adb shell dpm list-owners                       # must list com.example.lockdowndpc as Device Owner
adb shell dumpsys device_policy | Select-Object -First 40
adb shell dumpsys activity activities | Select-String -Pattern 'LockTask|ResumedActivity'
adb logcat -d -v threadtime -s KioskHost KioskController PolicyReconciliation LockdownPolicy AdminPinStore > "tablet-$(Get-Date -Format yyyyMMdd-HHmm).log"
adb reboot
```

Background: [kiosk-mode.md, Recovery](kiosk-mode.md#recovery),
[hardware-validation.md, Abort and recover](hardware-validation.md),
[provisioning.md, When provisioning fails halfway](provisioning.md#when-provisioning-fails-halfway).

---

## 2. A student found a way out

**English**

1. **Take the tablet out of use** and keep it powered on. Don't reboot it
   before you capture what is on screen.
2. Ask the student to show you the exact steps, then photograph the surface
   they reached. Write down the gesture or link they used.
3. Find what is in front, using the commands below. The `ResumedActivity` line
   names the app package that escaped. For a web escape, the `KioskHost` log
   shows the refusal reason: `external-origin`, `blocked-scheme:<scheme>` or
   `insecure-scheme:http`.
4. Close the hole on that tablet: corner gesture, PIN, exit the kiosk, enter it
   again, and confirm that `LockTask` mode is `LOCKED`.
5. Report it **privately**, through GitHub *private vulnerability reporting*
   ([SECURITY.md](../SECURITY.md)), never in a public issue. Attach the package
   name, the reason text, the Android build fingerprint and the app version.
   Do not attach PINs or full kiosk URLs.
6. The fix ships as a new release (procedure 4). A package-based escape is
   usually fixed by adding that package to `LockdownPackages.KIOSK_ESCAPE_SURFACES`.
7. Remember the boundary. The site kiosk contains *navigation*; it is not a
   network firewall. Content embedded inside an allowed site is the site's
   responsibility.

<div dir="rtl">

**עברית**

1. **מוציאים את הטאבלט משימוש** ומשאירים אותו דלוק. לא מפעילים מחדש לפני
   שמתעדים מה מוצג על המסך.
2. מבקשים מהתלמיד להראות בדיוק מה עשה, ומצלמים את המסך שאליו הגיע. רושמים את
   המחווה או הקישור שבהם השתמש.
3. מבררים מה מוצג בחזית בעזרת הפקודות למטה. שורת `ResumedActivity` מציגה את
   חבילת האפליקציה שדרכה יצא. ביציאה דרך אתר, לוג `KioskHost` מציג את סיבת
   החסימה: `external-origin`, `blocked-scheme:<scheme>` או `insecure-scheme:http`.
4. סוגרים את הפרצה בטאבלט עצמו: מחווה בפינה, קוד מנהל, יציאה מהקיוסק וכניסה
   מחדש, ואז מוודאים שמצב `LockTask` הוא `LOCKED`.
5. מדווחים **באופן פרטי**, דרך *private vulnerability reporting* ב-GitHub
   ([SECURITY.md](../SECURITY.md)), ולא ב-issue ציבורי. מצרפים את שם החבילה,
   טקסט הסיבה, טביעת גרסת אנדרואיד (build fingerprint) וגרסת האפליקציה. לא
   מצרפים קודים ולא כתובות מלאות של אתרי הקיוסק.
6. התיקון יוצא בגרסה חדשה (נוהל 4). יציאה דרך אפליקציה מתוקנת בדרך כלל
   בהוספת החבילה ל-`LockdownPackages.KIOSK_ESCAPE_SURFACES`.
7. חשוב לזכור את הגבול: קיוסק אתרים מגביל *ניווט*, הוא לא חומת אש. תוכן
   שמוטמע בתוך אתר מורשה הוא באחריות האתר.

</div>

```powershell
adb shell dumpsys activity activities | Select-String -Pattern 'LockTask|ResumedActivity'
adb logcat -d -v threadtime -s KioskHost KioskController > "escape-$(Get-Date -Format yyyyMMdd-HHmm).log"
adb shell getprop ro.build.fingerprint
adb shell dumpsys package com.example.lockdowndpc | Select-String -Pattern 'versionName|versionCode'
```

Background: [kiosk-mode.md, Security boundary](kiosk-mode.md#security-boundary),
[hardware-validation.md](hardware-validation.md) cases K-7 and K-8.

---

## 3. Re-enroll a tablet

**English**

Device Owner can only be set on a freshly reset tablet that has no accounts.
Re-enrolment therefore always **erases the tablet**.

1. If the console still opens, photograph the *Administration audit log* and
   note the kiosk profile.
2. Remove any Google or Samsung account first. Otherwise Factory Reset
   Protection will lock the tablet after the wipe.
3. Settings → Reset is blocked on a managed tablet, so wipe from **recovery
   mode**. On Galaxy tablets: power off, connect a USB cable to a PC, hold
   **Volume Up + Side key**, then choose *Wipe data/factory reset*. Other
   models use their own key combination.
4. Enrol using one of these:
   - **QR** (preferred; Android 12 and later): on the welcome screen, tap 6
     times and scan the school's provisioning QR. See
     [provisioning.md, Runbook A](provisioning.md#runbook-a--qr-enrolment-on-the-setup-wizard).
   - **adb** (fallback): finish the setup wizard **without adding any
     account**, enable Developer options and USB or wireless debugging, then
     run the commands below.
5. Set the admin PIN, store the recovery code away from the tablet, set up the
   two-site kiosk in the console, and enter the kiosk.
6. Confirm that `dpm list-owners` lists the app and that *Device Health* shows
   policy verification as verified.

<div dir="rtl">

**עברית**

אפשר להגדיר Device Owner רק בטאבלט שאופס זה עתה ושאין בו חשבונות. לכן רישום
מחדש תמיד **מוחק את הטאבלט**.

1. אם הקונסולה עדיין נפתחת, מצלמים את *יומן פעולות הניהול* ורושמים את פרופיל
   הקיוסק.
2. קודם מסירים חשבונות Google או Samsung. אחרת הגנת האיפוס (FRP) תנעל את
   הטאבלט אחרי המחיקה.
3. איפוס דרך ההגדרות חסום בטאבלט מנוהל, ולכן מוחקים ממצב **Recovery**.
   בטאבלטי Galaxy: מכבים, מחברים כבל USB למחשב, לוחצים יחד על **הגברת עוצמה +
   מקש צד**, ובוחרים *Wipe data/factory reset*. בדגמים אחרים צירוף המקשים
   שונה.
4. רושמים את הטאבלט באחת הדרכים:
   - **QR** (מועדף; Android 12 ומעלה): במסך הפתיחה מקישים 6 פעמים וסורקים את
     קוד ה-QR של בית הספר. ראו
     [provisioning.md, Runbook A](provisioning.md#runbook-a--qr-enrolment-on-the-setup-wizard).
   - **adb** (גיבוי): מסיימים את אשף ההתקנה **בלי להוסיף חשבון**, מפעילים
     אפשרויות מפתחים וניפוי באגים ב-USB או אלחוטי, ומריצים את הפקודות למטה.
5. מגדירים קוד מנהל, שומרים את קוד השחזור הרחק מהטאבלט, מגדירים בקונסולה את
   קיוסק שני האתרים ונכנסים אליו.
6. מוודאים ש-`dpm list-owners` מציג את האפליקציה, ושבמסך *תקינות המכשיר*
   אימות המדיניות מסומן כמאומת.

</div>

```powershell
# adb path. Use the signed pilot APK from the GitHub release, never a debug build.
adb install .\device-guard-pilot-v0.6.0.apk
adb shell dpm set-device-owner com.example.lockdowndpc/com.example.lockdowndpc.admin.LockdownAdminReceiver
adb shell dpm list-owners

# Initial admin PIN, 6-12 digits (read the PIN first, see section 0). The result
# bundle contains the recovery code: copy it straight into the password manager.
adb shell content call --uri content://com.example.lockdowndpc.shellpin --method set-initial --extra "pin:s:$pin"
Remove-Variable pin, sec
```

If `set-device-owner` reports existing accounts on a Samsung tablet, see the
hidden-account workaround in
[provisioning.md, Runbook B](provisioning.md#runbook-b--adb-fallback).

---

## 4. Roll back a bad release

**English**

**A downgrade is impossible by design.** Android refuses a lower
`versionCode`. The tablet also stores a replay floor and refuses any older
update file, even a validly signed one. To "roll back", you **roll forward**:
ship the previous good code under a new, higher version.

1. **Stop the spread.** On `main`, revert the metadata commit
   `Publish pilot-vX.Y.Z update metadata`, through a PR, because `main` is
   protected. Tablets that have not updated yet stay on the old version.
   Tablets that already updated ignore the older file.
2. **Make the fix.** Revert the bad change, or fix it, on a branch. Raise
   `versionCode` (and `versionName`) in `app/build.gradle.kts` above the bad
   release. Merge after CI, including the device matrix, is green.
3. **Publish.** Run *Actions → Publish Pilot Release* on `main` (command
   below). It builds, signs, verifies, runs the offline drill and opens the
   metadata PR. See
   [pilot-release-automation.md](pilot-release-automation.md#publish).
4. **Pull it onto tablets now** instead of waiting for the periodic check:
   from the console (*Check for a secure update*), or with the job command
   below.
5. If a tablet can no longer update itself (for example, it crashes on start),
   install the fixed, higher-version APK over adb. It must carry the same
   signer.

<div dir="rtl">

**עברית**

**אי אפשר להוריד גרסה, וזה מכוון.** אנדרואיד מסרב ל-`versionCode` נמוך יותר.
הטאבלט גם שומר "רצפת גרסה" ומסרב לכל קובץ עדכון ישן יותר, גם אם הוא חתום
כראוי. לכן "חזרה לגרסה קודמת" נעשית **קדימה**: מפיצים את הקוד הטוב הקודם תחת
גרסה חדשה וגבוהה יותר.

1. **עוצרים את ההתפשטות.** ב-`main` מבטלים (revert) את קומיט המטא-דאטה
   `Publish pilot-vX.Y.Z update metadata`. עושים זאת דרך PR, כי `main` מוגן.
   טאבלטים שעוד לא התעדכנו יישארו בגרסה הישנה. טאבלטים שכבר התעדכנו יתעלמו
   מהקובץ הישן.
2. **מתקנים.** מבטלים או מתקנים את השינוי הפגום בענף נפרד, ומעלים את
   `versionCode` (ואת `versionName`) בקובץ `app/build.gradle.kts` מעל הגרסה
   הפגומה. ממזגים רק אחרי ש-CI, כולל מטריצת המכשירים, עבר.
3. **מפרסמים.** מריצים ב-`main` את *Actions → Publish Pilot Release* (פקודה
   למטה). התהליך בונה, חותם, מאמת, מריץ תרגול לא מקוון ופותח PR למטא-דאטה.
   ראו [pilot-release-automation.md](pilot-release-automation.md#publish).
4. **מושכים את העדכון לטאבלטים מיד** במקום לחכות לבדיקה התקופתית: מהקונסולה
   (*בדיקת עדכון מאובטח*), או בפקודת ה-job למטה.
5. אם טאבלט כבר לא מצליח להתעדכן בעצמו (למשל קורס בעלייה), מתקינים דרך adb את
   ה-APK המתוקן בגרסה הגבוהה. הוא חייב להיות חתום באותה חתימה.

</div>

```powershell
# 1. Find the metadata commit to revert
git log --oneline -5 -- updates/pilot/latest.json

# 3. Publish from main (requires approval in the pilot-release environment)
gh workflow run publish-pilot-release.yml --ref main
gh run list --workflow publish-pilot-release.yml --limit 1

# 4. Trigger the update check now (user 0, periodic update job id)
adb shell cmd jobscheduler run -f -u 0 com.example.lockdowndpc 1146441796
adb logcat -d -v threadtime | Select-String -Pattern 'SecureUpdate|manifest-version-rollback|apk-signer-mismatch'

# 5. Manual fallback: same signer, higher versionCode
adb install -r .\device-guard-pilot-vX.Y.Z.apk
```

Background: [secure-updates.md, Bootstrap and rollback](secure-updates.md#bootstrap-and-rollback),
[update-drill.md, If the drill fails](update-drill.md#if-the-drill-fails).

---

## 5. Rotate a signing key, or the admin PIN is lost

### 5a. Admin PIN lost or forgotten

**English**

1. **You still have the recovery code.** At the console PIN prompt, enter the
   recovery code instead of the PIN. It opens a one-time reset, where you set
   a new PIN. A new recovery code is then issued: store it immediately. Each
   recovery code works only once.
2. **The PIN is known, but you want to change it**, for example after it
   leaked: use `replace` over adb (below). It also rotates the recovery code.
3. **Both the PIN and the recovery code are lost.** No back door exists, by
   design. The shell `set-initial` command refuses when a PIN already exists,
   and the shell commands do not accept recovery codes. Re-enroll the tablet
   (procedure 3).
4. If tablets share one PIN and it leaked, replace it on **every** tablet.

<div dir="rtl">

**עברית**

1. **קוד השחזור עדיין בידיכם.** במסך הקוד בקונסולה מקלידים את קוד השחזור
   במקום את הקוד. הוא פותח איפוס חד-פעמי, ובו מגדירים קוד חדש. אחר כך מונפק
   קוד שחזור חדש: שומרים אותו מיד. כל קוד שחזור עובד פעם אחת בלבד.
2. **הקוד ידוע, אבל רוצים להחליף אותו**, למשל אחרי שדלף: משתמשים ב-`replace`
   דרך adb (למטה). הפקודה מחליפה גם את קוד השחזור.
3. **גם הקוד וגם קוד השחזור אבדו.** אין דלת אחורית, וזה מכוון. פקודת
   `set-initial` מסרבת כשכבר יש קוד, ופקודות ה-shell לא מקבלות קודי שחזור.
   רושמים את הטאבלט מחדש (נוהל 3).
4. אם לכמה טאבלטים יש קוד משותף והוא דלף, מחליפים אותו **בכל** הטאבלטים.

</div>

```powershell
# Read the current PIN into $cur and the new PIN into $pin, with the section-0 snippet.
adb shell content call --uri content://com.example.lockdowndpc.shellpin --method verify --extra "pin:s:$cur"
adb shell content call --uri content://com.example.lockdowndpc.shellpin --method replace --extra "current:s:$cur" --extra "pin:s:$pin"
Remove-Variable cur, pin
# status=match/ok means success; status=locked returns remainingMillis: wait, do not retry.
```

### 5b. Rotate the APK signing key

**English**

The APK signer is the app's identity, so treat rotating it as a release of its
own, and rehearse it on one bench tablet first.

1. Rotation works only on Android 9 and later, and only through a **signing
   lineage**: the new APK must prove that the old key approved the new one.
   Without the old key there is no rotation, only re-enrolment of every
   tablet.
2. Create the lineage with the old and new keystores, then sign the release
   with both keys, as in the commands below. Read keystore passwords from
   environment variables that your password manager fills. Never type them on
   the command line.
3. Update `apkSignerSha256` in `updates/pilot/channel.json` and the release
   tooling, which today expects one signer. The signing-rotation runbook
   planned with the release-signing work (PR #128) lists every tool to change.
4. Publish as in procedure 4, then check one tablet before the rest.

<div dir="rtl">

**עברית**

חתימת ה-APK היא הזהות של האפליקציה, ולכן מתייחסים להחלפתה כגרסה בפני עצמה,
ומתרגלים אותה קודם על טאבלט ניסיון אחד.

1. ההחלפה עובדת רק מ-Android 9 ומעלה, ורק דרך **שרשרת חתימות** (signing
   lineage): ה-APK החדש צריך להוכיח שהמפתח הישן אישר את המפתח החדש. בלי
   המפתח הישן אין החלפה, יש רק רישום מחדש של כל הטאבלטים.
2. יוצרים את השרשרת בעזרת ה-keystore הישן והחדש, וחותמים את הגרסה בשני
   המפתחות, לפי הפקודות למטה. את סיסמאות ה-keystore קוראים ממשתני סביבה
   שמנהל הסיסמאות ממלא. לעולם לא מקלידים אותן בשורת הפקודה.
3. מעדכנים את `apkSignerSha256` בקובץ `updates/pilot/channel.json` ואת כלי
   ההפצה, שכרגע מצפים לחתימה אחת. מדריך החלפת החתימה שמתוכנן במסגרת עבודת
   חתימת הגרסאות (PR #128) מפרט כל כלי שצריך לשנות.
4. מפרסמים כמו בנוהל 4, ובודקים טאבלט אחד לפני כל השאר.

</div>

```powershell
# Passwords come from env vars set by your secret manager, e.g. OLD_KS_PASS, NEW_KS_PASS.
apksigner rotate --out lineage.bin `
  --old-signer --ks old.jks --ks-pass env:OLD_KS_PASS `
  --new-signer --ks new.jks --ks-pass env:NEW_KS_PASS
apksigner sign --ks old.jks --ks-pass env:OLD_KS_PASS `
  --next-signer --ks new.jks --ks-pass env:NEW_KS_PASS `
  --lineage lineage.bin --rotation-min-sdk-version 28 --out app-rotated.apk app-release-unsigned.apk
apksigner verify --print-certs -v app-rotated.apk
```

### 5c. Rotate the update-metadata key

**English**

**No rehearsed procedure exists yet.** This is a known gap. The tablet trusts
only the public key compiled into the installed app. The safe order is:

1. Generate a new offline key with the `openssl` commands in
   [secure-updates.md, Build configuration](secure-updates.md#build-configuration).
2. Ship a release that **embeds the new public key**. Its `latest.json` must
   still be signed with the **old** key, because that is the only key the
   tablets trust.
3. Once every tablet runs that release, sign later updates with the new key.
   Then destroy the old key.

If the old metadata key leaks, the risk is limited. An attacker could only
point tablets at an APK that is still signed by the APK key and has a higher
version. Rotate it anyway, and watch `latest.json` on `main`.

<div dir="rtl">

**עברית**

**עדיין אין נוהל מתורגל לכך.** זה פער ידוע. הטאבלט סומך רק על המפתח הציבורי
שמוטמע באפליקציה המותקנת. הסדר הבטוח:

1. מייצרים מפתח חדש לא מקוון, בעזרת פקודות `openssl` שב-
   [secure-updates.md](secure-updates.md#build-configuration).
2. מפיצים גרסה **שמוטמע בה המפתח הציבורי החדש**. את קובץ `latest.json` שלה
   עדיין חותמים במפתח **הישן**, כי רק בו הטאבלטים סומכים.
3. כשכל הטאבלטים מריצים את הגרסה הזו, חותמים את העדכונים הבאים במפתח החדש,
   ואז משמידים את המפתח הישן.

דליפה של מפתח המטא-דאטה הישן היא סיכון מוגבל: תוקף יכול רק להפנות טאבלטים
ל-APK שעדיין חתום במפתח ה-APK ובגרסה גבוהה יותר. בכל זאת מחליפים את המפתח,
ועוקבים אחרי `latest.json` ב-`main`.

</div>

The remote-management keys (fleet root, policy, server and device keys) are not
active in the pilot. Their procedures are in
[remote-v1-runbooks.md](remote-v1-runbooks.md#revoke-access-or-a-key).

---

## 6. A lost or stolen tablet

**English**

**The pilot has no remote lock or wipe.** The remote-management design keeps
those for later, and remote management is switched off. What stays in force on
a missing tablet: the kiosk survives reboot, *Settings → Reset* and safe mode
are blocked, and the PIN lockout survives reboot. A thief can still wipe the
tablet from recovery mode, and after that the app is gone. No factory reset
protection policy is configured.

1. Record it now: the serial number and model from your inventory (section 0),
   who had the tablet last, and when and where it was seen.
2. Report it to the school office and, if stolen, to the police, with the
   serial number.
3. Contain the secrets the tablet held:
   - If the tablets share one admin PIN, replace it on all the other tablets
     (procedure 5a).
   - If the tablet was enrolled with the school Wi-Fi password, consider
     changing that password.
   - Sign the student accounts used on the kiosk sites out of all sessions,
     from each site's own admin page, because the WebView keeps cookies.
4. Mark the tablet *lost* in the inventory. If it comes back, treat it as
   untrusted: re-enroll it (procedure 3) before giving it to a student.

<div dir="rtl">

**עברית**

**בפיילוט אין נעילה או מחיקה מרחוק.** תכנון הניהול מרחוק דוחה אותן להמשך,
והניהול מרחוק כבוי. מה שנשאר בתוקף בטאבלט חסר: הקיוסק שורד הפעלה מחדש, איפוס
דרך ההגדרות ומצב בטוח חסומים, ונעילת הקוד שורדת הפעלה מחדש. גנב עדיין יכול
למחוק את הטאבלט ממצב Recovery, ואז האפליקציה נעלמת. מדיניות הגנת איפוס (FRP)
לא מוגדרת.

1. מתעדים מיד: מספר סידורי ודגם מרשימת המלאי (סעיף 0), אצל מי הטאבלט היה
   לאחרונה, ומתי ואיפה נראה.
2. מדווחים למזכירות, ובגניבה גם למשטרה, עם המספר הסידורי.
3. מצמצמים את הסודות שהיו על הטאבלט:
   - אם לטאבלטים יש קוד מנהל משותף, מחליפים אותו בכל שאר הטאבלטים (נוהל 5a).
   - אם הטאבלט נרשם עם סיסמת ה-Wi-Fi של בית הספר, שוקלים להחליף אותה.
   - מנתקים את חשבונות התלמידים שבשימוש באתרי הקיוסק מכל ההתחברויות, דרך דף
     הניהול של כל אתר, כי ה-WebView שומר עוגיות.
4. מסמנים את הטאבלט כ*אבוד* ברשימת המלאי. אם הוא חוזר, לא סומכים עליו: רושמים
   אותו מחדש (נוהל 3) לפני שמחזירים אותו לתלמיד.

</div>

```powershell
# Inventory check for a tablet that came back, before re-enrolling it:
adb shell getprop ro.serialno
adb shell dpm list-owners
```

---

## 7. Collect a health report

**English**

The full health report lives in the console. It never leaves the tablet by
itself, and there is no adb command that exports it.

1. Open the console (corner gesture and PIN), then *Device Health*.
2. Check these fields first: **Policy verification** must read *verified
   against the platform*. Under **Last reconciliation**, check the result,
   the time and the trigger. Anything the app could not prove shows as
   *unverified*, never as healthy, and proof older than 7 days counts as
   unverified.
3. **Export** copies a redacted report to the clipboard, and the export is
   audited. On a kiosk tablet there is usually nowhere to paste it, so
   photograph each section instead. Never photograph a PIN.
4. Add the adb evidence bundle below. It needs no PIN and contains no secrets.
   Attach the folder to the case.

<div dir="rtl">

**עברית**

דוח התקינות המלא נמצא בקונסולה. הוא לא יוצא מהטאבלט מעצמו, ואין פקודת adb
שמייצאת אותו.

1. פותחים את הקונסולה (מחווה בפינה וקוד מנהל), ואז *תקינות המכשיר*.
2. קודם בודקים את השדות האלה: **אימות מדיניות** צריך להראות *מאומת מול
   המערכת*. תחת **סנכרון אחרון** בודקים את התוצאה, השעה והגורם. כל מה
   שהאפליקציה לא הצליחה להוכיח מוצג כ*לא מאומת*, אף פעם לא כתקין, והוכחה
   שעברו עליה יותר מ-7 ימים נחשבת לא מאומתת.
3. **ייצוא** מעתיק דוח מצונזר ללוח, והייצוא נרשם ביומן. בטאבלט קיוסק בדרך כלל
   אין איפה להדביק אותו, ולכן מצלמים כל חלק במקום זאת. לעולם לא מצלמים קוד.
4. מוסיפים את חבילת הראיות של adb למטה. היא לא דורשת קוד ואין בה סודות.
   מצרפים את התיקייה לתיעוד המקרה.

</div>

```powershell
$dir = "health-$(adb shell getprop ro.serialno)-$(Get-Date -Format yyyyMMdd-HHmm)".Trim()
New-Item -ItemType Directory -Force $dir | Out-Null
adb shell getprop ro.build.fingerprint                               > "$dir\build.txt"
adb shell dumpsys package com.example.lockdowndpc | Select-String 'versionName|versionCode|enabled=' > "$dir\app.txt"
adb shell dpm list-owners                                            > "$dir\owners.txt"
adb shell dumpsys device_policy                                      > "$dir\device_policy.txt"
adb shell dumpsys user                                               > "$dir\user_restrictions.txt"
adb shell dumpsys activity activities | Select-String 'LockTask|ResumedActivity' > "$dir\lock_task.txt"
adb logcat -d -v threadtime -s KioskHost KioskController PolicyReconciliation LockdownPolicy MaintenanceGuard > "$dir\logcat.txt"
```

Background: [provisioning.md, Prove Device Owner took effect](provisioning.md#prove-device-owner-took-effect).

---

## 8. Update remote-managed lab tablets

**English**

Tablets enrolled with a **channel-enabled** remote-test APK
(`il.co.shalommaman.deviceguard.remotetest`) update over the air, with no
factory reset. A tablet enrolled with an APK built without the channel cannot
update: it needs one more factory reset onto a channel-enabled APK. The full
procedure, settings and hosting are in
[secure-updates.md, Remote-test channel](secure-updates.md#remote-test-channel).

1. **Build N+1** with the same remote-test keystore, signer pin and channel
   settings as the enrolment APK, and a higher
   `DEVICE_GUARD_REMOTE_TEST_VERSION_CODE`. Verify it with
   `tools/verify_pilot_apk.py`.
2. **Upload the APK** under a new name in `updates/remotetest/apk/` on the
   device host. Never overwrite an APK that is already published.
3. **Sign the manifest** with `tools/publish_update.py --remote-test` and the
   channel key. Pass the current `manifest.json` as `--previous-manifest`: it
   refuses a versionCode that is not higher. Bind it with
   `verify_pilot_apk.py --manifest`.
4. **Replace `manifest.json`** atomically (temporary name, then `mv`), and read
   it back through the public URL.
5. **Pull it onto a tablet** with the adb command below, or wait for the daily
   check. Remote-enrolled tablets are always in the `general` ring: they install
   no earlier than 24 hours after signing. Before then a check reports
   `DEFERRED`. If a fleet policy turned `app_stores_and_installers` on, no update
   can install. Turn it off for the update and back on afterwards
   ([remote-management.md, section 10](remote-management.md)).
6. **Bad release:** put the previous `manifest.json` back, then roll forward
   with a higher versionCode. A downgrade is impossible (procedure 4).

If the build stops with "cannot install this APK as an update", it is using the
wrong keystore. Do not pin the new certificate. Find the keystore that signed
the enrolled APK. A new signer means re-enrolling every tablet.

<div dir="rtl">

**עברית**

טאבלטים שנרשמו עם APK של remote-test **שיש בו ערוץ עדכון**
(`il.co.shalommaman.deviceguard.remotetest`) מתעדכנים באוויר, בלי איפוס יצרן.
טאבלט שנרשם עם APK בלי ערוץ לא יכול להתעדכן, וצריך עוד איפוס יצרן אחד אל APK
עם ערוץ. הנוהל המלא, ההגדרות והאחסון:
[secure-updates.md, Remote-test channel](secure-updates.md#remote-test-channel).

1. **בונים את N+1** עם אותו keystore של remote-test, אותו signer pin ואותן
   הגדרות ערוץ כמו ה-APK של הרישום, ועם `DEVICE_GUARD_REMOTE_TEST_VERSION_CODE`
   גבוה יותר. מאמתים עם `tools/verify_pilot_apk.py`.
2. **מעלים את ה-APK** בשם חדש לתיקייה `updates/remotetest/apk/` בשרת המכשירים.
   אף פעם לא דורסים APK שכבר פורסם.
3. **חותמים את ה-manifest** עם `tools/publish_update.py --remote-test` ומפתח
   הערוץ. מעבירים את `manifest.json` הנוכחי ב-`--previous-manifest`: הכלי מסרב
   ל-versionCode שאינו גבוה ממנו. קושרים אותו ל-APK עם
   `verify_pilot_apk.py --manifest`.
4. **מחליפים את `manifest.json`** באופן אטומי (שם זמני ואז `mv`). קוראים אותו
   בחזרה מהכתובת הציבורית.
5. **מושכים לטאבלט** בפקודת adb למטה, או מחכים לבדיקה היומית. טאבלטים
   שנרשמו מרחוק נמצאים תמיד בטבעת `general`: ההתקנה מתחילה רק 24 שעות אחרי
   החתימה. לפני כן הבדיקה מדווחת `DEFERRED`. אם מדיניות צי הפעילה את
   `app_stores_and_installers`, שום עדכון לא יותקן. מכבים אותה לזמן העדכון
   ומדליקים אחריו
   ([remote-management.md, סעיף 10](remote-management.md)).
6. **גרסה פגומה:** מחזירים את `manifest.json` הקודם, ואז מתקדמים עם versionCode
   גבוה יותר. אי אפשר להוריד גרסה (נוהל 4).

אם הבנייה נעצרת עם "cannot install this APK as an update", היא משתמשת ב-keystore
הלא נכון. לא מצמידים את התעודה החדשה. מוצאים את ה-keystore שחתם על ה-APK
הרשום. חתימה חדשה פירושה רישום מחדש של כל הטאבלטים.

</div>

```powershell
# 5. Trigger the update check now (user 0, periodic update job id)
adb shell cmd jobscheduler run -f -u 0 il.co.shalommaman.deviceguard.remotetest 1146441796
adb logcat -d -v threadtime | Select-String -Pattern 'SecureUpdate|manifest-version-rollback|apk-signer-mismatch'

# Signer of the enrolled APK, to compare with DEVICE_GUARD_REMOTE_TEST_APK_SIGNER_SHA256
keytool -list -v -alias remote-test -storepass android -keystore $env:DEVICE_GUARD_REMOTE_TEST_KEYSTORE | Select-String 'SHA256:'
```

Background: [secure-updates.md, Remote-test channel](secure-updates.md#remote-test-channel).

---

*Keep this runbook in step with the code. When a procedure changes, update both
languages in the same PR.*

<div dir="rtl">

*יש לשמור את המדריך מעודכן מול הקוד. כשנוהל משתנה, מעדכנים את שתי השפות באותו
PR.*

</div>
