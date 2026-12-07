# Student documentation and staff insights (תיק עבודות ותובנות לצוות)

**Status: Proposed design. Docs only; nothing here is built.** Each slice in
[section 11](#11-phased-plan) is one future PR, reviewed on its own.

**Pending owner decision: whether to record children's voices at all.** Voice is off by
default and every other feature works fully without it (sections 5.3 and 11).
A privacy review of this document is folded in; see [Review changes](#review-changes).

<div dir="rtl">

## סיכום לבעלים (עמוד אחד)

**מה רוצים להשיג.** הטאבלטים בכיתה כבר נעולים לשני אתרי הלמידה. אנחנו רוצים
שהם יעזרו גם לצוות: שילד יוכל לשמור עבודה שעשה, שהמורה תשמע איך ילד קורא
היום לעומת לפני חודש, ושהצוות יקבל תמונה פשוטה של השימוש בכיתה.

**מה ממליצים לבנות קודם (שלושת הדברים החשובים):**

1. **מקליט קריאה בקול: ממתין להחלטת הבעלים אם להקליט קול של ילדים בכלל.**
   קול של ילד קרוב למידע ביומטרי, ולכן הוא כבוי כברירת מחדל, דורש הסכמה
   נפרדת של ההורים והערכת השפעה על פרטיות לפני בנייה. כל שאר התכנון עובד
   במלואו גם בלי קול: ציור, מסך סקירה ותמונת שימוש.
2. **מסך סקירה למורה.** מאחורי קוד, המורה רואה את מה שנשמר (ושומעת, אם יוחלט
   להקליט), מוחקת או מסמנת "לשמור", ואפשר להוציא את הכול למחשב שלכם בפקודה
   אחת. הייצוא מוצפן ופג תוקף אחרי זמן שתקבעו.
3. **תמונת שימוש לכיתה.** כמה זמן הכיתה הייתה בכל אתר, כמה ילדים השתמשו
   היום. בברירת מחדל רק מספרים כלליים לכיתה, בלי ילד מסוים.

לפני אלה צריך שני יסודות: **בחירת דמות** (כל ילד בוחר את החיה שלו מתוך
תמונות, בלי סיסמה ובלי שם בטאבלט) ו**כספת מוצפנת** בטאבלט שנמחקת לפי
הכללים.

**מה ממליצים לא לבנות:**

- **"הראה למורה" שמצלם את המסך.** צילום מסך של אתר יכול להכיל מידע על ילדים
  אחרים, וזה בדיוק "תוכן גלישה" שאסור לאסוף. המורה גם נמצאת בכיתה.
- **צ'ק־אין מצב רוח.** זה מידע רגיש על ילדים. אם ילד מסמן שהוא עצוב, מישהו
  חייב לטפל בזה, וטאבלט לא יכול. לא בונים, לפחות לא בלי היועצת.
- **שליחת סיכום בוואטסאפ או בטלגרם מהטאבלט.** המידע היה יוצא למערכות שאינן
  של בית הספר. הסיכום יגיע למייל או למערכת של בית הספר, או יוצג אצלכם במחשב.

**פרטיות, בקצרה:**

- הכול **כבוי** עד שמדליקים. כל דבר הוא מתג, עם ברירת מחדל זהירה.
- בטאבלט אין שמות. רק "דמות 7". הרשימה מי זה דמות 7 נשארת אצל הצוות.
- ילד בלי **אישור הורים** יכול לצייר, אבל שום דבר לא נשמר אחרי שסוגרים.
  אישור ניתן לכל ילד בנפרד ורק על ידי מנהל (קוד מנהל, לא קוד מורה). מורה יכולה
  רק לבטל אישור, ומיד, לפי בקשת הורים. להקלטת קול נדרש אישור נפרד.
- ילד רואה בטאבלט רק את מה ששמר בשיעור הנוכחי. עבודות קודמות גלויות לצוות
  בלבד, ומחיקה של ילד מחכה לאישור הצוות.
- אין צילום פנים (המצלמה האחורית בלבד, ואם יש פנים בתמונה היא לא נשמרת), אין
  מיקום, ואין שמירה של מה שקורה באתרים.
- הכול **מוצפן** בטאבלט, **נמחק** בסוף שיעור (אלא אם בחרתם אחרת) ותמיד אחרי
  30 יום (או זמן אחר שתבחרו). כל פעולה נרשמת ביומן.
- המידע נשאר בטאבלט או במערכת של בית הספר. **השרת שלנו לא יכול להדליק
  שום דבר מזה**, בדיוק כמו בכל שאר המעקה.

**מה צריך מהצוות:** לאסוף אישורי הורים (ואישור נפרד להקלטת קול, רק אם יוחלט
להקליט), לשמור את רשימת הדמויות, להחליט כמה זמן לשמור עבודות, ואם רוצים שהעבודות יגיעו אוטומטית לדרייב או לאתר שלהם,
לבנות "תיבת דואר" פשוטה לפי מפרט שנכתוב. עד אז, ייצוא ידני.

**מאמץ משוער:** כ־6 בקשות שינוי (PR) עד הגרסה הראשונה, בערך 3–4 שבועות
עבודה. שאלות פתוחות לצוות בסעיף 12.

</div>

---

## Contents

1. [Goals, non-goals and constraints](#1-goals-non-goals-and-constraints)
2. [Ideas evaluated](#2-ideas-evaluated)
3. [The chosen design in one picture](#3-the-chosen-design-in-one-picture)
4. [Identity without passwords](#4-identity-without-passwords)
5. [Learning journal and the reading recorder](#5-learning-journal-and-the-reading-recorder)
6. [Teacher review, staff PIN and manual export](#6-teacher-review-staff-pin-and-manual-export)
7. [Staff insights and the weekly digest](#7-staff-insights-and-the-weekly-digest)
8. [Storage, retention and deletion](#8-storage-retention-and-deletion)
9. [Switches: console, policy document, QR](#9-switches-console-policy-document-qr)
10. [Authority, ADR 43 and threats](#10-authority-adr-43-and-threats)
11. [Phased plan](#11-phased-plan)
12. [Open questions for the staff](#12-open-questions-for-the-staff)
13. [Privacy and legal checklist](#13-privacy-and-legal-checklist)
- [Appendix A: Upload contract (draft)](#appendix-a-upload-contract-draft)
- [Appendix B: Audit events](#appendix-b-audit-events)
- [Review changes](#review-changes)

---

## 1. Goals, non-goals and constraints

### Goals

- Give a child a **two-tap way to keep evidence of their own work**: a drawing,
  a photo of a worksheet, a recording of reading aloud.
- Let staff **hear reading progress over weeks** without changing the sites.
- Give staff a **simple, aggregated picture of use** per class, site and app tile.
- Do all of it as **opt-in switches** with conservative defaults, on the
  existing architecture: console, local policy document, QR, audit log.

### Non-goals

- Grading, assessment or any automated judgement of a child (no speech scoring,
  no "reading level" computed on the device).
- Reading, recording or summarising what happens **inside** the two sites.
- A cloud service run by this project for student data.
- Changing maakav-lemida.com, kidumlemida.com or their Supabase. We do not
  control them; every integration is a contract the staff can adopt later.

### Constraints carried from the existing design

| Constraint | Source | Consequence here |
| --- | --- | --- |
| No `JavascriptInterface`, ever | [kiosk-mode.md, WebView configuration](kiosk-mode.md#single-site-kiosk) | The sites cannot talk to the journal, and the journal cannot read the sites. Integration is server-to-server only. |
| Camera, microphone and location requests from pages are refused | [provisioning.md, What students see](provisioning.md#what-students-see-in-a-site-kiosk) | Stays true. Capture is done by Device Guard's own native screens, never by a page. |
| Lock task holds only Device Guard plus app tiles | [kiosk-mode.md, App tiles](kiosk-mode.md#app-tiles) | The journal is a screen of the kiosk host, not a separate app. No system camera or recorder app is ever launched (they are escape surfaces). |
| The server never gains authority to loosen policy | [ADR 43](remote-v1-adr.md) | Every switch that collects more, keeps longer or sends further is a loosening and needs the local PIN or an offline signature (section 10). |
| Classroom switches are local, with a default, in console + document + QR | [provisioning.md, Classroom switches](provisioning.md#classroom-switches) | The new `portfolio` section follows the `classroom` pattern exactly. |
| Session reset clears the kiosk between students | same | Portfolio data and the chosen identity are cleared by the same trigger (section 8). |
| Telemetry excludes browsing content, screenshots, location | [remote-v1-security.md, Data and audit](remote-v1-security.md#data-and-audit) | Insights count foreground time per tile only; never a URL path, never a screenshot. |

---

## 2. Ideas evaluated

| # | Idea | Verdict | Why |
| --- | --- | --- | --- |
| 1 | Learning journal tile (photo, voice, drawing) | **Keep, staged** | Real value, fully under our control. Drawing first (no camera, no face risk), photo with guardrails, voice through the reading recorder (voice: pending owner decision). |
| 2 | Kid-friendly identity without passwords | **Keep: avatar picker. QR cards later** | Required for anything "over time". A picture grid needs no camera, works for six-year-olds and puts no name on the device. QR cards add a camera scanner and cards that get lost or swapped; worth it for older classes only. |
| 3 | Reading-aloud recorder | **Designed, pending owner decision** | Directly serves kidumlemida's purpose, but it records a child's voice, which is close to biometric data. **Pending owner decision: whether to record children's voices at all.** Off by default; needs its own consent and a DPIA (section 5.3). Not on the critical path of the MVP. |
| 4 | "Show the teacher" button | **Cut** | Sending the current screen is a screenshot of browsing content and may show other children's data from the site. It needs a teacher device and a live channel, and the teacher is in the room. What remains useful (keep *my own* work) is idea 1. |
| 5 | Staff insights and weekly digest | **Keep, modified** | Aggregated by default, local first. Per-child "hasn't used it today" is opt-in and local only. Streaks are class-level only. The digest goes to a school system, not to Telegram or WhatsApp (section 7). |
| 6 | Stickers and badges | **Keep, small, later** | Only for journal actions and teacher-awarded, private to the child's avatar, no leaderboard. Never for time on screen: rewarding minutes rewards screen time, and we cannot see whether a site session was "completed". |
| 7 | Mood check-in | **Recommend against** | Emotional state of a minor is sensitive information. A child marking "sad" creates a duty of care a tablet cannot meet, and class aggregates of a 25-child class are thin enough to re-identify. If the school ever wants it, it is designed with the school counsellor, off by default, class-level counters only (section 7.5). |
| 8 | Export and integration | **Keep: manual encrypted export first, signed upload contract next** | Manual export over the existing `dg.py` management path, where that path is enabled (section 6.2), works with little staff effort. The upload contract (Appendix A) is the opt-in door to the school's Drive or site. |

---

## 3. The chosen design in one picture

```text
 student                          tablet (Device Guard, kiosk host)                     school systems
 -------                          ---------------------------------                     --------------
 taps "my journal" ──► avatar picker (slot 7, class 3b) ──► journal screen
                                                           ├─ draw
                                                           ├─ photo of my work (rear camera, face check)
 opens קידום קריאה ──► site in WebView + native 🎤 pill ──► reading recording (voice: pending owner decision, off)
                                                           │
                                      encrypted item store (per-slot keys, retention, session reset)
                                                           │
            teacher ──staff PIN──► review sheet: play, view, delete, keep, award sticker
                                                           │
                      admin computer ◄── dg.py portfolio export (encrypted) / insights  (manual, MVP, section 6.2)
                                                           │
                                     outbox ──signed HTTPS POST──► school endpoint ──► Drive / site DB / email
                                                                   (Appendix A, built by staff, optional)
```

Foreground-time counters run in the kiosk host independently of the journal
and roll up into daily aggregates (section 7).

---

## 4. Identity without passwords

### 4.1 Avatar picker (MVP)

- A class has `slots` numbered avatars (default 32, max 40): a picture (animal,
  object) on a coloured background, large, with no text required to choose.
- The teacher assigns each child an avatar once, on paper or in the school's own
  system. **The device never holds a name**; it holds `classId` + slot number.
- The picker shows when the child opens the journal (`identity.ask: journal`,
  default) or, if per-child insights are wanted, when the kiosk opens a session
  (`identity.ask: session`).
- The choice ends with the session reset (End lesson, nightly), after
  `identity.idleMinutes` (default 10) without a touch, or with a "not me" button
  on the journal header.
- Collision guard: if a slot is already active on this tablet in this session it
  is just selected again. Tablets do not talk to each other, so two tablets can
  hold the same slot; that only mixes two children's items under one slot,
  which the teacher sees in review. For classes where that matters, an optional
  second picture (`identity.secondPicture`, default off) halves mistakes.
- `classId` is a short label (≤ 24 characters, letters, digits, `-`) such as
  `3b-2026`. The console refuses anything that looks like a person's name only
  heuristically; the owner is told not to put names in it.
- `rosterEpoch` (an integer the console bumps) changes every slot's export
  pseudonym, so a new school year does not continue last year's identities.

The export pseudonym is `HMAC-SHA256(deviceInstallSecret, classId|epoch|slot)`
truncated to 12 base32 characters. It is stable across tablets only if they
share the class secret (set at enrolment, write-only, like a Wi-Fi password);
otherwise the staff mapping is per tablet. **Default: a class secret is
generated by `dg.py` and sent to every tablet of the class**, so "slot 7" is the
same pseudonym on all of them, and the staff map one pseudonym per child.

### 4.2 Consent per child (slot)

A consent record is bound to `(classId, rosterEpoch, slot, slotGen)`. `slotGen`
is a per-slot counter the admin bumps when a slot goes to a different child
(reassignment mid-year, a child who leaves). Consent therefore never moves to
another child with the avatar. There are two separate lines:

- **`media`**: drawings and photos of work.
- **`voice`**: recordings. Separate, never implied by `media`.
  **Pending owner decision: whether to record children's voices at all.** See 5.3.

**Who can do what.**

- Only the **admin PIN grants** consent: console, `dg.py portfolio consent
  grant --slot N`, or `portfolio.roster.*` in a policy document applied with
  the admin PIN. A QR cannot carry `roster` (refused and audited).
- The **staff PIN can only withdraw** consent (below). Granting or re-granting
  needs the admin PIN. Grants and withdrawals are audited with the slot number
  and the authority.
- `consent.mode`: `perStudent` (default; the only mode for voice) or
  `classConfirmed` (admin only: the school confirms it holds `media` consent
  for every child). **`classConfirmed` never covers voice.**

**Withdrawal flow** (no reason needed; never blocked by a missing admin PIN):

1. A parent asks the school (the parent notice, section 13, names the contact).
   No tablet is needed.
2. A staff member opens the review sheet with the staff PIN, picks the slot and
   taps "withdraw consent and delete" for `media`, `voice` or both, then
   confirms a second time.
3. On that tablet the consent record is removed, the slot's wrapped data keys
   are shredded and its items deleted (8.1), and the slot's outbox entries are
   dropped. Audit: `portfolio.consent.changed`, `portfolio.item.deleted`.
4. For the other tablets of the class, `dg.py portfolio consent withdraw --slot
   N --all-devices` applies it. `dg.py` keeps the pending withdrawals (slot
   numbers only) and applies them to every tablet it reaches, reporting any not
   yet reached.
5. Copies already exported or uploaded: `dg.py portfolio delete --pseudonym`
   removes them from export archives (6.2), and the upload contract carries a
   `withdrawal` notice so the school can delete its copy (Appendix A).
6. Re-granting needs the admin PIN and starts from zero; shredded items do not
   come back.

**Reassignment.** Bumping `slotGen` (console or `dg.py`) removes the slot's
consent and shreds its keys and items exactly as a withdrawal does.

**Practice mode.** A slot without `media` consent can still draw or photograph a
worksheet and play it back, so no child is singled out, but **the item is
discarded when the journal closes**. The screen says "this stays only until you
close" in child language. **A slot without `voice` consent gets no recorder at
all**: even a practice recording is a capture of the child's voice. Insights
about a non-consented slot are counted only inside class aggregates (never per
child), and only if `insights` is on.

**Wrong-avatar guard.** A child who taps the wrong avatar must not save under a
consented slot. When voice is enabled, `identity.secondPicture` is on for slots
with voice consent, and the journal shows only the current session's items
(5.1), so a mis-tap can add at most one item that staff then remove in review.

### 4.3 QR student cards (later)

A printed card per child with a QR carrying only `classId|slot|check`. Scanning
uses the rear camera inside Device Guard (CameraX + an on-device decoder, no
network, no frames stored). Better for older classes where an avatar grid is
too easy to mis-tap. Cards get lost and swapped, so the card is never a
credential for anything except picking a slot.

---

## 5. Learning journal and the reading recorder

### 5.1 The journal tile

When `portfolio.enabled` is true, the multi-site launcher gains one native tile,
"היומן שלי" (My journal), after the site and app tiles. It counts toward the six
tile maximum (`KioskSites.MAX_TILES`); a kiosk already at six refuses the switch
with `portfolio:no-tile-space`. In a single-site kiosk the entry is a pill in
the site header next to "End lesson".

The journal screen, for the chosen avatar:

- **Draw** (`capture.drawing`, default `true` once the portfolio is on): a
  canvas with a few thick colours, eraser, undo. PNG, max 2048 px.
- **Photo of my work** (`capture.photo`, default `false`): see 5.2.
- **My recordings** (from the reading recorder; only if voice is enabled:
  pending owner decision, 5.3).
- A strip of the items **saved in this session**, newest first, with play and
  view. The strip is keyed to the session, not only to the avatar: choosing a
  classmate's avatar shows nothing saved earlier, so no child can play or
  delete another child's earlier work. Items from earlier sessions are visible
  to staff only (6.1). A session runs from choosing an avatar until "not me",
  the idle timeout or a reset.
- A child's delete is a **soft delete**: the item leaves the child's view and
  waits in "deleted by child" on the staff sheet, where staff confirm (shred) or
  restore it. Unconfirmed items are shredded at the latest by `retention.days`.
- **Per-slot quota** (`retention.maxMegabytesPerSlot`, default 12): one child
  cannot fill the shared cap. The console refuses `slots x maxMegabytesPerSlot`
  above `retention.maxMegabytes` (`portfolio:quota-overcommit`). A full slot
  shows "your journal is full, ask your teacher" to that slot only.

### 5.2 Photos, without faces

- Rear camera only. `capture.frontCamera` defaults to `false` and the front
  camera is never opened while it is false.
- A framing guide says "צלמו את הדף" (photograph the page).
- After capture, before anything is written, the bitmap runs through the
  platform face detector (`android.media.FaceDetector`, offline, no Play
  services, no network). With `capture.faces: block` (default) a detected face
  shows a friendly "we only keep pictures of your work" message and the picture
  is discarded in memory. `warn` lets the child keep it after a second tap;
  the staff see a marker in review. There is no `allow`.
- **Detection is best-effort.** It misses faces at angles and finds faces in
  drawings. The design does not claim "no faces are ever stored"; it claims
  rear camera only, a work-oriented UI, a detector, and teacher review.
- JPEG re-encoded from pixels, so no EXIF of any kind is kept. The app declares
  no location permission, so there is none to strip anyway.
- New manifest permission: `CAMERA`. The Device Owner grants it to itself with
  `setPermissionGrantState`, so no dialog reaches a student, and revokes it
  (`DENIED`) whenever `capture.photo` and QR cards are both off.

### 5.3 Reading-aloud recorder (voice)

> **Pending owner decision: whether to record children's voices at all.** Nothing in
> this section is committed. Voice is **off by default** (`voice.enabled:
> false`) and the product works fully without it: drawing, review, export and
> insights do not depend on it. A child's voice can identify the child and is
> treated as close to biometric data, not like a drawing. Slice 4 does not start
> until the owner decides yes, the school's consent process exists (section 12,
> question 2) and the DPIA below is done.

If the owner decides yes, these rules apply:

- **Separate consent.** The `voice` consent line (4.2) is granted per slot with
  the admin PIN. `classConfirmed` never covers it. A slot without it has no
  recorder.
- **DPIA first.** The school completes and records a data protection impact
  assessment (purpose, necessity, alternatives such as live listening without
  recording, retention, recipients, re-identification risk) before voice is
  enabled. The device refuses `voice.enabled: true` until an admin attests it
  with the PIN (`voice.dpiaAttested`, `portfolio:voice-needs-dpia`). The audit
  line holds the date only, never content.
- **Parents can hear and delete.** On request, staff play a recording to the
  parent at school on the review sheet (staff PIN). Deletion follows the
  withdrawal flow (4.2), and `dg.py portfolio delete --pseudonym` removes
  archived copies.
- **Shorter retention.** Voice items are shredded after `voice.retentionDays`
  (default 14, never above `retention.days`).

When `voice.enabled` is on and the open tile's origin is in `voice.sites`
(default `["https://kidumlemida.com"]`), the design is:

- A native round 🎤 pill floats over the bottom edge of the WebView (the side
  opposite the home button corner). It is drawn by the kiosk host, outside the
  page; the page cannot see, trigger or read it.
- First tap asks "who is reading?" if no avatar is chosen. Then **tap to start,
  tap to stop**, with a visible level meter and timer; it stops at
  `voice.maxSeconds` (default 180, max 600).
- The child hears it back and taps "keep" or "again". "Keep" saves an item of
  type `reading` with the site origin, the date and the duration. Nothing about
  the page (URL path, title, text) is stored.
- Optional passage label: the teacher can type a short passage label on the
  review sheet afterwards ("level 3, the cat story"). The device never guesses it.
- Audio: AAC-LC mono 16 kHz in an MP4 container, ~16 kbit/s (≈ 360 KB for
  three minutes). Speech-only quality keeps the store small and avoids
  capturing the room in detail.
- New manifest permission: `RECORD_AUDIO`, granted and revoked by the Device
  Owner as for the camera, and granted only while `voice.enabled` is on. **The WebView's own microphone requests stay
  refused**, as today.
- Background voices of other children are possible. Mitigations: push-to-talk,
  short maximum, speech-band encoding, and the staff guidance to record in a
  quiet corner. This is stated in the parent notice (section 13).

### 5.4 What is never captured

Screenshots or screen recordings of any site; text, URLs (beyond the origin of
the tile) or titles from a page; location; contacts; device identifiers in an
item; the front camera by default; anything from an app tile.

---

## 6. Teacher review, staff PIN and manual export

### 6.1 A narrower staff PIN

Today the only local authority is the administrator PIN, which also opens Wi-Fi,
brightness, the console and every policy switch. Teachers should review a
child's reading without holding that. So the review sheet uses a **staff PIN**
(`portfolio.staffPin`, set in the console or by `dg.py portfolio set-staff-pin`
from Windows Credential Manager, never in a file or QR), with its own
progressive lockout and audit trail.

A staff session (three minutes, like the admin session) can only:

- view and play items, by slot (voice items only if voice is enabled: pending
  owner decision);
- delete an item or all items of a slot, and confirm or restore items a child
  deleted (5.1); items from earlier sessions are visible here and nowhere else;
- mark an item "keep until retention" when `onSessionReset` would delete it;
- **withdraw** a slot's consent and delete its items on a parent's or the
  school's request (4.2), audited with the slot number; it can never grant or
  re-grant consent, which needs the admin PIN;
- add a passage label to a reading item;
- award a sticker (when `stickers` is on);
- see this tablet's own insights (section 7).

It cannot change any switch, export, see Wi-Fi or leave the kiosk. In code it is
a new `AdminAuthority`-like token scoped to the portfolio store only; the
`AuthorizedPolicyWriter` gate refuses it for every policy store, and a test
enumerates that. Without a staff PIN set, the admin PIN opens the same sheet.

The sheet is reached from the journal header (a small "teacher" key icon) and
from the existing ⚙ sheet.

### 6.2 Manual export (MVP): encrypted, over the management path

Section 8.1 keeps USB file transfer off in the student kiosk. Export does not
reopen it, and it does not ask for ADB to be left on for the portfolio. It runs
only over the existing PIN-guarded management bridge that `dg.py` already uses
([provisioning.md](provisioning.md)), which exists where ADB is the management
path: the pilot profile today. The production profile disables debugging by
default ([production-roadmap.md](production-roadmap.md)); there, manual export
is **not available**, and the routes are the upload outbox (slice 9) or a later,
separately reviewed time-boxed service window. Every bridge call needs the admin
PIN.

```powershell
py tools\dg.py portfolio export-key init     # once: staff export key pair
py tools\dg.py portfolio export --out D:\school\class-3b\2026-12-01
py tools\dg.py portfolio export --all-devices --out ...   # every connected tablet
py tools\dg.py portfolio open --archive ... --to <folder>  # decrypt to listen
py tools\dg.py portfolio purge-exports
```

- **Encrypted before it leaves the tablet.** The admin registers the staff
  export public key once (`export.recipientKey`, P-256, the same envelope as
  Appendix A). The tablet encrypts every item to it, so plaintext never crosses
  the bridge and is never written on the computer. `portfolio-export` refuses
  without a key (`portfolio:export-needs-key`). The private key stays in Windows
  Credential Manager on the staff computer, never in a file or QR.
- **Archive shape.** A folder per pseudonym, one encrypted file per item (so one
  child's items can be removed alone), `manifest.json` with the Appendix A
  metadata, the SHA-256 of each plain file and `expiresOn`. No names, nothing
  about pages.
- **Viewing.** `open` decrypts only onto a volume that reports BitLocker
  protection on, and refuses otherwise. The working copy is temporary: deleted
  when the session closes, and `purge-exports` removes leftovers older than one
  day.
- **Retention on the computer.** Archives live at most `export.retentionDays`
  (a `dg.py` setting, default 30, not above `retention.days` unless the school
  records a longer period). `purge-exports` deletes expired archives and also
  runs at the start of every `dg.py portfolio` and `insights` command, reporting
  counts, never paths. The export folder must not sit in a synced or
  backed-up location.
- **Key custody.** Losing the private key makes archives unreadable, so the
  school backs it up under its own procedure. With `--delete-after`, the tablet
  deletes each item only after `dg.py` has decrypted it and verified its hash
  (two-phase: list, pull, verify, delete).
- Every export is audited with the item count and the trigger, never the path.

---

## 7. Staff insights and the weekly digest

### 7.1 What is measured

Only from the kiosk host's own state:

- **Tile foreground time**: when a site tile is on screen and the screen is on,
  per tile, rounded to whole minutes. For app tiles: from launch until HOME
  returns to the launcher, which over-counts if the child leaves the app idle;
  shown as "approximate". No `PACKAGE_USAGE_STATS`, no URL paths.
- **Active slots**: which avatar slots chose themselves today (only when
  `identity.ask: session` or the journal was used).
- **Journal counts**: items saved per type per day.

Raw intervals are kept at most until the next daily roll-up (at the nightly
session reset), then replaced by per-day aggregates and deleted.

### 7.2 Aggregation levels

| Level | Default | Example | Where shown |
| --- | --- | --- | --- |
| Class (all tablets with the same `classId`) | on with `insights.enabled` | "Class 3b read on קידום קריאה 4 h 10 min this week, 18 children active on Tuesday" | `dg.py insights`, digest |
| Tablet | on with `insights.enabled` | "Tablet 5: 34 min today" | review sheet, `dg.py` |
| Per child (slot) | **off** (`insights.perStudent`) | "Slots 4, 11, 23 have not used it today" | review sheet and `dg.py` only, never the digest or any server |

- Small numbers are suppressed in class aggregates: below `insights.minGroup`
  (default 5) the value shows as "fewer than 5".
- **If tablets are assigned one per child, tablet-level numbers are per-child
  data.** The console says so next to the switch, and the owner should then
  treat tablet level like per-child.
- **Streaks are class-level only** ("the class read on 4 of 5 days"). Per-child
  streaks create pressure and make absence visible to peers; they are not built.

### 7.3 Getting class numbers across tablets

Tablets do not talk to each other. A class view needs a place that collects:

1. `dg.py insights --all-devices` on the admin computer (MVP). It pulls each
   tablet's daily aggregates and prints a class table; Claude Code can run it
   locally, as with every other `dg.py` command
   ([class-setup.he.md](class-setup.he.md)).
2. The school endpoint (Appendix A, `kind: dailyAggregate`), once the staff
   build it.
3. Later, the remote v1 report: aggregates only, read by a new MCP **read**
   tool `class_insights` (section 10.3).

### 7.4 Weekly digest

The digest is a short text: class totals per tile, active-children count by
day, journal items saved, with small numbers suppressed and no slot numbers.

- **Where it goes:** to a school-controlled destination only. The tablet posts
  it to the school endpoint (`kind: digest`), which the staff forward to staff
  email. Or `dg.py insights --digest` prints it on the admin computer.
- **Telegram and WhatsApp are not sent from the device.** Both are third-party
  processors outside the school's systems, and the requirement is that data
  stays on the tablet or in school systems. The aggregate text from
  `dg.py insights --digest` contains no personal data when small numbers are
  suppressed, so a person may paste it into a staff group; that is a human
  decision outside Device Guard.
- Schedule: `digest.day` (default `fri`), `digest.time` (default `13:00`),
  school time zone from `classroom.schoolHours.timeZone`.

### 7.5 Mood check-in: recommendation

Not designed, recommended against for the reasons in section 2. If the school
asks for it after consulting the counsellor, the minimum safe shape is: off by
default; three neutral faces at session start, skippable; **no per-child record
at all**, only a per-tablet per-day counter of each face; shown only as a class
aggregate with `minGroup` ≥ 10; never in the digest; never uploaded; a separate
consent line in the parent notice. It would get its own design review.

---

## 8. Storage, retention and deletion

### 8.1 Encrypted at rest

Android's file-based encryption already protects data at rest when the device
is off. On top of it:

- A non-exportable AES-256-GCM **key-encryption key** in the Android Keystore
  (StrongBox when the SM-X230 offers it; **(verify)** on the device).
- A random **data key per slot per day** (`slot|date`), tagged with
  `rosterEpoch` and `slotGen`, wrapped by the KEK and stored next to the items. Each item file is AES-GCM encrypted with its data
  key; the item metadata (type, duration, time) is encrypted too.
- Files live in `noBackupFilesDir`, excluded from backup and device-to-device
  transfer in `data_extraction_rules.xml`.
- **Deletion is crypto-shredding**: deleting the wrapped data key makes every
  item under it unreadable even where flash wear-levelling kept old blocks;
  the files are deleted as well. Withdrawing consent, bumping `slotGen` or
  bumping `rosterEpoch` shreds every wrapped key tagged for that slot (or epoch)
  at once (4.2).
- Honest limit: the kiosk has no lock screen, so the Keystore key is usable
  whenever Device Guard runs. Encryption protects a removed flash chip, backups
  and other apps, not someone who can run code as Device Guard. USB file
  transfer stays off in the student kiosk. ADB and developer options follow the
  profile: off on the production profile; the pilot profile keeps ADB as its
  management path, where every portfolio method still needs the admin PIN and
  exported items leave the device already encrypted (6.2).
- Storage cap: `retention.maxMegabytes` (default 512), with a per-slot quota
  `retention.maxMegabytesPerSlot` (default 12, 5.1). When a slot or the cap is
  full, the journal says "the journal is full, ask your teacher" and saves
  nothing new; it never deletes old items silently.

### 8.2 Retention

- `retention.days`: default **30**, range 1–365. An item older than that is
  shredded at the nightly run, whether exported or not.
- `upload.deleteAfterAck`: default `true`. An item the school endpoint
  acknowledged with the matching hash is shredded on the device.
- Voice items (pending owner decision) obey the shorter `voice.retentionDays`
  (default 14).
- Items marked "keep" by staff still obey `retention.days`. Nothing is kept
  forever on a tablet.

### 8.3 Session reset

`retention.onSessionReset`:

- `deleteAll` (**default**): End lesson and the nightly clear shred every item
  on the tablet, the chosen avatar and the outbox. The End lesson confirmation
  says how many saved items will be deleted ("3 עבודות יימחקו"), so a teacher
  can review or export first.
- `keepSaved`: the reset clears the chosen avatar and any unsaved draft, and
  keeps saved items until retention, upload or staff deletion. This is the
  recommended setting once a class has consent and a retention decision, because
  "progress over weeks" needs it.

The same `kiosk.session.cleared` audit line gains `portfolio=<deleted count>`.
`sessionReset: off` does not keep the portfolio forever: retention still runs.

### 8.4 Other deletion triggers

- Turning `portfolio.enabled` off asks, in the console, "delete all portfolio
  data now?" and deletes by default; the document form deletes unless
  `"keepDataWhileOff": true`, which still obeys retention.
- A `rosterEpoch` bump shreds every item of the previous epoch after export
  confirmation in the console (refused headless unless `--confirm-delete`).
- Consent withdrawal and `slotGen` bumps shred that slot (4.2).
- Factory reset and Device Owner removal destroy the Keystore key.

---

## 9. Switches: console, policy document, QR

### 9.1 The `portfolio` section

Local only, like `classroom`: v1 fleet policies do not carry it. Every field is
optional; an absent field keeps its stored value. Applied after `classroom` and
before `kiosk` (so the tile count check sees the final tiles).

```json
{
  "portfolio": {
    "enabled": false,
    "classId": "3b-2026",
    "rosterEpoch": 1,
    "identity": {"ask": "journal", "slots": 32, "idleMinutes": 10, "secondPicture": false},
    "consent": {"mode": "perStudent"},
    "roster": {"consented": [], "voiceConsented": [], "slotGen": {}},
    "capture": {"drawing": true, "photo": false, "frontCamera": false, "faces": "block"},
    "voice": {"enabled": false, "dpiaAttested": false, "sites": ["https://kidumlemida.com"], "maxSeconds": 180, "retentionDays": 14},
    "retention": {"days": 30, "onSessionReset": "deleteAll", "maxMegabytes": 512, "maxMegabytesPerSlot": 12},
    "export": {"recipientKey": null},
    "insights": {"enabled": false, "perStudent": false, "minGroup": 5},
    "stickers": false,
    "upload": {"enabled": false, "endpoint": null, "auth": "ecdsa", "recipientKey": null, "deleteAfterAck": true},
    "digest": {"enabled": false, "day": "fri", "time": "13:00"}
  }
}
```

| Key | Values | Default | Meaning |
| --- | --- | --- | --- |
| `portfolio.enabled` | boolean | `false` | Master switch. Off: no journal tile, no recorder pill, no counters, camera and microphone permissions revoked. |
| `portfolio.classId` | `[A-Za-z0-9-]{1,24}` | none (required to enable) | Class label. Never a name. |
| `portfolio.rosterEpoch` | integer ≥ 1 | `1` | New pseudonyms for a new year (8.4). |
| `identity.ask` | `journal`, `session` | `journal` | When the avatar picker shows. |
| `identity.slots` | 2–40 | `32` | Avatars in the grid. |
| `identity.idleMinutes` | 1–60 | `10` | Forget the avatar after this long without a touch. |
| `identity.secondPicture` | boolean | `false` | Two-picture choice. |
| `consent.mode` | `perStudent`, `classConfirmed` | `perStudent` | Section 4.2. `classConfirmed` never covers voice. |
| `roster.consented` | slot numbers | `[]` | Slots with `media` consent. The whole list. Admin PIN only, never in a QR; dropping a slot is a withdrawal and shreds it. |
| `roster.voiceConsented` | slot numbers | `[]` | Slots with `voice` consent. Same rules. Pending owner decision (5.3). |
| `roster.slotGen` | slot to integer | `{}` | Bumped when a slot goes to another child; shreds the slot (4.2). |
| `capture.drawing` | boolean | `true` | Drawing in the journal. |
| `capture.photo` | boolean | `false` | Photo of work. |
| `capture.frontCamera` | boolean | `false` | Allow the front camera. Console shows a warning. |
| `capture.faces` | `block`, `warn` | `block` | Face-detector action. |
| `voice.enabled` | boolean | `false` | The 🎤 pill. **Pending owner decision: whether to record children's voices at all.** Refused without `voice.dpiaAttested` and at least one `voiceConsented` slot. |
| `voice.dpiaAttested` | boolean | `false` | Admin PIN only, never in a QR. Records that the school completed the DPIA (5.3). |
| `voice.sites` | HTTPS origins of existing tiles | `["https://kidumlemida.com"]` | Where the pill shows. |
| `voice.maxSeconds` | 30–600 | `180` | Longest recording. |
| `voice.retentionDays` | 1–365, at most `retention.days` | `14` | Voice items are shredded after this. |
| `retention.days` | 1–365 | `30` | Hard maximum age on the tablet. |
| `retention.onSessionReset` | `deleteAll`, `keepSaved` | `deleteAll` | Section 8.3. |
| `retention.maxMegabytes` | 64–4096 | `512` | Storage cap. |
| `retention.maxMegabytesPerSlot` | 1–256 | `12` | Quota per slot; `slots x this` must not exceed the cap. |
| `export.recipientKey` | P-256 public key, base64 | none | Staff key the tablet encrypts exports to (6.2). Export refuses without it. |
| `insights.enabled` | boolean | `false` | Counters and aggregates. |
| `insights.perStudent` | boolean | `false` | Per-slot view, local only. |
| `insights.minGroup` | 3–20 | `5` | Small-number suppression. |
| `stickers` | boolean | `false` | Section 2, idea 6. |
| `upload.enabled` | boolean | `false` | Outbox to the school endpoint. |
| `upload.endpoint` | HTTPS URL | none | The school's receiver (Appendix A). |
| `upload.auth` | `ecdsa`, `hmac` | `ecdsa` | Request signature. `hmac` needs a secret sent write-only (`secretEnv` / `secretPrompt` in the file, as Wi-Fi passwords). |
| `upload.recipientKey` | P-256 public key, base64 | none | If set, item bodies are also encrypted to the school's key (Appendix A). |
| `upload.deleteAfterAck` | boolean | `true` | Shred after a verified acknowledgement. |
| `digest.enabled` / `day` / `time` | boolean, `sun`…`sat`, `HH:MM` | `false`, `fri`, `13:00` | Weekly digest to the endpoint. Needs `upload.enabled`. |

Validation codes follow the existing style (`portfolio:<rule>`; new ones include
`portfolio:voice-needs-dpia`, `portfolio:quota-overcommit` and
`portfolio:export-needs-key`), and the
document's values are never echoed. `get-policy` exports the section without the
staff PIN, the class secret or the HMAC secret, which are write-only.

### 9.2 Console

A new **Portfolio and insights** screen behind the admin PIN, next to
Classroom settings, with the same rows. Rows that loosen privacy (photo, front
camera, voice, consent grants, `keepSaved`, longer retention, per-student insights, upload) show a
one-line consequence before saving ("recordings will stay on this tablet up to
90 days"). `ConsoleParityTest` gains every row; each is *local by design* in
`ConsoleParity`, like the `classroom` rows.

### 9.3 QR

The section rides inside `dg.policy` (`provisioning_payload.py --policy FILE`).
A typical class section is about 300 characters, inside the 1200-character
budget alongside a two-site kiosk; the tool reports the size. `--portfolio
on|off` is a shortcut for `dg.portfolio.enabled`. The class secret, staff PIN
and HMAC secret are **never** in a QR: the existing payload tool already refuses
admin-extras keys containing `pin` and `secret`, and they are set after
enrolment with `dg.py` from Windows Credential Manager. `portfolio.roster`
(consent) and `voice.dpiaAttested` are refused in a QR too, because they need
the admin PIN, which a QR does not carry. A malformed extra is
ignored and audited as `policy.portfolio.provisioning.invalid`; provisioning
completes with everything off.

### 9.4 Shell methods

`portfolio-status`, `portfolio-export` (streamed, encrypted),
`portfolio-consent` (`grant`, `withdraw`), `portfolio-delete` (`slot`, `all`,
`pseudonym`), `portfolio-insights`, `portfolio-set-staff-pin`,
`portfolio-set-class-secret`, `portfolio-pubkey`. All need the admin PIN, as
`apply-policy` does. `dg.py` wraps them.

---

## 10. Authority, ADR 43 and threats

### 10.1 Who can change what

| Actor | Can | Cannot |
| --- | --- | --- |
| Admin PIN (console, `apply-policy`, `dg.py`) | Every switch, grant consent, export, delete, secrets | — |
| QR at enrolment | Every switch except secrets, consent (`roster`) and the voice DPIA attestation | Secrets, consent |
| Staff PIN | Review, delete, confirm or restore child deletions, keep, **withdraw** consent, labels, stickers, tablet insights | Grant consent, any switch, export, secrets, leaving the kiosk |
| Child | Choose an avatar, capture, keep or soft-delete items of this session | See earlier sessions or other slots, hard-delete, export |
| Fleet policy (remote v1, offline key) | Nothing: v1 does not carry `portfolio` | — |
| Server, MCP, `lock_now`, `reapply` | Nothing in this design; later, read aggregates (10.3) | Enable, extend, export, upload elsewhere |
| Recovery code | Nothing portfolio-specific | — |

### 10.2 Privacy loosening is policy loosening

For this feature "loosening" means **collect more, keep longer, show at finer
grain, or send further**: enabling the portfolio, photo, front camera, faces
`warn`, voice (pending owner decision), consent grants, `keepSaved`, longer retention, per-student insights, upload, a
new endpoint or recipient key, `classConfirmed`. Under ADR 43 only the local
PIN or the owner's offline key may loosen. So:

- v1: `portfolio` stays local. A remotely managed device has no admin PIN and
  therefore has the portfolio **off** in v1.
- If a later fleet version carries `portfolio`, it does so only in offline-signed
  complete fleet policies, never in server overlays
  ([section 14.1](remote-management.md#141-server-overlays)), and the server
  remains unable to turn anything on.
- Withdrawing consent is tightening, so the staff PIN may do it (4.2).
- Tightening commands (for example "shred all portfolio data now") would be a
  new command type and need their own review; they are not proposed here.

### 10.3 MCP (later, read only)

If the school wants Claude to answer "how did class 3b use the reading site this
week?", the device may add **class-level daily aggregates** (minutes per tile,
active count, suppressed below `minGroup`) to the signed v1 report, under a
separate local switch `insights.report` (default off). The server gains a read
tool `class_insights` under the existing `read` scope. No item, no slot, no
per-child row ever enters a report. Until then, Claude Code answers the same
question locally through `dg.py insights`.

### 10.4 Threats

| Threat | Mitigation | Residual |
| --- | --- | --- |
| A child picks another child's avatar | The journal shows this session's items only, so no earlier item can be played or deleted; child deletes are soft; per-slot quota; "not me"; second picture (on for voice slots); teacher review | A mis-tap can add one item to the wrong slot; staff remove it in review |
| Consent outlives a child's place in a slot | Consent bound to epoch and `slotGen`; reassignment and withdrawal shred the slot (4.2) | The admin must bump `slotGen` |
| Export archive read or left on the computer | Encrypted on the tablet to a staff key; BitLocker needed to open; `expiresOn` and purge (6.2) | Whoever holds the staff private key |
| A page tries to start the microphone or camera | No JS bridge; pages' media requests refused; the pill is native | None known |
| Tablet stolen | FBE + Keystore-wrapped per-day keys; retention; ADB off | Someone who can run code as Device Guard on an unlocked kiosk |
| Face in a photo | Rear camera only, work UI, detector `block`, review | Detector misses |
| Other children's voices in a recording (voice: pending owner decision) | Push-to-talk, short max, speech-band encoding, guidance | Some background speech |
| Staff PIN shared widely | Narrow scope, lockout, audit | Review access by any holder |
| School endpoint compromised | Optional `recipientKey` encryption; minimal metadata; pseudonyms | Whatever the school stores |
| Upload replay or tampering | Signed, timestamped, `itemId`-idempotent requests; hash in ack | — |
| Compromised relay server turning features on | `portfolio` not in fleet policy; loosening needs PIN or offline key | None in v1 |
| Tablet assigned per child makes "tablet" data personal | Console warning; treat as per-student | Owner judgement |

---

## 11. Phased plan

Each slice is one PR, behind the master switch, with tests and `ConsoleParity`
entries. Effort is developer-days for someone familiar with this codebase,
including the local `testDebugUnitTest` and `lintRelease` runs.

| # | Slice (one PR) | Effort | Staff cooperation needed |
| --- | --- | --- | --- |
| 0 | This design | done | Review section 12 |
| 1 | `portfolio` switches: schema, document, console screen, QR, audit codes, parity; everything off and inert | 2–3 d | — |
| 2 | Encrypted item store: Keystore KEK, per-slot-day keys tagged with epoch and `slotGen`, retention job, session-reset hook, storage cap and per-slot quota | 3 d | Retention decision (default 30 d) |
| 3 | Avatar picker, class secret, pseudonyms, admin-only `perStudent` consent, withdrawal flow, `slotGen`, session-only child view, practice mode | 4 d | Assign avatars, keep the mapping, collect consent |
| 4 | **Reading recorder** (voice) pill on kidumlemida, `RECORD_AUDIO` grant/revoke, voice consent line, DPIA attestation. **Blocked: pending owner decision on recording children's voices at all**, plus the school's voice consent process and a completed DPIA | 3 d | Owner decision; consent process; DPIA; a quiet corner |
| 5 | **Staff PIN and review sheet** (soft-delete queue, withdrawal) + `dg.py portfolio export/open/purge-exports/delete`, encrypted export | 4 d | Teachers get the staff PIN; staff export key |
| 6 | **Insights**: tile counters, daily roll-up, tablet view, `dg.py insights --all-devices`, `--digest` text | 3 d | Say which numbers are useful |
| 7 | Journal tile: drawing | 2 d | — |
| 8 | Journal photo: rear camera, face detector, `CAMERA` grant/revoke | 3–4 d | Agree on photos at all |
| 9 | Upload outbox + contract doc + test vectors (Appendix A) | 4–5 d | Build the endpoint (Supabase Edge Function or Google Apps Script) |
| 10 | Digest and daily aggregates to the endpoint | 2 d | Forward to staff email |
| 11 | Stickers | 2 d | Pick the stickers; award rules |
| 12 | QR student cards | 3 d | Print and hand out cards |
| later | `insights.report` + MCP `class_insights` | separate design | Server operated for the school under an agreement |

**MVP = slices 1–3, 5, 6 and 7** (about 18–19 days, 3–4 weeks), which is
complete with **voice off**. The value slices are 5 (review and encrypted
export), 6 (class insights) and 7 (drawing); 1–3 are their foundations. Slice 4
(reading recorder) joins only if the owner decides to record voices at all and
the consent and DPIA steps are done; nothing else waits on it.

Hardware checks before slices 4 and 8 on the SM-X230 **(verify)**: microphone
quality at 16 kHz, `FaceDetector` behaviour on the rear camera, StrongBox
availability, and storage write speed during a running WebView.

---

## 12. Open questions for the staff

1. **Ages and classes.** Which grades use the tablets, and how many children per
   class? Can the youngest reliably recognise their own picture?
2. **Consent.** Is there a parental consent process today? Which items need
   consent in the school's view: drawings, photos of work, voice recordings?
   Can voice have its own separate consent and a DPIA? **Pending owner
   decision: whether to record children's voices at all.**
3. **Retention.** How long should reading recordings be kept: a month, a term,
   the school year? Who decides (principal, privacy officer)?
4. **Approval.** Does a new data-collecting feature on the tablets need the
   Ministry's or the network's approval of digital tools, or the school's
   privacy officer's sign-off?
5. **Destination.** Where should work end up: on the tablet for review only, in
   the school's Google Drive, in maakav-lemida's database? Can someone build a
   small receiver (Appendix A)?
6. **Who reviews.** Should every teacher of the class get the staff PIN, or one
   reading coordinator?
7. **Per-child view.** Do you want "who has not used it today" per child (local,
   pseudonymous), or are class totals enough?
8. **Reading practice.** Should a recording be tied to a level or passage on
   kidumlemida? The tablet cannot read the site, so a teacher would label it.
9. **Tablets per child.** Are tablets assigned to specific children? If so,
   tablet-level numbers are per-child data.
10. **Digest.** Is a weekly email to staff through the school's own system
    acceptable instead of WhatsApp or Telegram?
11. **Export custody.** Who holds the staff export key, and how long may
    exports stay on the computer (default 30 days)?
12. **Consent roles.** Who holds the admin PIN that grants consent (principal or
    office), and who may withdraw it with the staff PIN?

---

## 13. Privacy and legal checklist

This is a design checklist, **not legal advice**. The school, as the body that
decides why student data is processed, should confirm it with its privacy
officer or counsel before any slice beyond 1–2 is switched on.

| Requirement | Where it is met |
| --- | --- |
| Israeli Privacy Protection Law, Amendment 13 (in force since August 2025): data minimisation, purpose limitation, transparency, stricter handling of sensitive information | Minimal item metadata (Appendix A); no names; no mood data; capture switches off by default; parent notice text below |
| Privacy Protection (Data Security) Regulations, 2017: access control, access logging, retention | Admin and staff PINs with lockout; audit events (Appendix B); retention switch |
| Ministry of Education guidance on student data and approved tools | Data stays on the tablet or in school systems; open question 4 |
| Parental consent per child, granted only with the admin PIN, withdrawable by staff at once | Section 4.2: consent bound to epoch and `slotGen`, withdrawal flow, practice mode |
| Voice is close to biometric data (pending owner decision) | Separate `voice` consent, never `classConfirmed`; DPIA before slice 4 (5.3); parents can hear and delete |
| Children cannot reach each other's work on a shared tablet | Session-only child view, soft delete, per-slot quota (5.1) |
| Export is protected on the computer | Encrypted on the tablet, BitLocker to open, expiry and purge (6.2) |
| Retention policy as a switch, with a default | `retention.days` = 30, `onSessionReset` = `deleteAll` |
| Data stays on the tablet or the school's systems | No project cloud; manual export to the owner's computer; upload only to the school endpoint; no Telegram/WhatsApp from the device |
| No photos of faces by default (warn) | Rear camera only, `faces: block`, review marker |
| No location, no browsing content | No location permission; tile-level minutes only; no screenshots, URLs or titles |
| Deletion on session reset | `deleteAll` default, crypto-shredding |
| Audit log | Appendix B, stable codes, no content |
| Impact assessment for voice | Section 5.3: DPIA attested before `voice.enabled` |
| Encryption at rest | Section 8.1 |

**Parent notice (draft for the staff to adapt).** The tablet can save your
child's drawings, photos of worksheets and recordings of reading aloud, so the
teacher can follow progress. Your child is identified on the tablet only by a
picture, not a name. Nothing is saved without your consent, given separately
for each child. *[Only if the owner decides to record voices, and after the
school's impact assessment: recording your child's voice needs its own,
separate consent, and recordings may include background classroom sounds.]*
Items are kept for at most N days, on the tablet or in the school's systems
only. You may ask the school (contact: N) at any time to let you see, export or
delete what is saved, or to withdraw your consent; a staff member does it at
once.

---

## Appendix A: Upload contract (draft)

A full contract with a JSON schema and test vectors will be written in slice 9
under `docs/portfolio-contract/`. This draft fixes its shape so the staff can
judge the effort.

**Transport.** `POST {endpoint}` over HTTPS (TLS errors fail closed, as the
kiosk does). The endpoint's origin is fixed by policy; redirects are not
followed. One request per item, retried with backoff from the outbox.

**Headers.**

```text
Content-Type: application/json
DG-Key-Id: <SHA-256 of the device's portfolio public key, hex>   (ecdsa)
DG-Timestamp: 2026-12-01T09:14:00Z
DG-Signature: <base64 ECDSA P-256 / HMAC-SHA256 over method|path|timestamp|SHA-256(body)>
```

The device's portfolio key pair is generated in the Keystore at slice 9;
`dg.py portfolio pubkey --all-devices` prints a CSV of `deviceName,keyId,publicKey`
for the staff to register. `hmac` exists because a Google Apps Script receiver
can check HMAC but not ECDSA easily.

**Body.**

```json
{
  "contract": "dg-portfolio/1",
  "kind": "item",
  "itemId": "01JEX3…",
  "classId": "3b-2026",
  "student": "K7Q2M4ZP9D3A",
  "type": "reading",
  "createdDate": "2026-12-01",
  "durationSeconds": 74,
  "siteOrigin": "https://kidumlemida.com",
  "label": null,
  "faceWarning": false,
  "mime": "audio/mp4",
  "sha256": "<hex of the plain file>",
  "content": "<base64 file, or a JWE-style P-256 ECDH-ES + A256GCM envelope when recipientKey is set>"
}
```

No device serial, no tablet name, no time of day (date only), no URL path.
`kind` is also `dailyAggregate` and `digest`, without `student` and with
suppressed small numbers, and `withdrawal`, which carries only `student` and the
date so the school can delete its copy. `type` `reading` exists only if the
owner decides to record voices (section 5.3).

**Response.** `200` with `{"received": "<itemId>", "sha256": "<hex>"}`. Only a
matching hash counts as an acknowledgement; anything else is retried. `409` for a
known `itemId` with the same hash also counts. The receiver must check the
timestamp (±10 minutes) and reject a reused `(keyId, timestamp, itemId)`.

**Reference receivers** (written for the staff in slice 9, not run by us): a
Supabase Edge Function storing into a private bucket of the school's own
project, and a Google Apps Script web app writing into a folder of the school's
Drive.

---

## Appendix B: Audit events

Stable codes in the existing `AuditLog`, readable in the console and in the
redacted health export. None carries content, a name, a page, or a secret.

| Code | Detail |
| --- | --- |
| `portfolio.settings.changed` | Changed keys, never values of secrets |
| `portfolio.consent.changed` | Slot number, line (`media`/`voice`), grant or withdraw, authority (admin grants; staff or admin withdraws) |
| `portfolio.voice.dpia` | Attested on/off, date only, no content |
| `portfolio.item.saved` | Type, slot number, size bucket |
| `portfolio.item.discarded` | Type, reason (`practice`, `face`, `full`) |
| `portfolio.item.deleted` | Count, reason (`child`, `staff`, `retention`, `session-reset`, `ack`, `disable`, `epoch`, `withdrawal`, `slot-reassigned`) |
| `portfolio.review.opened` / `.refused` | Staff or admin PIN matched / wrong |
| `portfolio.export` | Item count, trigger (`dg.py`), encrypted, with or without delete |
| `portfolio.upload.ok` / `.failed` | Count, error class |
| `portfolio.permission.granted` / `.revoked` | `CAMERA` or `RECORD_AUDIO` (voice only, pending owner decision) |
| `portfolio.insights.rollup` | Day, number of aggregates |
| `policy.portfolio.provisioning.invalid` | Which extra |

---

## Review changes

Folds in the independent children's-data privacy review of this design. Nothing
is built; each fix lands in the slice shown in section 11.

| Review item | Fixed in |
| --- | --- |
| 1. Consent per slot, admin-only grant, staff withdrawal only, tied to roster epoch, crypto-shred on withdrawal or reassignment, withdrawal flow including parents | 4.2 (grant, withdrawal flow, `slotGen`), 6.1 (staff scope), 8.1 and 8.4 (shred), 9.1 and 9.3 (`roster`, no QR), 10.1, Appendix A and B |
| 2. Voice separate from drawings: own consent line, `classConfirmed` excluded, DPIA before slice 4, parents can see and delete | 4.2, 5.3 (DPIA gate, parent access, shorter retention), 9.1 (`voice.*`), 11 (slice 4 blocked), 13 |
| 3. Children reaching each other's work: session-only child view, soft delete, per-slot quota | 5.1, 6.1, 8.1, 9.1 (`maxMegabytesPerSlot`), 10.1, 10.4 |
| 4. Unencrypted export and ADB conflict: encrypted archive, retention on the computer, export with ADB off | 6.2 (encrypted on the tablet, BitLocker, `expiresOn` and purge, production-profile limit), 8.1 (ADB wording), 9.1 (`export.recipientKey`), 10.4 |
| Owner decision: whether to record children's voices at all | Marked "Pending owner decision" in the header, 2, 3, 5.1, 5.3, 9.1, 10.2, 10.4, 11, 12, 13 and Appendix A and B; the design works fully with voice off |
