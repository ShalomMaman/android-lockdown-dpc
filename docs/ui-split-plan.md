# Maakeh Android console layout plan

The signed-in local console gets five bottom tabs, short task screens and one
fixed primary action per actionable screen. The same destinations use a side
rail with two panes in tablet landscape. This plan changes the placement of
controls and the route to them. Every existing security confirmation keeps its
wording, sequence, conditions and effect.

## Baseline and scope

[MainScreenLayoutTest](../app/src/test/java/com/example/lockdowndpc/ui/MainScreenLayoutTest.kt)
uses an English, local-PIN device-owner fixture at 360, 390, 768 and 1024 dp wide
by 640 dp high. It adds 20 inventory packages. Height and primary-action
visibility are printed advisories. Horizontal overflow fails the test.

| Screen | Report supplied for 360 dp | Action measured today |
| --- | --- | --- |
| Main | Over three viewports | Enable protection |
| AllowedApps | Over three viewports | Save |
| SystemPolicy | Over three viewports and action below the fold | Apply now |
| Maintenance | Over three viewports | Review |
| KioskConsole | Action below the fold | Choose app, with the single-app profile selected |
| HomeFilter | Action below the fold | Enable filter, with setup fields shown |
| DeviceHealth | No advisory supplied | Export report |

DeviceHealth is the seventh planning screen because the request names six
distinct screens and the check also measures the health report and its export
action. ManagementIdentity and RemoteConsole are measured by the same test.
The former keeps its existing editor under the Device tab. The latter retains
its separate remote-mode entry point and security boundary.

## Navigation and layout contract

| Phone tab, in RTL reading order | Destinations |
| --- | --- |
| מצב — Status | Main protection status, current method and last result |
| הגנה — Protection | Blocking method, AllowedApps, SystemPolicy, HomeFilter |
| קיוסק — Kiosk | Profile, target setup and current kiosk state |
| תחזוקה — Maintenance | Open-window status, setup steps and restoration results |
| מכשיר — Device | DeviceHealth, audit, updates, display language, PIN and recovery code, management packages and identity |

- The phone tab bar sits at the bottom of the five roots, with Status on the
  right in Hebrew. Child screens show Back at logical start and return to their
  originating tab and section. Keep the tab bar out of confirmation and setup
  steps so tabs cannot replace Back or Cancel. The existing PIN, onboarding,
  recovery and remote-mode entries remain outside the signed-in local shell.
- The primary action sits in the scaffold bottom bar above the tabs where
  present, and above system navigation and the keyboard as applicable. Reserve
  its space in the scrolling body. Show the existing disabled or busy state
  and its reason. Navigation-only screens can use an ordinary Back control.
  A short choice may use a bottom sheet. Longer lists, forms and reviews get
  their own screens. Existing security reviews remain full-screen decisions.
- Aim for at most three phone viewport heights per task screen. For inventories
  and logs, put the full searchable collection in a dedicated lazy list. At 360
  dp, compact that list enough to pass the existing 20-item fixture, with
  individual details on their own screen. If 48 dp targets and the measured
  chrome make a representative collection exceed the budget, use explicit,
  searchable result pages that retain selection and position, without hiding
  results or shrinking targets.
- At landscape window widths of at least 768 dp, move the five destinations to
  a side rail at logical start. Use the remaining space for a category/list
  pane at start and a bounded detail or step pane at end. Pin the action to the
  pane it affects. Size based on the current app window. On resize, preserve a
  valid selection or draft while observing the existing expiry and recreation
  rules. [Android canonical layouts](https://developer.android.com/develop/adaptive-apps/guides/canonical-layouts)
- Give every interactive target at least 48 × 48 dp, including tabs, back,
  toggles and search clear. Use logical start/end padding and focus order,
  auto-mirror direction icons, and preserve the app's existing locale handling.
  Keep URLs, package names, certificate IDs and PIN input legible in LTR
  isolation. App names and search continue to follow their text direction.
  [Compose accessibility](https://developer.android.com/codelabs/jetpack-compose-accessibility)

The phone sketches use ASCII borders and Hebrew labels. The right edge is
logical start. A ruled footer denotes an action fixed above the system bar.

## Main — protection status

**Today.** [AdminScreen](../app/src/main/java/com/example/lockdowndpc/ui/MainActivity.kt#L1284)
has the protection card, device-owner and app-list facts, results/errors,
refresh and apply. The same column contains blocking method, app list, system
policy, home filter, maintenance and pause. It also has PIN, recovery code,
secure updates, language, kiosk profile, management packages and identity,
device health, audit, console lock and mode-specific help.

**Split.** Make Status answer whether protection is on and what happened on the
last attempt. Keep the current method, prerequisites, contextual help, and
pause in that context. The other tools move to the tab map above. Use short
sheets for the existing method and language choices, with their explicit Save
and session recheck. Give the management package list its own read-only
screen so package presence, signer status and the trust explanation stay
together. Keep Lock at the top of the authenticated roots.

**Sticky action.** The existing Enable protection or Save and refresh
protection action, based on current state. Pause is secondary and retains its
current trigger and visibility. Pull-to-refresh remains a status read.

**Tablet.** The rail selects the destination. Status uses a live summary and
prerequisites pane at start, and result details and relevant help at end.
The same protection action is pinned under the summary.

```text
+------------------------------------------------+
| ⁧[נעילה]⁩                                    ⁧מצב⁩ |
|                                      מצב ההגנה |
|                         ניהול המכשיר והיישומים |
|                                   תוצאת הבדיקה |
|                                   השהיית ההגנה |
+------------------------------------------------+
|                                  [הפעלת ההגנה] |
+------------------------------------------------+
|     ⁧[מכשיר]⁩ ⁧[תחזוקה]⁩ ⁧[קיוסק]⁩ ⁧[הגנה]⁩ ⁧[מצב]⁩      |
+------------------------------------------------+
```

## AllowedApps — edit the application selection

**Today.** [InventoryScreen](../app/src/main/java/com/example/lockdowndpc/ui/AllowedAppsActivity.kt#L236)
contains mode guidance, search, eight category filters, loading and error
states, and a lazy inventory of apps with origin, observed state, reasons,
toggles and risk-review entries. It already has a fixed Save bar with the
selected-system count. Risk acceptance and save confirmation are separate
screens.

**Split.** Keep search, the current mode and the meaning of a tick together.
Use short list rows showing label, state and an eligible toggle. Open package,
version, classification, reason and readback details in a detail route.
Keep all existing categories in one short filter sheet with an active
filter summary. Protected and unavailable rows stay read-only. Keep one draft
across search, category and detail changes, and preserve the current
revalidation of eligibility on refresh.

**Sticky action.** Keep Save and the selected-system count. Save opens the
existing confirmation even with zero selected system apps. The separate risk
review still presents the exact record, including package, version, prior
state and firmware, before acceptance. Acceptance alone leaves the row
unticked. Finish or report persistence/reapply failure exactly as today.

**Tablet.** Search, filters and compact rows at start. The selected app's
details and eligible controls at end. The Save bar spans the inventory editor
because it saves the complete selection.

```text
+------------------------------------------------+
|                               ⁧אפליקציות⁩ ⁧[חזרה]⁩ |
|                          משמעות הסימון במצב זה |
|                                [חיפוש] [סינון] |
|                                 [ ] אפליקציה א |
|                             [פרטים] רכיב מערכת |
|                                            ... |
+------------------------------------------------+
| ⁧[שמירה]⁩                         ⁧רכיבי מערכת: 1⁩ |
+------------------------------------------------+
```

## SystemPolicy — inspect and change system controls

**Today.** [SystemPolicyScreen](../app/src/main/java/com/example/lockdowndpc/ui/SystemPolicyActivity.kt#L184)
shows the profile and paused/error notices, then Access, Installs, Network and
Device controls. Rows show requested and observed state, support and policy
locks. The page also has Play Store compatibility, scheduled suspension,
built-in Chrome and social-app exemptions, approval recovery and Apply now.

**Split.** Make the root a category index with profile and status. Give the
four existing control groups their own lists, with one detail per control when
more explanation is needed. Give Play compatibility, the schedule and
exemptions separate sub-screens. Keep requested and observed status distinct,
and keep Play and HomeFilter lock reasons visible where they block changes.
Preserve the current control, compatibility, schedule and exemption-grant
confirmations. Existing authorized exemption removals and approval clearing
keep their current semantics.

**Sticky action.** Apply now on the index calls today's reapply handler with
the existing protection-enabled and busy conditions. A detail uses its
existing state-specific change action to open its confirmation, where
applicable. Apply now is a global reapply operation and does not commit a
batch of pending switch edits.

**Tablet.** Category/control index at start and selected section or control
details at end. Keep the root Apply now action attached to the index and
scope a detail action to its pane. A confirmation takes the whole work area
and disables navigation around it.

```text
+------------------------------------------------+
|                           ⁧מדיניות מערכת⁩ ⁧[חזרה]⁩ |
|                               פרופיל ומצב הגנה |
|                                   גישה והתקנות |
|                                     רשת ומכשיר |
|                            חנות, תזמון והחרגות |
+------------------------------------------------+
|                                    [החלה מחדש] |
+------------------------------------------------+
```

## Maintenance — time-limited maintenance window

**Today.** [MaintenanceScreen](../app/src/main/java/com/example/lockdowndpc/ui/MaintenanceActivity.kt#L153)
shows current state, ownership, last outcome and outstanding restoration,
then ordinary capabilities, separately marked emergency access and duration.
It already uses an ordinary review followed by a separate emergency warning
when required. An active window lists capabilities, remaining time, relaxed
and still-blocked controls, and Close now.

**Split.** Overview shows the current window or restoration owed. With no open
window, use a two-page selection flow for capabilities (including the separate
emergency section) and duration. Both pages remain part of the existing
`SELECT` state. Review opens the existing ordinary confirmation with selection,
duration and estimated close time. Keep the emergency warning as the next
separate confirmation only when required. Returning or editing must keep
the existing confirmation invalidation and retreat order. When a window is
open, put countdown and close in the overview and put the full control list
behind a details link, with failures visible in the overview.

**Sticky action.** Set up window on the overview when appropriate, Continue
from capabilities, Review from duration, then the existing Continue or Open
at ordinary review and the existing emergency confirmation if owed. In an
open window, Close now is always in view. Keep automatic expiry, restore
failure and the existing ability to close without opening authority.

**Tablet.** A narrow status and step-summary pane at start, current step or
active-window details at end, with the action under that pane. Steps in the
summary are informational during confirmation and cannot skip any review.

```text
+------------------------------------------------+
|                                  ⁧תחזוקה⁩ ⁧[חזרה]⁩ |
|                                בחירת משך החלון |
|                                    ( ) משך קצר |
|                                   ( ) משך נוסף |
|                               זמן הסגירה משוער |
+------------------------------------------------+
|                                  [בדיקת הבקשה] |
+------------------------------------------------+
```

## KioskConsole — configure or operate a kiosk profile

**Today.** [KioskProfileScreen](../app/src/main/java/com/example/lockdowndpc/ui/KioskConsoleScreens.kt#L178)
has status and errors, Off/Single app/Single site radio choices, configure or
clear, activate or exit when eligible, invalid-target reasons, recovery
guidance and Back. App selection and site entry already use separate screens.
Site entry shows the normalized URL and allowed origin. Activation has its own
warning and recovery instructions.

**Split.** Use a short profile/state screen. The pending radio choice opens
the existing searchable app picker or site editor. Keep pending choice,
saved target and active kiosk visibly distinct. Saving a target only arms it.
Show invalid-target reasons on the status screen, and keep profile-specific
recovery available there and in the existing activation confirmation.

**Sticky action.** For a newly selected app or site profile, Choose app/site.
For a valid saved profile awaiting activation, Activate opens the current
confirmation. For an active profile, Exit is the main action unless the
operator is explicitly configuring another target where currently allowed.
When Off is selected over a saved profile, Clear remains available as the
existing action. Preserve today's busy, eligibility and controller gates for
all actions, including app picker selection and site save.

**Tablet.** Profile choices and current status at start, with eligible apps or
the URL editor and origin preview at end. When operating a saved profile, use
the end pane for the saved target and recovery guidance. Activate, clear
or exit follows the same applicable checks and existing confirmation path.

```text
+------------------------------------------------+
|                                          קיוסק |
|                                    מצב הפרופיל |
|                                       ( ) כבוי |
|                               (*) אפליקציה אחת |
|                                    ( ) אתר אחד |
|                                    הוראות חזרה |
+------------------------------------------------+
|                       [בחירת האפליקציה הנעולה] |
+------------------------------------------------+
```

## HomeFilter — set up or check the network filter

**Today.** [HomeFilterScreen](../app/src/main/java/com/example/lockdowndpc/ui/HomeFilterActivity.kt#L93)
shows status, readback and probe, loading/error/retry, Android support and Back.
An unconfigured device sees nine fields, an optional CA certificate picker
and Enable. Configured state has policy retry, missing-routing feedback as
applicable, and certificate/disable actions dependent on state.

**Split.** Start at status with a short readback summary and a detailed
verification screen. For setup, give VPN package, signer pin, tailnet ID and
login URL a Connection step. Give exit node, organization and PAC URL a
Routing step. Put optional canary URL and expected body plus the optional CA
choice in a Verification step, with the certificate file picker behind its
existing short sheet. Preserve the distinction between Android readback and
a successful live probe. Configured devices get certificate management and
disable on their own routes from status. Retain the Android 10 minimum and
the read-failure and removal-pending states.

**Sticky action.** Start setup when unconfigured, Continue between input
steps, then Enable on the final input step, opening the existing confirmation
after current validation. On a readable configured device, expose the
existing policy Retry. Keep the four enable/disable and CA install/remove
confirmations, plus the current behavior where picking a CA during initial
setup stages it for Enable and picking one while enabled can require its own
install confirmation.

**Tablet.** Status and readback summary at start, selected diagnostics or
setup step at end. Put configured actions under the applicable pane. Keep
each confirmation as a dedicated decision across the work area.

```text
+------------------------------------------------+
|                              ⁧סינון ביתי⁩ ⁧[חזרה]⁩ |
|                                      שלב אימות |
|                            [כתובת בדיקת סינון] |
|                              [תוכן תשובה צפוי] |
|                                  [בחירת תעודה] |
+------------------------------------------------+
|                                 [הפעלת הסינון] |
+------------------------------------------------+
```

## DeviceHealth — inspect and export device health

**Today.** [DeviceHealthScreen](../app/src/main/java/com/example/lockdowndpc/ui/DeviceHealthActivity.kt#L107)
has a local-only report, loading and errors, read-only refresh, Export after
the full report and Close. The report covers findings, policy, kiosk, updates,
management identity, last reconciliation and platform. Export opens a
confirmation and copies a separately redacted report to the clipboard, with an
audit event for the action.

**Split.** Under Device, provide a short health overview and a list of report
sections. Selecting a section opens its report detail. Keep access to the
complete local report and the same local-only notice. Retain the report
collector, formatting and refresh behavior.

**Sticky action.** Export report stays in view on the health overview and
opens the existing confirmation. Confirm copies the same redacted report
with the existing sensitive clipboard handling. Back returns to Device.

**Tablet.** Report sections at start and selected section at end with a
bounded text measure. Export sits under the section index because it covers
the full report.

```text
+------------------------------------------------+
|                           ⁧בריאות המכשיר⁩ ⁧[חזרה]⁩ |
|                          הדוח מוצג במכשיר בלבד |
|                                     מצב המכשיר |
|                                      פרטי הדוח |
+------------------------------------------------+
|                                    [ייצוא דוח] |
+------------------------------------------------+
```

## Review and verification

- Reuse the existing action handlers and route pending actions to the same
  confirmation components. Preserve warnings, cancellation, busy/back rules,
  identity of the pending request, session and authority checks at their
  current boundaries, and exact write, audit and verification behavior.
  Keep the existing shared 500 ms guard starting at the first positioned frame
  and the repeat-tap guard. When a confirmation action moves to the footer,
  move only its placement and keep its warning and Cancel intact. Maintenance
  keeps its own ordered state machine.
  Apply, pause, reapply, removals and other actions that currently have no
  extra confirmation retain their current path.
- Keep the existing horizontal-overflow assertion. Add per-route action and
  height checks as each screen lands. At 360 and 390 dp in Hebrew RTL and
  English, verify the whole primary target is visible at the initial scroll
  position, outside the scroll container, and reachable with gesture insets,
  keyboard and large text. Exercise empty/error/busy variants and the inventory
  fixture. At 768 and 1024 dp in landscape, verify rail, both panes, action
  ownership, resizing, focus order and back behavior.
- Run [PolicyConfirmationScreenTest](../app/src/test/java/com/example/lockdowndpc/ui/PolicyConfirmationScreenTest.kt)
  and focused flow tests for the changed routes. Include Cancel/Back, expired
  session, rapid taps, busy-state navigation and confirmation order. Use a
  physically provisioned test device for kiosk recovery, maintenance
  expiry/restoration and HomeFilter readback, certificate and teardown. Review
  Hebrew and TalkBack on a compact phone and a landscape tablet or emulator.

## Recommended PR order

1. **Shared layout and Main.** Add the fixed action slot and adaptive shell.
   Move Main into the five roots with links to the existing screens. Cover
   authorized entry, lock, Back, tab/rail parity and the existing Main actions.
2. **KioskConsole.** Pin profile actions and adapt the existing pickers.
   Review arm versus activate, confirmation, busy state and recovery.
3. **SystemPolicy.** Put Apply now in view and split categories and exceptions.
   Review all existing confirmation and dependency-lock paths.
4. **HomeFilter.** Split setup and configured diagnostics, keeping validation
   and certificate transitions on their existing paths.
5. **AllowedApps.** Compact inventory, add detail and tablet panes, and retain
   the existing fixed Save, classification and risk-review behavior.
6. **Maintenance.** Split selection and status, and verify both review paths,
   early close, expiry and restoration.
7. **DeviceHealth.** Split report browsing and pin export. Verify consent and
   redaction with the existing exporter.

Each PR carries the checks for its own screens and leaves the existing routes
usable. Run a combined compact/landscape regression pass before rollout.

## BLOCKERS

- **Planning.** None identified. The 360 dp advisories are the supplied baseline.
- **Implementation verification.** Produce fresh Hebrew RTL layout measurements
  for every changed route and verify real-device policy effects before rollout.
  The English layout advisory alone cannot establish either.
