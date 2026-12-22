# Kiosk mode

Maakeh 0.5 has three explicit operating profiles:

| Profile | `KioskMode` | What it does |
| --- | --- | --- |
| Managed app filtering | `OFF` | The 0.4 behaviour: allow/block lists, browser and store blocking, link interception. No lock task, no HOME takeover. |
| Single-app kiosk | `SINGLE_APP` | Android Lock Task pinned to exactly one administrator-selected application. |
| Single-site kiosk | `SINGLE_SITE` | Lock Task pinned to an in-app WebView confined to exactly one HTTPS origin. |

Kiosk is **opt-in**. An upgrade never enables it: `KioskConfigStore` starts at
`KioskMode.OFF` / `KioskState.OFF`, a corrupted mode preference falls back to
`OFF`, and `KioskStateMachine` refuses every path into `ACTIVE` that does not
begin with an authenticated `CONFIGURE`.

## Security boundary

Kiosk mode contains **a cooperative user on a Device Owner-provisioned device**.
It is not a defence against a determined attacker with physical possession, a
bootloader unlock, ADB, or a firmware flash — the boundaries in [`SECURITY.md`](../SECURITY.md)
still apply.

Specifically in scope:

- A student cannot reach another application, the launcher, Overview, the
  notification shade, or the keyguard while Lock Task holds. On API 28+ the power
  menu is suppressed too; on API 26–27 there is no feature selector, so the
  platform's legacy behaviour decides and the power menu is not claimed.
- In a **single-app** kiosk on API 28+ the Home key is deliberately enabled and
  returns to `KioskHostActivity`, never to a launcher: `KioskHostActivity` is the
  registered HOME activity and Lock Task refuses to start any activity outside the
  allowlist, so a vendor launcher that won the preference race cannot be reached
  either. What Home buys is the contained kiosk home surface, and with it the
  administrator gesture. It grants nothing — see "Administrator entry" below.
- A student cannot navigate the single-site WebView off the configured origin
  (unless the administrator set [open navigation](#open-navigation-kiosknavigation-open)),
  open a popup, follow an `intent://` link into another app, download a file, or
  proceed through a TLS error.
- A reboot returns to the configured kiosk target rather than to a launcher.
- Leaving, switching or reconfiguring kiosk requires an authenticated
  administrator session.

Explicitly **out of scope**:

- **Single-site kiosk is navigation containment, not a network firewall.** The
  guard in `KioskNavigationGuard` decides top-level navigation only.
  Sub-resource loads — scripts, fonts, images, XHR/fetch to a CDN or an API on
  another host — are not restricted, because real school portals are cross-origin
  by construction. A page on the allowed origin can still talk to the wider
  internet, and content it embeds can render arbitrary remote data. If a
  deployment needs network-level restriction, that belongs to the network, not to
  this WebView.
- Physical attacks, recovery mode, unlocked bootloaders, and OEM backdoors.
- Screen mirroring, external displays, and accessibility services installed
  outside Maakeh's control.

## Authorization

Every operator-facing transition goes through `KioskController`, which derives
the administrator session from `AdminSession` itself rather than accepting an
"authenticated" flag from its caller. The pure rules live in `KioskStateMachine`:

```
OFF --CONFIGURE(admin,valid)--> ARMED --ENTER(admin,valid)--> ACTIVE
ACTIVE --EXIT(admin)--> ARMED --CLEAR(admin)--> OFF
ACTIVE --BOOT_RESTORE(no admin, valid)--> ACTIVE
ACTIVE --BOOT_RESTORE(no admin, invalid)--> FAULT
{ARMED,ACTIVE} --FAULT--> FAULT
```

`BOOT_RESTORE` is the only unauthenticated route into `ACTIVE`, it is reachable
only from a persisted `ACTIVE`, and it can never reach `ARMED` or `OFF`. A reboot
is therefore not a way out of kiosk.

`KioskController` is a backend surface: nothing in it is exported, and no
component exposes an intent that changes kiosk state.

### Console flow

The operator-facing flow lives inside the authenticated `MainActivity` console,
under **Kiosk profile → Operating profile**. It is four screens, and the split is
the point: no single tap can take a classroom device away from the person holding
it.

| Screen | What it does | Authorization |
| --- | --- | --- |
| Operating profile | Shows the current profile, state and target; offers the three profiles as a radio group | `AdminSession` |
| Choose the locked app | Searchable list of eligible single-app targets | `AdminSession` |
| Set the locked website | HTTPS editor with a live normalized address and allowed origin | `AdminSession` |
| Lock this device? | Confirmation and recovery explanation, then activation | `AdminSession` |

Selecting a profile is a *pending* choice. Saving it calls
`KioskController.requestConfigure`, which only reaches `ARMED` — nothing an end
user can see changes. Locking is a separate, confirmed step
(`requestEnter`). Exiting (`requestExit`) and removing the configuration
(`requestClear`) are equally explicit.

Every one of those four screens is marked `requiresSession`, so the console drops
to the PIN screen on resume if the three-minute administrator session has
expired. That check is a courtesy: `KioskController` reads `AdminSession` itself,
so a screen cannot assert that it is authenticated.

The console's own **dialogs** re-check the session at *save*, not only when they
were opened. `AdminSession` expires on wall time rather than on interaction, so a
console left on a desk with the blocking-method or display-language dialog open
could otherwise be saved by whoever picked the device up three minutes later —
and that write commits before the console drops back to the PIN screen. Rotating
the recovery code goes through a confirmation dialog for the same reason it is
routed through `requireSession` again: it revokes a standing credential a school
holds off-device, and the row directly above it is "Change the administrator PIN".

The **display-language picker stays in the authenticated console** (Display →
Display language) and is deliberately absent from the locked kiosk surface. The
kiosk host still renders in the chosen language: it extends `AppCompatActivity`
for exactly that reason, which is what applies the persisted per-app locale below
API 33.

A console caller waits for the serialized policy pass that a kiosk transition
queues (`KioskController.requestX(context, onPolicyReconciled)`), because leaving
kiosk clears this package's persistent preferred activities — taking the
managed-filtering link handlers with it — and that pass is what puts them back.
Reporting "managed filtering is in force again" before it finishes would be a
claim the device has not made yet.

### Administrator entry from inside kiosk

`AdminEntryGesture` — seven taps within three seconds in the **top corner on the
side the text starts from** (top-left in English, top-right in Hebrew) — starts
the existing console through `KioskAdminEntry.consoleIntent`. That intent is
always **explicit** (it names `ui.MainActivity`), carries no authority, and lands
on the locked PIN screen. There is no secret code path and no hardcoded PIN; the
gesture buys an opportunity to authenticate, nothing more. The DPC package stays
on the Lock Task allowlist precisely so this recovery route works.

The counter observes `KioskHostActivity.dispatchTouchEvent` and **forwards the
event untouched**. Up to 0.5.0 it was an invisible, click-consuming 56 dp `View`
laid over the surface, which swallowed every touch in the one square where a
school portal puts its logo, its home link or its hamburger menu — in either
direction, because the target mirrors with the layout. The hit test itself is
pure (`AdminEntryCorner`) and unit tested in both directions.

#### Reaching the gesture in a single-app kiosk

The gesture only helps if the screen it lives on is reachable. In 0.5.0 it was
not: single-app mode handed the display to the pinned package and pinned Lock Task
to `LOCK_TASK_FEATURE_NONE`, so a target that traps Back — a full-screen player,
an exam client, a signage app — left `KioskHostActivity` unreachable for as long
as it ran. The console promised a recovery path that did not exist, and
re-provisioning (a wiped classroom device) became the first resort rather than the
last.

The supported Device Owner shape is used instead. `KioskRecoveryPolicy` decides
two things, both pure and unit tested:

| Decision | Rule |
| --- | --- |
| `allowHomeKey(mode, homeRegistered)` | `LOCK_TASK_FEATURE_HOME` is set **only** for `SINGLE_APP`, and **only** once `addPersistentPreferredActivity` has actually made this DPC the HOME host. Single-site needs nothing — its host *is* the foreground activity. |
| `surfaceFor(mode, configValid, targetLaunched)` | The first pass of a single-app host starts the target. Every later resume — the Home key, or a target that closed itself — renders the **contained kiosk home** instead of relaunching. |

The contained kiosk home names the locked application and offers one action,
"Return to the app", plus the corner gesture every surface of this activity
carries. It is not an exit: the console it can reach still opens on its PIN screen,
and `KioskController` re-derives `AdminSession` for every transition regardless.

`KioskController.reconcile` therefore enables the host component and registers the
HOME preference **before** applying the feature set that depends on them. If the
platform refuses `LOCK_TASK_FEATURE_HOME`, the minimal set is reapplied and
`kiosk-lock-task-home-unavailable` is recorded, so the console reports "recorded,
but the device did not confirm every step" rather than implying a recovery route
that is not there. On **API 26–27** there is no feature selector at all, so Home
is not available and the gesture is reachable only once the pinned app closes;
`kiosk_recovery_single_app` says exactly that, in both languages.

Because nothing relaunches on its own any more, the 1.5 s relaunch cooldown is
gone: there is no loop left for it to break, and a target that bounces straight
back now lands on the kiosk home instead of an error screen claiming the app is
unavailable.

**The trade-off, stated.** A single-app target that closes *itself* now shows the
kiosk home rather than being relaunched automatically. The host could tell the two
apart by watching `onNewIntent` for the HOME intent and auto-relaunching otherwise
— but if any build did not deliver that intent, the host would relaunch over the
recovery surface and the P1 would be back. This fails toward reachability
deliberately: the cost is one tap on "Return to the app", the alternative is an
unrecoverable classroom device.

**Administrator note.** The target is invisible and its hit area is one 56 dp
square out of a full display, so it is not something a student finds by pressing
the screen; it is something you have to know about and aim at. The three-second
window means a slow, exploratory tap sequence does *not* complete it. Brief every
person who is expected to service these devices, and treat the gesture as a
convenience rather than as a secret: the security boundary is the PIN, not the
corner.

### Administrator settings inside the kiosk

A small settings icon (⚙) sits next to the clock on the tile screen, in the
site header, and on the offline, error and single-app home screens. It is there
so a teacher can fix the classroom basics without leaving the kiosk:

1. A tap asks for the administrator PIN. The PIN goes through the console's own
   verification (`AdminPinStore.verifyAndUnlock`): a wrong PIN changes nothing,
   is audited (`kiosk.admin.controls.refused`) and counts toward the same
   progressive lockout as the console PIN screen. A recovery code does not open
   the sheet; it hands over to the console's PIN reset.
2. A match opens the ordinary three-minute administrator session and a sheet:
   - **Wi-Fi**: the visible networks (one row per SSID, strongest first) and
     "Add a network" (name, open / WPA2 / WPA3 personal, password typed on the
     device). Enterprise (EAP) and WEP networks are not offered.
   - **Screen brightness**: a slider and "Automatic".
   - **Media volume**: a slider in percent.
3. Closing the sheet, leaving the screen or the session timing out ends the
   session. The sheet never leaves lock task and never opens a maintenance
   window.

Students see only the clock, the battery, the read-only network status and the
power menu; without the PIN the icon shows nothing else. The icon is shown only
under a local PIN (`LOCAL_PIN` mode with a PIN set) and only while
`kiosk.adminControls` is not `false`.

A remotely managed tablet has no local PIN, so it never shows the icon. There,
a "Connect to Wi-Fi" button lets anyone at the tablet bring back a network the
school **already approved**, and nothing else:

- **Offered** only while all of these hold: the device is `REMOTE` (or has a
  committed remote intent), the kiosk is configured to hold the device and lock
  task is active, the device is known to have no working network (no default
  network with validated internet access; connectivity that cannot be read counts
  as online, so the button fails closed), at least one approved profile is still
  saved exactly as approved (below), and
  `kiosk.adminControls` is not `false`. It replaces the read-only network status
  and also shows on the offline screen.
- **Approved profiles** are the networks a policy document (`wifi.networks`) or
  the provisioning QR code saved, with their stored credentials. A network added
  from the PIN sheet is not one of them. A profile is offered and enabled only
  when the platform still lists it exactly: the same SSID **and** security type
  under the stored network id, and that id is owned by this Device Owner (Android
  12+, from the caller-configured list) or, on Android 8-11, was recorded in the
  current boot (the same boot-bound rule removals use). A profile found under
  another id or another security type is never offered or enabled.
- **The sheet** lists the approved networks by name and offers one action,
  "Try now", which enables them (one is joined at once; several are enabled for
  auto-join and the platform is asked to reconnect). It needs no scan results, so
  it works on API 26-32 tablets that list no nearby networks. There is no "Add a
  network", no name field and no password field.
- **It never writes credentials**: no new network, and no changed password or
  security type on any profile. Adding a network or changing a password still
  needs an administrator: the local PIN, or a network delivered in policy.
- **Re-checked at the moment of use**: every tap takes the Wi-Fi store's lock and
  then, immediately before acting, re-reads lock task, management mode (or the
  committed remote intent), the network and the approved profiles; when the offer
  no longer holds, nothing is done and the sheet closes. It also closes as soon as
  the network works. Android may still auto-join other networks that were already
  saved once Wi-Fi is on; those auto-join without the button anyway.
- **Audited** as `kiosk.wifi.reconnect` in a separate, small buffer of per-day
  counter rows (attempt count and last result, updated in place, at most 14
  rows), never in the shared security log, so no number of attempts can push a
  security event out of that log.

Without the button (and without open Wi-Fi access, below), a remote kiosk that
loses its network can be reached again only by spending an emergency recovery code.

#### Open Wi-Fi access (`kiosk.wifiAccess: "open"`)

`kiosk.wifiAccess` decides who may change Wi-Fi from inside the kiosk:

- `"approved"` (the default, also when absent): everything above. The PIN sheet
  adds networks; without a PIN a remote kiosk with no network only re-enables the
  approved profiles.
- `"open"`: **anyone at the tablet** may join any network, with no PIN, no admin
  code and no server. The school accepted that students may join another network:
  the kiosk still limits browsing to its allowlisted sites.

With `"open"`:

- **Offered** whenever the kiosk is configured to hold the device and lock task is
  active: online or offline, under `LOCAL_PIN` or `REMOTE`, whatever
  `kiosk.adminControls` says (a fleet policy cannot set that local field). The
  network status next to the battery becomes a Wi-Fi button ("Wi-Fi (connected)"
  online, "Connect to Wi-Fi" offline). A site without a launcher shows the
  connected Wi-Fi button above the page. When the kiosk is offline, the offline
  screen and the banner over a loaded page offer the same button. The banner
  disappears when the connection returns.
- **The picker** is the Wi-Fi part of the PIN sheet: the visible networks and "Add
  a network" (name, open / WPA2 / WPA3 personal, password typed on the device).
  Enterprise (EAP) and WEP are not offered. There is no brightness, no volume and
  no administrator session. On a remote kiosk with no network the picker also
  shows "Reconnect to the approved networks" while the offline button would be
  offered.
- **On Android 12L and earlier** (API 26–32, including the Galaxy Tab A7 Lite) the
  platform lists no nearby networks to this DPC (no location permission is
  declared), so the list stays empty and the network is added by name with "Add a
  network". Android 13+ lists them.
- **The save** goes through the same Device Owner path as the PIN sheet
  (`KioskWifi.add`, then `WifiNetworks.save`): owned by the DPC, auto-joining,
  recorded as a `DEVICE` network outside the document's managed set. A network a
  policy or the QR code manages is never saved over (`wifi-managed-network`): it is
  already saved and joins on its own, and a wrong password typed at the tablet must
  not break the school network. Only the PIN sheet or a policy changes it. Lock
  task stays on, `DISALLOW_CONFIG_WIFI` stays on, and the Settings
  app is never opened.
- **Re-checked at the moment of use**: each save takes the Wi-Fi store's lock and,
  immediately before saving, re-reads `kiosk.wifiAccess`, the kiosk state and lock
  task. When access was withdrawn (or the kiosk left) nothing is saved and the
  picker closes; it also closes on its own within seconds.
- **Audited** without the password. Every attempt is counted as `kiosk.wifi.open`
  in the PIN-less counter buffer (result code and security type). The first 10
  attempts of each UTC day also go to the security log with the network name and
  security type, so the log shows who-joined-what without letting repeated taps
  push other events out of it.
- **A signed fleet policy may set it**, unlike `adminControls`, `brightness` and
  `volume`. A remote pass stores the fleet policy's value and keeps the tablet's
  local controls. Tablets and the server must run a build whose contract knows the
  field before a policy carries it: an older build refuses the whole policy
  (`doc-field-unknown`).

Brightness and volume are stored as `kiosk.brightness` and `kiosk.volume`, the
same fields a policy document sets, so `get-policy` shows what the sheet chose.
These three fields (`adminControls`, `brightness`, `volume`) are local-only: a
signed fleet policy that carries any of them is refused, and a remote pass keeps
the values the tablet already has.
The Wi-Fi picker goes through one seam, `kiosk/KioskWifi`, whose `Adder` saves
through the Wi-Fi store's Device Owner gateway (`wifi/WifiNetworks.save`), the
same path as `localPolicy.wifi.networks`: owned by the DPC and auto-joining. A
network added here stays outside the document's managed set (see
[provisioning.md](provisioning.md#pre-configured-wi-fi-networks)); headless, the
owner lists it in `wifi.networks` instead.

| Control | Device Owner call | API 26–27 | API 28–32 | API 33–36 |
| --- | --- | --- | --- | --- |
| Join / add Wi-Fi | the Wi-Fi store's gateway: `WifiManager.addNetwork`, `enableNetwork` (deprecated for apps at API 29, still allowed for the Device Owner) | yes | yes | yes |
| Visible networks | `WifiManager.getScanResults` | not listed: no location permission is declared; add by name | not listed; add by name | `NEARBY_WIFI_DEVICES` (`neverForLocation`), granted by the Device Owner |
| Brightness | `DevicePolicyManager.setSystemSetting(SCREEN_BRIGHTNESS[_MODE])` | not available: only the kiosk window is dimmed | yes | yes |
| Volume | `AudioManager.setStreamVolume(STREAM_MUSIC)` | yes | yes | yes |

`DISALLOW_CONFIG_WIFI` (`systemControls.wifi_configuration`) stays on: it
limits the user and ordinary apps, not the Device Owner, so no restriction is
lifted to join a network. Lock task does not limit any of these calls. Without
location permission Android hides the current network's name, so on API 33+
the sheet may say "Connected to Wi-Fi" without the SSID.

### No internet

A student never looks at a blank or white page. `KioskOfflineState` (a small
state machine, tested on its own) decides, and the kiosk host draws:

| Situation | What the student sees |
| --- | --- |
| The site opens while there is no network | The full-screen message at once; nothing is loaded. |
| A main-frame network error (DNS, refused, reset, timeout in the network stack) | The full-screen message over the WebView's own error page, which never replaces it. |
| HTTP 5xx on the page itself | The full-screen message. A 4xx page is left as the site draws it: sign-in pages answer 401 and 403 with real content. |
| 45 s of loading with nothing on screen | The full-screen message (the load is stopped). |
| The network drops under a page already on screen | The page stays (the student may still be reading) and a small "no internet" banner appears over it. |

The message is "אין חיבור לאינטרנט – קראו למורה" in Hebrew and "No internet
connection – please call your teacher" in English, in the kiosk language,
with a line that says whether the kiosk is waiting for the network or the site
is not answering, a large "try again" button, "All websites" when there are
other tiles, and the administrator settings icon (so a teacher can join a
network right there). When the network returns the page loads again after
1.5 s without a tap; while the network is up but the site keeps failing, the
kiosk retries after 5, 10, 20, 40 and then every 60 s. The tile screen's
read-only status shows "connected" or "no network".

There is deliberately no `kiosk.offlineMessage`. The default says what a
student needs in both shipped languages; a free-text override would be a new
field in the signed fleet contract (every v1 field stays forever), could not be
checked for Hebrew/English parity the way the shipped strings are, and would
put administrator-entered text on the one screen that must stay clear when
everything else has failed. A school that wants a different wording changes
the string resources, where the locale-parity check covers it.

## Lock Task

`KioskController.reconcile` sets:

- `setLockTaskPackages(admin, {dpcPackage} ∪ {target if SINGLE_APP} ∪ {app tiles if
  MULTI_SITE})` while the kiosk is `ACTIVE`, and verifies each entry with
  `isLockTaskPermitted`. A pinned app or app tile is filtered through the refusal
  rule again on every pass (`KioskController.allowedLockTaskApps`), so a stored
  browser never reaches the allowlist.
- The kiosk HOME preference: an `ACTION_MAIN` + `CATEGORY_HOME` persistent
  preferred activity pointing at `KioskHostActivity`, plus enabling that
  component. Both are removed on exit. This is applied **before** the feature set,
  because the feature set can depend on it.
- `setLockTaskFeatures` on **API 28+**, per profile:
  `LOCK_TASK_FEATURE_NONE` for single-site and for a fault state under managed
  filtering — no Home, no Overview, no notifications, no system info area, no
  global actions, no keyguard — and `LOCK_TASK_FEATURE_HOME` for single-app and
  for a multi-site kiosk with app tiles, where Home is the route back to the DPC's
  own kiosk home or tile launcher and to the administrator gesture (see above). Everything else stays suppressed either way. The visible
  cost is that the power-button menu is unavailable while kiosk holds; a device is
  still powered down by holding the power button. On **API 26–27** there is no
  feature selector at all and Lock Task uses the platform's legacy behaviour, so
  neither the power-menu claim nor the Home route applies there.

`KioskHostActivity` is declared `android:enabled="false"` in the manifest, so the
HOME component simply does not exist on a device that never enabled kiosk. HOME
is never hijacked in the managed-filtering profile.

### Persistent preferred activities

Android can only clear persistent preferred activities per package, so removing
the kiosk HOME preference also removes the `http`/`https` link handlers that
managed filtering installs. `KioskConfigStore` tracks whether a kiosk HOME
preference is installed; `LockdownPolicyController.apply()` calls
`KioskController.reconcile` **before** `routeLinks`, so the link
handlers are re-registered in the same pass. `pause()` calls it afterwards, so an
active kiosk keeps its HOME preference even while managed filtering is paused.

## Single-app kiosk

A target is accepted only when it is explicitly selected and
`KioskConfigValidator` confirms it is installed, enabled, launchable, not the DPC
itself, and not a protected package. The resolver
(`KioskController.resolveTarget`) reads `PackageManager`; the decision is pure and
unit tested.

**Protected** is decided by `KioskAppCatalog.isProtectedFromKiosk`, which is the
single rule the console picker filters with *and* the resolver feeds into the
validator. It covers three classes:

| Class | Why it may not be pinned |
| --- | --- |
| `ESSENTIAL_SYSTEM_PACKAGE` | Taking over system UI, settings or an IME is not repairable from the console. |
| `MANAGEMENT` | Pinning the management transport would trade remote access for containment. |
| `KIOSK_ESCAPE_SURFACE` | A file manager or documents picker *is* the way out. Hiding it everywhere else and then pinning it as "the one allowed app" would be self-defeating. |

The escape-surface exclusion is the one a picker built on "installed and
launchable" alone gets wrong: `com.android.documentsui` passes every device
check. `KioskAppCatalogTest` pins every entry of `KIOSK_ESCAPE_SURFACES`,
`ESSENTIAL_SYSTEM` and the management records as non-selectable.

Classification uses an **empty** administrator-selected system set on purpose: an
operator opting a system app into ordinary allow/block management must not
thereby make an escape surface eligible as the pinned kiosk application.

The picker lists installed, launchable applications **including ones this policy
currently hides**, and including remembered packages the DPC has managed before.
Hidden packages are invisible to `getLaunchIntentForPackage`, so both the picker
and `resolveTarget` resolve launchability with `queryIntentActivities` under
`MATCH_UNINSTALLED_PACKAGES | MATCH_DISABLED_COMPONENTS`. Pinning a hidden app is
legitimate: `applyPackagePolicy` unhides the kiosk target on the next pass. Each
row shows the application label and the package name, the label isolated without
a forced direction and the package name isolated left-to-right so its
dot-separated segments keep their order inside a Hebrew page.

Launch mechanism by API level:

- **API 28+**: `ActivityOptions.makeBasic().setLockTaskEnabled(true)` starts the
  target directly into Lock Task.
- **API 26–27**: the host calls `startLockTask()` and the allowlisted target
  inherits the locked task.

If the target cannot be launched, or comes straight back to the host within
1.5 s, the host shows its error state instead of relaunching in a loop or falling
back to a launcher.

## Single-site kiosk

`KioskUrl.normalize` accepts only an absolute, hierarchical, credential-free
HTTPS URL with an ASCII host containing at least one dot and no dot-segments. It
rejects `http`, `intent`, `javascript`, `data`, `blob`, `file`, `content`,
custom app schemes, opaque URIs, embedded credentials, whitespace, control
characters and backslashes. Internationalized domains must be configured in their
punycode (`xn--`) form; non-ASCII hosts are rejected outright, which removes the
homograph class rather than trying to detect it.

The containment unit is the **origin** — scheme, host, effective port.
`https://portal.school.example` does not imply `https://mail.school.example`,
`https://school.example`, or `https://portal.school.example:8443`.

The console editor normalizes as you type and shows **both** the opening address
and the derived allowed origin before anything is stored, because those are
different things and an operator has to see which containment they just asked
for. It also states, on the same screen, that links leaving the origin are
blocked and that this is not a network firewall. Both values are rendered
left-to-right isolated so a Hebrew console does not reorder a URL. The same
`KioskUrl.normalize` rule runs in the editor and on the device, so nothing is
accepted in the console that the device would then refuse.

`KioskNavigationGuard` is consulted from `shouldOverrideUrlLoading`, which
Android calls for **subframe navigations as well as top-level ones** on API 24+.
The guard therefore blocks a cross-origin iframe navigation too. That is a
deliberate fail-closed choice and a real compatibility cost: a portal that embeds
a third-party widget by navigating an iframe cross-origin will show the blocked
notice. Sub-resource loads — scripts, fonts, images, XHR — are *not* filtered, so
the containment remains navigation containment rather than a network control.

WebView configuration in `KioskHostActivity`:

| Setting | Value | Why |
| --- | --- | --- |
| JavaScript | enabled | Real school portals require it. |
| `JavascriptInterface` bridges | none, ever | Page script gets no path into the DPC. |
| File / content access | off | Includes `file://`-origin access flags. |
| Multiple windows, auto-opened windows, `onCreateWindow` | off / refused | A popup would bypass the navigation check. |
| Downloads | refused with a notice | |
| Mixed content | `MIXED_CONTENT_NEVER_ALLOW` | |
| TLS errors | `handler.cancel()` + error state | Fail closed; never "continue anyway". |
| Safe Browsing | on | |
| Third-party cookies | off | |
| Geolocation, form data, autoplay | off | |
| WebContents debugging | only in debuggable builds | Off in release. |
| Long-press | consumed | Removes the "Web search" escape from the text selection menu. |
| `onRenderProcessGone` | detach, destroy, show the error state | Without it a renderer crash kills the process — and that process is HOME while kiosk holds, so the device would sit in a crash loop with no launcher behind it. |
| Back | `OnBackPressedCallback`, permanently enabled | Goes back inside the WebView when it can, and is swallowed otherwise. Registered on the dispatcher rather than by overriding `onBackPressed`, which at `targetSdk 33+` is no longer invoked for a back *gesture* — only for the legacy button. |

A blocked navigation or download shows a transient notice and leaves the page
intact; it never throws away a session the user legitimately started. Network
failures, TLS failures, and an unusable configuration show the full error state
with a retry — never another browser or launcher.

## Multi-site kiosk

`MULTI_SITE` (0.6.0) locks the device to the same hardened WebView host, behind
a launcher of one to four large tiles. Each tile is a label and an HTTPS start
address, validated by the single-site rule above (`KioskSites.normalize` runs
`KioskUrl.normalize` on every address), plus:

- labels are required, at most 40 code points, without control characters or
  bidi embeddings, overrides or isolates; addresses are deduplicated after
  normalization;
- up to eight optional **extra allowed origins** — bare HTTPS origins with no
  path, query or fragment — for sign-in flows on another host. They are
  navigable but never shown as tiles.

Containment is the union of every tile's origin and the extra origins, matched
origin by origin exactly like single-site (`KioskNavigationGuard.evaluateAny`).
The WebView settings in the table above apply unchanged; there is one WebView
for all tiles, so cookies and storage are shared and a student stays signed in
when switching tiles.

On the device:

- With two or more tiles the host opens on the launcher; with one it opens the
  site directly.
- A bar above the page shows the tile name and an **All websites / כל האתרים**
  button back to the tiles. Back walks the page history first and returns to the
  tiles at the root; on the launcher it is swallowed — back never leaves the host.
- The administrator corner gesture works on the launcher, the page and the error
  state, because all of them are this one activity.
- Lock task holds only Device Guard itself, plus the app tiles below. No browser
  is allowlisted.

### App tiles

A multi-site kiosk can also show **installed apps** as tiles, after the site
tiles: at most four app tiles (`KioskSites.MAX_APPS`) and six tiles in total
(`KioskSites.MAX_TILES`), with at least one site. Each app tile is a package
name and an optional label; without a label the tile shows the app's own
(sanitized) name and icon.

- **Which apps.** An app tile goes through exactly the single-app target rule:
  `KioskController.resolveTarget` and `KioskAppCatalog.isProtectedFromKiosk`, plus
  browser evidence on the device. Browsers, app stores, Settings, social and
  messaging apps (unless exempted and signer-verified), the setup wizard, file
  managers and every other escape surface or essential system component are
  refused (`app:essential-system-component`), as are Device Guard itself and an
  app that is not installed, enabled and launchable. The console picker offers
  only what that rule accepts, and the controller, the host and the shell
  bridge check it again against the device.
- **Containment.** While the kiosk is `ACTIVE` the app tiles are added to the
  lock-task allowlist and nothing else is, so no other package can start as a
  new task. Lock task does **not** stop an app from starting another package's
  activity inside its own task (a Custom Tab, a store's detail page, a share
  sheet target). So while a kiosk with app tiles contains the device, Device
  Guard suspends every installed browser, store and social app (the catalogued
  ones and every package with browser evidence; `KioskTileContainment`), even
  when managed filtering is paused, and re-asserts that at the end of every
  policy pass. App tiles are allowlisted, and open from the launcher, only once
  every suspension is verified. Only packages that were not already suspended
  are recorded as Device Guard's, and those are released when the kiosk stops
  containing the device or loses its app tiles. The policy engine keeps the app
  tiles themselves visible and unsuspended, as it does a single-app target.
- **Settings.** Essential system components, Settings among them, are never
  suspended. An app that opens a Settings screen in its task reaches only what
  the student kiosk floor's system policies leave (see "Reset, Safe Boot and
  debugging in the student kiosk" below). A single-app kiosk has the same
  exposure.
- **Not contained.** The WebView navigation guard covers Device Guard's own
  WebView only. An app's own embedded web view is the app's business; choose
  apps that do not browse the open web.
- **Getting back.** A kiosk with app tiles enables `LOCK_TASK_FEATURE_HOME`
  (`KioskRecoveryPolicy.allowHomeKeyFor`); HOME resolves to the kiosk host and
  shows the tiles again. Closing the app (Back at its root) also lands on the
  tiles. The launcher always shows first when there are app tiles, even with a
  single site, and nothing reopens an app on its own, so there is no relaunch
  loop. Overview and notifications stay disabled.
- **Faults.** An app tile that is uninstalled or becomes a browser fails
  validation, so the host moves the kiosk to `FAULT` (safe error screen, lock
  task held) instead of opening it. A damaged stored value decodes to an
  invalid tile and fails closed the same way.

Configure app tiles in the console (**Set the locked websites → App tiles**),
with `appN-package` / `appN-label` extras on the shell bridge's
`set-multi-site`, or with `kiosk.apps[]` in a local policy document
([provisioning.md](provisioning.md#remote-kiosk-configuration-over-adb)).

### Example: two school sites

| Tile | Address |
| --- | --- |
| מעקב למידה | `https://maakav-lemida.com` |
| קידום קריאה | `https://kidumlemida.com` |

Extra allowed origins: `https://kvofzfquirmrvuvmyceu.supabase.co` (the Supabase
auth server behind קידום קריאה). Email-and-password sign-in inside a site needs
nothing more. Google sign-in additionally needs `https://accounts.google.com`, but
Google refuses OAuth inside embedded WebViews (`disallowed_useragent`), so plan on
email/password accounts for students.

### Old System WebView compatibility

Classroom tablets may keep an old Android System WebView (the Tab 7 WiFi on
Android 12L ships WebView 102). Since 0.7.6 `KioskWebCompat` adds small,
feature-detected polyfills to every page of the kiosk WebView. The first one is
`AbortSignal.timeout` (Chrome 103): without it a site that calls it throws a
`TypeError` and its data never loads (seen on קידום קריאה). The script is
registered at document start for every origin
(`WebViewCompat.addDocumentStartJavaScript`, androidx.webkit) where the WebView
supports it, and otherwise run from `onPageStarted`. On a WebView that has the
API it does nothing. It adds no JavaScript bridge and widens nothing.

### Open navigation (`kiosk.navigation: "open"`)

Some sites navigate to origins that come from their own data, so nobody can
list them in `allowedOrigins` (at most eight exact origins). For those, a site
kiosk (`SINGLE_SITE` or `MULTI_SITE`) can set `"navigation": "open"` (0.7.6).
The default, `"sites"`, is the containment described above.

With `"open"`, `KioskNavigationGuard` allows any `https://` address with a
host, in the main frame and in subframes. It is deliberately looser than the
rule for configured targets: long sign-in URLs, ports and IP hosts pass. What
stays exactly as with `"sites"`:

- every other scheme is refused: `http`, `file`, `content`, `intent`,
  `android-app`, `javascript`, `data`, `blob`, `about`, `market`, `tel`,
  `mailto` and the rest of the escape list;
- lock task, the HOME takeover and the hidden escape surfaces;
- no downloads, no file or content access, no popups or new windows, no
  external intents, no TLS-error bypass;
- the tiles, the "All websites" button and the home behaviour; a tile icon is
  still fetched only from the sites and extra allowed origins.

Containment then comes from lock task alone: a student can browse the open web
through links the sites lead to, but cannot leave the kiosk app. The console's
kiosk status card, `dg.py status` (`navigation: open`) and `get-policy` show it,
and the audit log records a separate "Kiosk navigation open" line whenever such a
profile is saved. Changing the sites in the console or with `set-multi-site`
keeps the navigation; a policy document without the field sets `"sites"`. A
device older than 0.7.6, or a fleet server with an older schema copy, refuses a
document carrying the field.

### Configuring it remotely

The tiles, labels (including Hebrew), extra origins, and lock/unlock can also be
set over an authorized ADB connection with the shell-only
`<applicationId>.shellkiosk` provider, without driving the console. Commands,
quoting for PowerShell and bash, and the PIN rules are in
[provisioning.md — Remote kiosk configuration over ADB](provisioning.md#remote-kiosk-configuration-over-adb).

### Verification while managed filtering is paused

A kiosk change is normally confirmed by the full managed-filtering pass. On a
kiosk-only device, where managed filtering is paused or was never enabled, that
pass does not run. Up to 0.6.0 the console therefore said every kiosk change
was recorded but not verified, even with lock task in place. From 0.6.1 such a
change is verified on its own evidence (`KioskReadback`): the stored profile
still validates (every tile and extra origin of a multi-site kiosk), lock task
holds exactly Device Guard (plus the pinned app of a single-app kiosk or the
app tiles of a multi-site kiosk), the
kiosk host is enabled and HOME resolves to it, or, when kiosk is off or armed,
lock task is released and the host is disabled. The shell provider's `status`
reports the same readback.

## Reboot and package-update lifecycle

`PolicyRefreshReceiver` handles `BOOT_COMPLETED` and `MY_PACKAGE_REPLACED`. It
performs **no** policy work inline; it queues, in order, on the single
reconciliation thread owned by `PolicyReconciliationCoordinator`:

1. `restoreKioskAsync` — re-asserts an already-active kiosk (lock task, the
   lock-task feature set, the HOME preference) via
   `KioskController.restoreAfterBootOnce`.
2. `reconcileAsync` or `pauseAsync` — the existing full package pass, whose
   `PendingResult` finishes the broadcast.

Restoration is one-directional and unauthenticated by design: `BOOT_RESTORE` is
reachable only from a persisted `ACTIVE`, so this path can never enter, leave or
change a kiosk profile. A reboot is neither a way in nor a way out.

`KioskHostActivity.onCreate` calls the same `restoreAfterBootOnce`. The flag is
per process, so whichever of the two runs first does the work and the other
no-ops. On a device where kiosk is `OFF`, `restoreKioskAsync` short-circuits
before touching `DevicePolicyManager`, so managed filtering behaves exactly as it
did in 0.4.

## Audit events

Kiosk writes to the same `AuditLog` as the rest of the console:

| Event | When |
| --- | --- |
| `audit_kiosk_configured_off` / `_app` / `_site` | A profile was saved |
| `audit_kiosk_activated` | Lock task was entered |
| `audit_kiosk_activation_failed` | An activation request was refused, with the machine reason |
| `audit_kiosk_exited` | Lock task was left and managed filtering restored |
| `audit_kiosk_cleared` | The configuration was removed |
| `audit_kiosk_restored` / `audit_kiosk_restore_failed` | Reboot or update reconciliation |
| `audit_kiosk_fault` | The runtime could not honour the stored configuration |
| `audit_kiosk_admin_entry` | The corner gesture opened the console |
| `audit_kiosk_admin_controls_opened` / `_refused` | The settings icon's PIN matched / was wrong |
| `audit_kiosk_brightness` / `audit_kiosk_volume` | The sheet changed the brightness / media volume |
| `audit_kiosk_wifi_added` / `_failed` | The sheet added a Wi-Fi network (SSID and security type; never the password) |
| `audit_kiosk_wifi_reconnect_offline` | "Connect to Wi-Fi" (no PIN) asked to reconnect to the approved networks; event `kiosk.wifi.reconnect`, kept in its own per-day counter buffer (attempt count and last result), shown after the security log |

What is deliberately **not** logged: administrator PINs and recovery codes (they
never reach this layer at all), and the path, query and fragment of a single-site
target. A single-site configure event records the **origin** only — scheme, host
and effective port. Query strings routinely carry tokens, and the audit log is
readable from the console by anyone holding the administrator PIN.

## Localization

Every operator-facing kiosk string lives in `res/values/strings.xml` (English,
the default locale) and `res/values-iw/strings.xml` (Hebrew), including the text
on the locked surface itself. `LocaleParityTest.kt` and
`tools/check_locale_parity.py` enforce key, plural-category and placeholder
parity across both, so a kiosk string added to one locale and forgotten in the
other is a build failure rather than an English sentence in the middle of a
Hebrew screen.

Machine-readable reasons are *not* strings.xml entries. `KioskStateMachine`,
`KioskConfigValidator` and `KioskController.reconcile` emit stable codes
(`admin-authentication-required`, `target:not-installed`,
`kiosk-lock-task-features-unverified`); `ui/KioskConsoleLogic.kt` classifies them
purely and the composable maps the classification to a resource. That keeps the
codes language-neutral for logs and support, and keeps every displayed word under
the parity check. An unrecognised code is shown verbatim rather than mapped onto
a reassuring bucket.

Layout uses Compose's logical `start`/`end` padding and `TextAlign.End`, so it
mirrors under RTL without per-direction rules. Package names, URLs and origins
are wrapped in U+2066/U+2069 (`ltrIsolated`) so they stay visually
left-to-right inside a Hebrew paragraph; third-party application labels use
first-strong isolation (`bidiIsolated`) because their language is unknown at
build time — including the label the activation row and the confirmation card
name as "the target", which up to 0.5.0 was forced left-to-right and rendered a
Hebrew label such as `סרטונים (בטא)` with its parentheses resolved against the
wrong base. The Java kiosk host has the same two helpers in `kiosk/BidiText.java`,
pinned to the Kotlin pair by `BidiTextParityTest`. Neither icon used in this flow
— a padlock, a globe — is directional, so neither is mirrored.

Free-text fields resolve their own direction rather than inheriting the page's:
the website editor is pinned left-to-right (a URL is almost entirely neutral and
weak characters, so an RTL paragraph displaces its punctuation and port and makes
the caret jump), and the two app searches use content direction, the platform
equivalent of `dir="auto"`.

The layout direction itself comes from `R.bool.use_rtl_layout`, answered by the
same resource folder the strings came from, rather than from
`Configuration#getLayoutDirection`. Maakeh ships two translations, so a
device set to a third right-to-left language with the display language on "System
default" used to resolve English strings into a fully mirrored layout — which also
moved the administrator corner away from "the side the text starts from", the
wording both recovery notes use. `LockdownTheme` and `KioskHostActivity` read the
same bool, so text and layout cannot disagree.

## Package and system-app policy

Maakeh does **not** operate a total system allowlist. Hiding every system
package bricks OEM devices in ways the console cannot repair, so the model is
explicit and conservative. `LockdownPackages.classify` returns:

| Class | Behaviour |
| --- | --- |
| `ESSENTIAL_SYSTEM_PACKAGE` | Never hidden, never suspended, never a kiosk target. `ESSENTIAL_SYSTEM` is pinned by test to be disjoint from every block catalogue. |
| `MANAGEMENT` | Management connectivity; exempt from blocking **only** when its signer check passes. |
| `KIOSK_ESCAPE_SURFACE` | Hidden while kiosk is `ACTIVE`, restored when it is not. Untouched on a device that never enabled kiosk. |
| `ADMIN_SELECTED_SYSTEM` | A system app an administrator explicitly opted into managing, via `AllowedAppsStore.setAdminSelectedSystemPackages`. Empty by default; essential packages are filtered out on write. |
| `ORDINARY` | The existing allow/block rules. |

In kiosk, Lock Task already prevents navigating to most packages, so blanket
hiding is unnecessary. What is not optional is the known escape surfaces — file
managers, document pickers, download UIs, the HTML viewer, the setup wizard — a
share sheet or an OEM shortcut into one of those is a real exit. Those are hidden
and the result is verified through the same `setApplicationHidden` /
`isApplicationHidden` round-trip the rest of the policy uses.

`KioskConfigStore.wasEscapeSurfaceHidingApplied` keeps a device that never
enabled kiosk on exactly the 0.4 code path, while guaranteeing one reconciliation
pass that restores those packages after kiosk is switched off. The flag is only
cleared after a pass that completed without errors.

### An administrator UI for `ADMIN_SELECTED_SYSTEM`

The planned product behavior and production acceptance criteria are tracked in
[`production-roadmap.md`](production-roadmap.md). As of 0.5.3 the administrator
application picker **does** present system packages, behind explicit safety
tiers, and `AllowedAppsStore.setAdminSelectedSystemPackages` is written by that
screen rather than by nothing.

The backend guard was always necessary but never sufficient, and the reasoning
that deferred the screen is the reasoning that shaped it. `ESSENTIAL_SYSTEM` is a
curated catalogue of packages we know must survive; it is not, and cannot be, an
exhaustive list of every package a given OEM build needs. So the inventory does
not hand an administrator a flat list of all system packages with checkboxes.
Protected core components are shown but are not selectable at all; reviewed
system applications are selectable; an unclassified OEM component is visible for
diagnosis and requires an explicit, recorded risk acceptance before it can be
managed. The worst case the conservative model existed to prevent — hiding a
vendor launcher, telephony shim or settings provider absent from the catalogue —
is now a decision an administrator has to take deliberately and on the record,
rather than one a checkbox makes easy.

What is still unproven is whether the tiers are correct on real OEM firmware.
That is a hardware gate, not a code gate; see
[`hardware-validation.md`](hardware-validation.md).

### Management identity is configured in the console

As of 0.5.3 the console exposes `AllowedAppsStore.setManagementCertificatePins`
through **Management identity**, behind an administrator session and a
confirmation. The screen lists each `ManagementPackage` record with the signer
the platform reports, the digests the administrator approved, and the resulting
verdict in plain language: *identity proven*, *trusted by package name only —
not proven*, or *refused*. An administrator can pin the installed signer, enter a
digest supplied out of band, or remove a pin; anything that is not exactly 64
hexadecimal characters after normalisation is rejected with a reason.

The shipped Tailscale default is still unpinned, and both the screen and the
older read-only **Management connectivity** view say so rather than implying the
package was authenticated. Pinning what is currently installed only proves the
device was clean when the pin was taken, and the screen states that before the
action rather than after it. A mistyped digest still fails closed and withholds
management privilege at the next apply, which is why the confirmation exists.

`AllowedAppsActivity` reads the excluded management packages from
`LockdownPackages.managementPackageNames()` instead of a package-name literal, so
the app list, the policy engine and the kiosk target rules exclude the same set.

## Critical management packages

Management packages are configuration records, not string literals:

```java
record ManagementPackage(String packageName, Set<String> approvedCertificateSha256)
```

`LockdownPackages.MANAGEMENT_DEFAULTS` ships one record — `com.tailscale.ipn`
with **no** pinned certificate — so the current pilot behaves exactly as before.
An operator tightens a record with `AllowedAppsStore.setManagementCertificatePins`;
configuration can only tighten an existing record, never add a new management
package, because that would be a privilege grant from preferences.

`LockdownPackages.verifySigner` fails closed:

| Verdict | Meaning | Trusted? |
| --- | --- | --- |
| `UNPINNED` | No digest configured. | Yes — **explicit proof gap** (see below). |
| `MATCH` | Configured digest matches an installed signer. | Yes |
| `MISMATCH` | Digest configured, no installed signer matches. | No |
| `UNKNOWN_SIGNER` | Digest configured, platform reported no readable signer. | No |

An untrusted verdict removes the package from `trustedManagement`. The package
then gets no uninstall protection, is **hidden** rather than exempted — an
impostor must not keep the exemption its package name would have bought — and the
whole apply is reported as unverified.

### Proof gap: unpinned Tailscale

With no digest configured, the Tailscale record authenticates a **package name**
and nothing else. Any application installed under `com.tailscale.ipn` inherits
the management exemption. This is deliberate — it preserves the pilot — but it is
a real gap. Configure the release signing certificate's SHA-256 digest to close
it. `DISALLOW_INSTALL_UNKNOWN_SOURCES`, `DISALLOW_APPS_CONTROL` and store
blocking narrow, but do not eliminate, the window in which such a package could
be installed.

## Android version behaviour

| API | Behaviour |
| --- | --- |
| 26–27 (8.0–8.1) | Lock Task via `startLockTask()`; **no** `setLockTaskFeatures`, so the platform's legacy feature set applies and Home is not available as a recovery route. Single-app targets inherit the host's locked task. |
| 28+ (9) | `setLockTaskFeatures` — `LOCK_TASK_FEATURE_NONE`, or `LOCK_TASK_FEATURE_HOME` for single-app — verified via `getLockTaskFeatures`, with a fall back to the minimal set if HOME is refused. `ActivityOptions.setLockTaskEnabled(true)` for single-app launch. Signer digests read from `SigningInfo`. |
| < 28 | Signer digests read from the deprecated `PackageInfo.signatures`. |
| 33+ (13) | `PackageManager` queries use the `…Flags.of` overloads, matching the rest of the policy engine. |
| 34+ (14) | Policy application is asynchronous; the existing bounded-retry verification in `configureLinkHandler` and `PolicyUpdateAuditReceiver` still apply. Kiosk adds no new assumption here. |

## Reset, Safe Boot and debugging in the student kiosk

While containment is required (kiosk `ACTIVE` or `FAULT`), the system policy
pass raises a floor under the stored choices, the same way the home filter
does (`StudentKioskHardening`):

| Control | In the kiosk | Can a maintenance window open it? |
| --- | --- | --- |
| `factory_reset` (`DISALLOW_FACTORY_RESET`) | Always on | No. No capability relaxes it |
| `safe_boot` (`DISALLOW_SAFE_BOOT`) | Always on | No |
| `wifi_configuration` (`DISALLOW_CONFIG_WIFI`) | Always on, in the kiosk only. Other profiles keep it opt-in | Yes. The `wifi_settings` window, for example after the school changes its Wi-Fi password. The network itself comes from the QR provisioning Wi-Fi extras |
| `developer_options_and_adb` (`DISALLOW_DEBUGGING_FEATURES`) | On only when `StudentKioskHardening.ADB_LOCK_AFTER_DRILL` is `true`. It is `false` today | Yes. The `adb_debugging` maintenance window (PIN, bounded, audited, closed on reboot) is the only way to reopen it |

The console shows the floored controls as locked, with "Kept on while the
student kiosk is on".

**Why ADB stays open for now.** Wireless ADB is the only out-of-band path to the
pilot tablets until the signed self-update drill has passed on their firmware
family ([design blocker 7](remote-management.md#blockers-for-pr-9-activation)).
After the drill is recorded in [`hardware-validation.md`](hardware-validation.md),
a reviewed release flips the flag and updates `StudentKioskHardeningTest`.

**A reset from recovery mode** cannot be blocked by a device owner. Factory
reset protection with the owner's accounts makes such a reset useless to a
student. The tablet will not finish setup without one of those accounts.
Deliver the accounts at provisioning with
[`--frp-account`](provisioning.md#factory-reset-protection-accounts), then
confirm them in the console. Nothing is applied before that confirmation. The
policy pass writes them with `setFactoryResetProtectionPolicy` (Android 11+),
reads them back, and records `policy.frp.changed` or
`policy.frp.unverified` in the audit log. A failed read-back makes the pass
unverified. A device without FRP support reports it, which does not fault
protection.

## Recovery

Before enabling kiosk on a device you cannot easily reach, make sure all three of
these are true:

1. The administrator PIN is known to more than one person.
2. A current recovery code is stored somewhere outside the device.
3. Somebody who will be near the device knows the corner gesture.

Kiosk is not a state the device leaves on its own. A reboot returns to the kiosk
target, an app update reasserts it, and every exit path requires an authenticated
`AdminSession`. **Without the PIN and without the recovery code, the only way out
is re-provisioning the device** — normally management removal or a factory reset
followed by fresh provisioning, which destroys local data. That is the intended
property, and it is why the activation screen is separate, confirmed, and states
it before locking.

If kiosk is active but its configuration has gone stale (target uninstalled, site
policy tightened), the host lands in `FAULT` and shows a safe error screen rather
than a launcher. The corner gesture still works there, because the error state is
still the kiosk host and the DPC package is still on the Lock Task allowlist.

## What is not proven without a device

Everything in this section is **unverified on real hardware**. Kiosk mode has not
been tested on a Device Owner-provisioned handset, and no OEM build has been
checked. Do not read the unit tests as hardware verification: they prove the
pure rules — the state machine, the URL and origin rules, the target eligibility
rules, the console's classification of every refusal — and nothing about what
Android actually does when asked.

The following require a Device Owner-provisioned handset and are **not** verified
by the unit tests in this change:

- That `startLockTask()` actually holds, and that `LOCK_TASK_FEATURE_NONE`
  suppresses Home, Overview, the shade, global actions and the keyguard on a
  given OEM build.
- **That `LOCK_TASK_FEATURE_HOME` is accepted at all**, given that this DPC
  registers `KioskHostActivity` as the persistent preferred HOME activity in the
  same pass. The platform rejects the flag when it sees no launcher it can use;
  the code applies it after the registration, verifies with
  `getLockTaskFeatures`, and falls back to the minimal set while recording
  `kiosk-lock-task-home-unavailable`, so a refusal is safe and visible rather than
  silent — but the accepting case is unverified here. This is the **first** thing
  to check for this change on the pilot handset (scenario K-3).
- That pressing Home in an active single-app kiosk resumes `KioskHostActivity`
  rather than reaching a launcher or a resolver, on a given OEM build, and that
  the contained kiosk home is what appears rather than an immediate relaunch of
  the target.
- That Overview, the shade, the keyguard and (API 28+) the power menu remain
  suppressed once `LOCK_TASK_FEATURE_HOME` is the applied feature set — the flag
  is documented as additive, but only a device shows it.
- That observing corner taps in `dispatchTouchEvent` still completes the gesture
  over a live `WebView`, and that the portal's own top-corner control now
  responds.
- That the HOME persistent preferred activity survives reboot on a given OEM
  build and that no vendor launcher wins the race.
- That a single-app target genuinely enters Lock Task through
  `ActivityOptions.setLockTaskEnabled` on API 28+.
- That hiding each `KIOSK_ESCAPE_SURFACES` entry succeeds on a given OEM build,
  and that no vendor-specific escape surface is missing from the catalogue.
- That no OEM shortcut, gesture, or accessibility surface escapes Lock Task.
- Real-world WebView behaviour of the containment rules against a specific school
  portal, including whether the site works with third-party cookies disabled, and
  whether blocking cross-origin *subframe* navigation breaks it.
- That `queryIntentActivities` under `MATCH_UNINSTALLED_PACKAGES |
  MATCH_DISABLED_COMPONENTS` really does resolve a launcher entry point for a
  package this DPC has hidden, on a given OEM build. The picker and the validator
  both depend on it; if a build disagrees, a hidden app is refused as
  `target:not-launchable` rather than being pinned incorrectly, so the failure is
  safe but visible.
- That `dpm.isLockTaskPermitted(dpcPackage)` returns false after
  `setLockTaskPackages(admin, {})` on a given build. If some build reports the
  device owner as implicitly permitted, `disableKiosk` would record
  `kiosk-lock-task-release-unverified` on every policy pass of a kiosk-off
  device, turning ordinary managed filtering into a reported failure. This is the
  first thing to check on the pilot handset.
- That the administrator corner gesture is reachable and that seven taps in three
  seconds is the right balance on a real classroom display.
- That `onRenderProcessGone` recovery leaves the kiosk host usable rather than
  wedged.
