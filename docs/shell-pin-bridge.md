# ADB shell PIN bridge: limits and switch-off

The commands in [provisioning](provisioning.md#setting-the-admin-pin-from-a-computer)
keep working. The shell path is narrower than the on-device PIN prompt:

- **Recovery codes are opt-in.** `set-initial` and `replace` no longer generate
  or print a recovery code unless asked, so nothing secret lands in terminal
  scrollback or automation logs. Ask explicitly when you need one, and store it
  off the device:

  ```bash
  adb shell content call --uri content://<authority> --method set-initial \
    --extra pin:s:<PIN> --extra reveal-recovery:b:true
  ```

  Without the extra the call returns `status=ok` only, and any existing
  recovery code stays valid. A recovery code can also be created on the device
  from the administrator console.

- **Separate attempt budget.** `verify` and `replace` may compare at most
  3 wrong PINs from the shell. After that they answer `status=shell-locked`
  without comparing anything, until the administrator unlocks once on the
  device (a correct PIN over the shell also restores the budget). Shell attempts
  alone therefore cannot start a lockout penalty for the on-device prompt. The
  on-device progressive lockout still applies to the shell as before.

- **Switch the bridge off after provisioning:**

  ```bash
  adb shell content call --uri content://<authority> --method disable
  ```

  Every shell method then answers `status=disabled`. The setting is stored in
  the app's private data, so re-enabling the component with `pm` does not turn
  it back on. To re-enable, unlock the administrator console on the device and,
  while it is unlocked, run `--method enable`; otherwise `enable` answers
  `status=console-session-required`.
