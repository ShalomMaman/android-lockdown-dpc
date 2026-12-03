# ADB shell PIN bridge

The shell path applies to both local PIN management and kiosk commands.

- **Recovery codes are opt-in.** Add `--extra reveal-recovery:b:true` to
  `set-initial` or `replace` when you need a recovery code. Store the returned
  code off the device. Without that extra, an existing recovery code stays
  valid. The administrator console can also generate a code.
- **Separate attempt budget.** After three wrong PINs from the shell, the
  bridge returns `shell-locked` until the administrator unlocks on the device.
  The on-device progressive lockout also applies to shell attempts.
- **Switch the bridge off after provisioning.** Call `disable` on the
  `shellpin` provider. This setting also disables the kiosk bridge. To restore
  it, unlock the administrator console and call `enable` on `shellpin` while
  the console is unlocked. Neither method requires a PIN transfer.

## Sending a PIN over standard input

Use `dg.py` for supported commands. For other methods, send the PIN to
`content write` over standard input with `adb shell -T`. Append `/pin/<method>/<nonce>` to the
same provider URI used for `content call`. Use a fresh random nonce of 32
lowercase hexadecimal characters. After the write finishes, call the original
method with `--extra pin-nonce:s:<nonce>` within 30 seconds. Each transfer serves
one call to that provider and method. Send a line ending after each PIN. For
`replace`, send the current PIN on the first line and the new PIN on the
second line. The transfer is limited to 64 bytes.

The `shellpin` provider returns `invalid-pin` for a missing, expired or invalid
transfer. The `shellkiosk` provider returns `pin-required` when a PIN transfer
is needed or the supplied nonce is invalid. Legacy PIN extras return
`pin-stdin-required`. Use a version of `dg.py` and an app build that both
support the write pipe.

### PowerShell

Read the PIN with a hidden prompt or from the credential store. Use this helper
in the same PowerShell session. Set `$uri` to the app's `shellpin` or
`shellkiosk` provider URI before calling it.

```powershell
function Invoke-BridgePin([string]$Uri, [string]$Method, [string]$Payload) {
    $nonce = [Guid]::NewGuid().ToString('N')
    $Payload | adb shell -T content write --uri "$Uri/pin/$Method/$nonce"
    if ($LASTEXITCODE -ne 0) { throw 'PIN transfer failed' }
    adb shell -T content call --uri $Uri --method $Method --extra "pin-nonce:s:$nonce" @args
}

$pin = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR((Read-Host -AsSecureString 'Admin PIN')))
Invoke-BridgePin $uri verify $pin
Remove-Variable pin
```

### Bash

```bash
read -rs -p 'Admin PIN: ' pin
echo
nonce=$(openssl rand -hex 16)
printf '%s\n' "$pin" | adb shell -T content write --uri "$uri/pin/verify/$nonce" &&
  adb shell -T content call --uri "$uri" --method verify --extra "pin-nonce:s:$nonce"
unset pin
```
