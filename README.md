# CoolCloud SecureConnect

The desktop tunnel client for **CoolCloud Enterprise**. SecureConnect enrolls a
workstation with a CoolCloud instance, stores an OpenVPN profile, protects the
app with a PIN and can start the tunnel when the user logs in.

The CoolCloud server never trusts a browser claim that a VPN is connected. It
looks at the source address of each request. When an administrator turns on
**Admin → SecureConnect → Require SecureConnect**, addresses outside the
configured Enterprise ranges see an **IP NOT AUTHORIZED** screen and the API
returns `403 secureconnect` until a real tunnel is up.

This repository is deliberately separate from the CoolCloud server repository.
It contains no build artifacts, signing keys or customer profiles.

## What it does

- `setup` — asks for the CoolCloud URL, your CoolCloud username and password
  (used to verify who is enrolling), a one-time admin enrollment code, a device
  name and a PIN. Exchanges them for a tunnel profile and a device token. Leave
  the username blank when your administrator gave you a code-only enrollment.
- `connect` — verifies the PIN, starts the system OpenVPN client with the
  enrolled profile, writes a pid file and sends heartbeats.
- `disconnect` — stops the tunnel.
- `status` — asks CoolCloud for the current address, enforcement policy and
  whether the address is allowed.
- `install-autostart` / `remove-autostart` — per-user login item on Windows,
  macOS and Linux.

The PIN is stored as a salted SHA-256 hash. The device token is stored in the
user's config directory with owner-only permissions on Unix. It is not printed
by `show`.

## Requirements

- OpenVPN installed on the workstation. The app looks for it in `PATH` and in
  the standard Windows install directory; set `SECURECONNECT_OPENVPN` to an
  absolute path to override.
- A complete `.ovpn` profile from your CoolCloud administrator, or a server
  host + CA certificate that CoolCloud can turn into a profile.
- Rust 1.75+ to build from source.

## Build

```bash
# Windows
powershell -ExecutionPolicy Bypass -File scripts/build-windows.ps1

# macOS
./scripts/build-macos.sh

# Linux
./scripts/build-linux.sh
```

Or simply:

```bash
cargo build --release
./target/release/secureconnect --help
```

The scripts create a `.exe` installer, a `.dmg` and a `.deb` in `dist/`. They
require Inno Setup (`iscc`) on Windows, and `hdiutil`/`dpkg-deb` on macOS/Linux
respectively. **Sign the installers before distribution.** This repository
does not contain a code-signing certificate.

## Server endpoints used

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/secureconnect/enroll` | Verify the account and enrollment code, then issue a profile and token |
| `POST` | `/api/secureconnect/heartbeat` | Bearer device token; updates last-seen address |
| `GET` | `/api/secureconnect/status` | Public policy and address check |
| `GET` | `/api/secureconnect/devices` | Admin list of enrolled devices |

Enrollment and status stay reachable while the gate is enforced; every other
API route requires an allowed address.

## Configuration

`~/.config/CoolCloud/SecureConnect/config.json` on Linux,
`~/Library/Application Support/CoolCloud/SecureConnect/config.json` on macOS,
`%APPDATA%\CoolCloud\SecureConnect\config.json` on Windows.

```json
{
  "server": "https://cloud.example.com",
  "device_name": "GABRIEL-LAPTOP",
  "profile_path": "…/tunnel.ovpn",
  "pin_salt": "…",
  "pin_hash": "…",
  "require_pin": true,
  "auto_connect": true,
  "token": "not printed"
}
```

## Security notes

- The gate is **IP-based**. It is exactly as strong as the OpenVPN server's
  authentication, certificate handling and address pool. Do not use a shared
  profile or a public pool.
- The PIN protects the local app, not the server. It is a salted hash, not a
  hardware-backed key. Use full-disk encryption and OS accounts as well.
- The heartbeat proves a device token exists; it is not a liveness proof of the
  tunnel. The server relies on the source address for that.
- SecureConnect does not bundle OpenVPN binaries. Users install OpenVPN from
  their platform's package source.
- Automatic start with a PIN prompt needs a native dialog: Windows uses
  PowerShell's Visual Basic InputBox, macOS uses `osascript`, Linux uses
  `zenity`. If no dialog is available the background start fails and the user
  must run `secureconnect connect` manually.

## Packaging templates

- `packaging/secureconnect.iss` — Inno Setup script for Windows.
- `packaging/com.coolcloud.secureconnect.plist` — reference LaunchAgent.
- `packaging/coolcloud-secureconnect.service` — reference systemd user unit.

## License

MIT. OpenVPN is a trademark of OpenVPN Inc. CoolCloud is a separate product;
this client is part of the CoolCloud Enterprise suite.
