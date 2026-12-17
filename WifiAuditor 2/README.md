# WifiAuditor

A Wifite-style Android front-end for the **aircrack-ng** suite, built for a
**rooted device with a monitor-mode-capable kernel** (e.g. a OnePlus running a
custom kernel that exposes `wlan1mon`).

The app itself contains no attack code. It is a controller that drives the
standard, open-source aircrack-ng binaries over a root shell and parses their
output into a simple UI:

```
Enable Monitor  ->  Scan (airodump-ng)  ->  tap a target
   ->  deauth (aireplay-ng) + capture handshake (airodump-ng)
   ->  crack (aircrack-ng) with your wordlist
```

> ⚠️ **Authorized use only.** Run this only against networks you own or have
> explicit written permission to test. Capturing handshakes or deauthenticating
> clients on networks you don't control is illegal in most jurisdictions. You
> are responsible for how you use it.

---

## 1. Requirements

- Rooted device (Magisk / KernelSU / APatch) — the app runs everything via `su`.
- A kernel + WiFi driver with **monitor mode and packet injection**. You said
  yours already exposes `wlan1mon` — perfect; the app will just bring it up.
- The **aircrack-ng suite** installed on the device:
  `airmon-ng`, `airodump-ng`, `aireplay-ng`, `aircrack-ng`.
- A **wordlist** on the device for the cracking step (e.g. `rockyou.txt`).

## 2. Getting the aircrack-ng binaries onto the device

The app doesn't bundle the binaries (they're large and ABI-specific). Pick one:

**Option A — Termux (easiest)**
```bash
pkg update && pkg install root-repo
pkg install aircrack-ng
# binaries land in:
/data/data/com.termux/files/usr/bin
```
Then in the app's **Settings → Binary dir**, set:
```
/data/data/com.termux/files/usr/bin
```
The app prepends this to `PATH` and `LD_LIBRARY_PATH` so the tools (and their
shared libs) resolve.

**Option B — Magisk module**
Install a module that ships the aircrack-ng suite into `/system/xbin` (or
`/data/adb/.../bin`). If they're on the default `PATH`, leave **Binary dir** empty.

**Option C — bundle them in the APK**
Drop static ARM/ARM64 builds into `app/src/main/assets/bin/` before building.
On first run the app copies them to `/data/local/tmp/wifiauditor`, `chmod 0755`s
them, and uses that as the bin dir automatically.

## 3. Build

1. Install **Android Studio** (Koala or newer).
2. `File → Open` this folder. Let Gradle sync (it downloads AGP 8.5.2 / Gradle 8.9).
3. Plug in the device (USB debugging on) and hit **Run**, or build an APK:
   ```bash
   ./gradlew assembleDebug
   # output: app/build/outputs/apk/debug/app-debug.apk
   ```
4. Install and open. Grant the **root** prompt when it appears.

## 4. Using it

1. **Settings** — confirm the monitor interface (`wlan1mon`), the managed
   interface (`wlan1`), the bin dir, and the wordlist path. Save.
2. **Enable Monitor** — checks root, installs any bundled binaries, and brings
   up the monitor interface. If `wlan1mon` already exists it's just set `up`;
   otherwise the app falls back to `airmon-ng start wlan1`.
3. **Scan** — runs `airodump-ng` and lists APs live (sorted by signal). WPA/WPA2
   networks are badged `WPA`; `✓ HS` means a handshake is already captured.
4. **Tap a target** — confirm, and the app:
   - locks `airodump-ng` to that BSSID + channel, writing a `.cap` to
     `/sdcard/WifiAuditor/captures/`,
   - fires `aireplay-ng` deauth bursts (targeted at seen clients, else broadcast),
   - polls the capture with `aircrack-ng` until a handshake is confirmed or the
     timeout elapses,
   - then cracks it against your wordlist and shows the key if found.
5. **Stop** — kills all running tools and drops monitor tasks.

Captured `.cap` files stay in `/sdcard/WifiAuditor/captures/` so you can also
crack them off-device with hashcat if the on-device wordlist misses.

## 5. Settings reference

| Setting | Default | Meaning |
|---|---|---|
| Monitor interface | `wlan1mon` | Interface airodump/aireplay use |
| Managed interface | `wlan1` | Used if `airmon-ng start` is needed |
| Binary dir | *(empty)* | Prepended to PATH/LD_LIBRARY_PATH |
| Wordlist path | `/sdcard/wordlists/rockyou.txt` | Dictionary for aircrack-ng |
| Capture timeout (s) | `90` | How long to wait for a handshake |
| Deauth packets / burst | `6` | `aireplay-ng --deauth` count |

## 6. Project layout

```
app/src/main/java/com/wifiauditor/app/
  core/
    RootShell.kt        su exec + streaming, PID-tracked process kill
    AircrackManager.kt  the workflow: monitor, scan, capture, deauth, crack
    AirodumpCsv.kt      parser for airodump-ng CSV (APs + stations)
    AttackService.kt    foreground service + wake lock hosting the manager
    Models.kt           AccessPoint / Station / Phase
    Prefs.kt            persisted settings
  ui/
    MainActivity.kt     binds the service, wires the UI
    NetworkAdapter.kt   target list row
res/layout/             activity_main.xml, item_network.xml
```

## 7. Troubleshooting

- **"Root not granted"** — approve the su prompt; some managers need the app
  whitelisted manually.
- **"Missing tools"** — the suite isn't on PATH. Set the Binary dir (Option A/B).
- **Monitor mode fails** — your driver may need `airmon-ng check kill` to stop
  `wpa_supplicant`/NetworkManager first (the app tries this). Confirm injection
  with `aireplay-ng --test wlan1mon` from a root shell.
- **No handshake** — raise the capture timeout, make sure a client is connected
  to the target, or increase deauth count. Hidden/empty networks won't yield one.
- **Key not found** — it's a wordlist limitation, not a bug. Try a larger list
  or crack the saved `.cap` with hashcat.
