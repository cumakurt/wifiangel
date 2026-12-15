# WiFiAngel

![WiFiAngel banner](banner.png)

WiFiAngel is an interactive **terminal (TUI)** application for **authorized** wireless security work on Linux. It uses [Rich](https://github.com/Textualize/rich) for menus and live tables, and orchestrates common Wi‑Fi and lab tools: **aircrack-ng**, **hcxdumptool** / **hcxtools**, **hashcat**, **hostapd**, **dnsmasq**, **bettercap**, **reaver**, and others.

**Use only on networks and equipment you own or have explicit written permission to test.** Unauthorized interception of networks or traffic is illegal in most jurisdictions.

---

## Offline reports and diagnostics

These commands use the Python standard library. They do not start a network session, install dependencies, require root, or modify saved files.

~~~bash
python3 wifiangel.py --offline
python3 wifiangel.py --offline --filter 2026 --lang tr
python3 wifiangel.py --offline --older-than 30
python3 wifiangel.py --offline path/to/report.html
python3 wifiangel.py --health
python3 wifiangel.py --doctor
python3 wifiangel.py --version
~~~

The preview reads headings, summary counts and paragraphs from local HTML files up to 8 MiB. For larger standard exports it reads the first 64 KiB and shows the header and totals only. A larger report without complete standard counts in that header is rejected. Tables and scripts are excluded because historical reports may contain secrets. The age filter only lists files for manual review. Turkish labels are available for offline summaries. The report dashboard offers Turkish and English labels. Original report text retains its source language. Other interactive menus are in English.

The shared terminal palette defaults to dark. Set **WIFIANGEL_THEME=light** for a light background. HTML exports follow the browser theme. Standard reports also offer local search and print styles.

### Offline dashboard

The offline profile uses Python 3.10+ and Rich. `./run.sh --home` opens the Turkish offline main menu. Choose 1 to browse and compare reports, 2 for the latest summary, 3 for an environment check, 4 to change the language or 0 to exit. The dashboard flag goes directly to the report list. Those report commands skip system package setup and do not request root. Use an explicit flag to select English or to filter results before opening the panel.

~~~bash
./run.sh --home --lang en
./run.sh --dashboard --lang en
./run.sh --dashboard --lang tr --sort size
./run.sh --offline --sort oldest --older-than 30
./run.sh --health --lang tr
~~~

| Key | Action |
|---|---|
| Row number | Read the saved summary |
| `n` and `p` | Next and previous page |
| `/` | Filter by filename, path or local modification date. An empty search resets the filter |
| `s` | Cycle through newest, oldest and largest first |
| `c` | Enter two row numbers separated by a space to compare totals for networks, clients and attachments |
| `r` | Refresh the file list |
| `x` | Reset the search and age filters |
| `0` or `q` | Exit |

The list uses modification time and reads file metadata once per refresh. Opening a report checks its current date and size. A notice appears if either has changed. The age filter counts full 24-hour periods. A comparison shows the second report minus the first. These are changes in saved totals. Older reports without all three counts can be previewed but cannot supply a difference. Output redirected to a file or pipe contains a single screen. Use `--offline` for the full listing.

The shell launcher finds reports relative to the project, including when called from another directory. An explicit relative preview path is resolved from the caller’s directory. Direct Python invocations list reports from the current working directory.

`--doctor` prints a read-only environment diagnosis — Python version, required and optional tools, root, `rfkill`, regulatory domain, `iw phy` bands, hashcat backend, free disk and the virtual environment — and returns 0 when nothing failed, 1 when a check failed, 2 on bad arguments. It needs no root and writes nothing.

Both the interactive dashboard and the plain listing return 1 for incomplete listings. The health check asks the local environment’s interpreter to import Rich and checks its actual Python version against the recorded version. It returns 1 for a missing or inconsistent environment, an unavailable dashboard dependency or a timeout. The pip and pytest indicators are informational. Invalid arguments return 2.

## Contents

- [Offline reports and diagnostics](#offline-reports-and-diagnostics)
- [Offline dashboard](#offline-dashboard)
- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Using the application](#using-the-application)
- [Screenshots](#screenshots)
- [Runtime files and reports](#runtime-files-and-reports)
- [Repository layout](#repository-layout)
- [Development](#development)
- [Recent changes](#recent-changes)
- [License and disclaimer](#license-and-disclaimer)

---

## Features

### Core workflow

| Area | What it does |
|------|----------------|
| **Monitor mode** | Puts the chosen adapter into monitor mode via `airmon-ng` / `iw`, with interface resolution (e.g. `wlan0` → `wlan0mon`) through `WiFiAdapterManager`. Main menu option **7** switches back to managed mode. |
| **Network discovery** | Passive scan using **`airodump-ng`** CSV export (`--band abg`). The scan loop skips a full re-parse when the CSV file has not changed, and each parse replaces the AP client set so departed stations leave deauth and targeting decisions. |
| **Live scan UI** | While scanning from the main menu, a live Rich **table** updates and the menu holds its prompt until the scan stops, so drawing and input never interleave; **Ctrl+C** stops the scan and returns to the menu. |
| **Target selection** | Choose a BSSID from discovered networks. The table's **Next** column shows the recommended module id, and the TUI shows an **assessment playbook**: AKM (PSK/SAE/802.1X/Open), capture mode (active vs passive), and the next existing module. PMF/SAE-only targets skip deauth. |

### Attack techniques menu

All attack flows assume a **selected target** where applicable. The app asks for legal-use confirmation once at startup instead of repeating per-module confirmations. Capture-only modules (handshake, deauth, PMKID, hybrid, WPS) verify that the interface is in **monitor mode** and enable it first instead of failing halfway.

| # | Feature | Summary |
|---|---------|---------|
| **1** | **WPA / WPA2 / WPA3 handshake capture** | Advanced capture engine: `airodump-ng` capture with **PMF/WPA3-aware** deauthentication strategy, client prioritization, frame-level EAPOL replay scoring (cached while the pcap is unchanged), live quality telemetry, best-artifact promotion, manifest JSON, optional `.22000` export, and hashcat job queue integration. The `hcxdumptool` PMKID source runs as a **sequential phase after** `airodump-ng` releases the radio. |
| **2** | **Deauthentication** | Submenu: broadcast deauth to all associated clients, or targeted deauth to one client MAC (`aireplay-ng`). The radio is **locked to the target channel** first and a non-zero `aireplay-ng` exit is reported as a failure, so a round is only reported complete when the tool succeeded. |
| **3** | **PMKID capture** | `hcxdumptool` runs **on the target channel** and writes to `pcapng`, converted with **`hcxpcapngtool`** to **22000** hash format. Success requires a **PMKID record for the target AP** (the `MAC_AP` field of the `WPA*01` line), so a capture belonging to another network is not reported as success. Tool stdout is discarded instead of piped. |
| **4** | **Dictionary attack** | Run **`aircrack-ng`** (or hashcat for PMKID/WPA3 hashes) against a captured handshake using a wordlist (defaults under `config/defaults.py`). Captures are discovered **recursively** under `handshake/`, including per-session subdirectories. Output is consumed by a **bounded reader thread**, so a silent tool cannot freeze the TUI. The result table shows recovered passphrases. |
| **5** | **Hybrid (handshake + PMKID)** | Combined capture path: one bounded deauth burst (at most 5 clients, outside the refresh loop), `airodump-ng` handshake capture, then a **sequential `hcxdumptool` PMKID phase** on the same radio after the capture process stops. On timeout/cancel the cleanup only removes captures that do not reference the target, and a successful capture is followed by a dictionary crack attempt. |
| **6** | **WPS attack** | **`reaver`**: Pixie Dust (`-K 1`) or PIN brute force, with live output in the TUI (requires WPS-enabled target). |
| **7** | **Evil Twin lab** | **`hostapd`** + **`dnsmasq`** fake AP. Optional **lab captive portal** (HTTP + DNS sink) and **client isolation** with a two-lease AP reachability check. NAT uses scoped `WIFIANGEL_ET_*` chains (no host-wide `iptables -F`), and the success line is printed only after `sysctl` forwarding and the portal listener both succeed. The AP channel follows the target band (`hw_mode` `g`/`a`, including channels 12-13 and 5 GHz). Cancelling before hostapd starts restores the previous radio mode. DNS and conntrack reads are incremental, a crashed `hostapd`/`dnsmasq` is reaped before it is restarted, and session processes are owned by the cleanup path. SSID defaults to the selected target, otherwise the most-probed client PNL name from the last scan. |
| **8** | **Man-in-the-Middle toolkit** | Requires **`bettercap`**: interface + gateway selection, **parallel ping sweep** for live hosts (Ctrl+C cancels), ARP spoof + sniff caplet, Rich **Live** dashboard. The host range comes from the interface **address and netmask** (with a bounded maximum), and name resolution plus `ifconfig`/`arp` probes run with timeouts so a stuck lookup cannot freeze the dashboard. NAT uses a scoped `WIFIANGEL_MITM_NAT` chain and never flushes the host firewall. Session logs under `logs/mitm/<timestamp>/`. |
| **9** | **Hashcat job manager** | Queue dictionary, **rules** (`-r`), or **mask** (`-a 3`) jobs against `.22000` hashes; list status, show argv, **run a queued job** (Ctrl+C pauses it) and **resume with `--restore`**. Recovered passphrases are read from the potfile via `hashcat --show` and filtered to this job's target AP. Jobs are stored with a file lock and atomic replace; a corrupt store is refused rather than overwritten. Same store as Tools → Technical intelligence. |
| **10** | **EAP lab AP** | Local **WPA-EAP** access point via **`hostapd` `eap_server`** (PEAP/TTLS, operator-chosen lab identity). Self-signed cert; **not** an external RADIUS relay. Same dual-radio / DHCP / optional portal path as the PSK Evil Twin lab. |
| **11** | **WEP PTW / ARP replay** | Legacy WEP path: fake authentication, bounded ARP replay window while `airodump-ng` collects IVs, then **`aircrack-ng -z`** (PTW). Runs on the target channel and only reports a key when the recovered key is a valid 5/13-character ASCII or 10/26-character hex value; otherwise the capture is kept for a manual retry. |
| **12** | **EAP/MSCHAPv2 lab capture + crack** | Reads a capture from the local EAP lab AP (Attack 10), extracts the **PEAP/MSCHAPv2** peer challenge and NT response plus the EAP identity, writes a private evidence file (`handshake/eap/`, mode 0600) and a manifest, then runs an **offline** dictionary attack with `asleap` or John the Ripper. It never joins, spoofs or relays to a real 802.1X network. |
| **13** | **WPA3/SAE capture + downgrade lab** | Submenu: **passive SAE/PMKID capture** with `hcxdumptool` on the target channel (target AP verified in the converted `.22000` before success is reported), or a **transition downgrade lab** that starts a local PSK-only `hostapd` AP with the target SSID/channel, prints the lab-only scope, asks for confirmation, and removes its temporary config afterwards. |

### Tools menu

| # | Feature | Summary |
|---|---------|---------|
| **1** | **Wi-Fi adapter settings** | Toggle **monitor / managed** mode, **set channel**, show adapter info with read-only **rfkill** and **`iw reg get`** state, **select capture NIC** and optional second **AP NIC** for Evil Twin without restarting the TUI. |
| **2** | **Network statistics** | Paged session observations. Columns adapt to the terminal width. Seen counts distinct observed clients. Times refer to record updates. |
| **3** | **Client history** | Historical associations without per-client packet estimates. |
| **4** | **MAC address changer** | Wrapper around **`macchanger`**: show, random, custom, restore. |
| **5** | **Signal history** | Up to ten record updates. A stopped session shows its last saved value. |
| **6** | **Channel usage** | Counts of observed networks by channel. No channel quality claims are inferred. |
| **7** | **Security audit** | Basic encryption posture and WPS warnings. Unrecognized data is marked unknown. |
| **8** | **Hidden SSID discovery** | Workflows to infer or surface hidden SSIDs where frames allow. |
| **9** | **Bluetooth and IoT scan** | **`bleak`**-based BLE discovery; lists nearby BLE devices when available. |
| **10** | **Internet speed** | After confirmation, measures 100 MB down and 0.5 MB of synthetic data up using Cloudflare and tests latency to 8.8.8.8. Uses the default route and includes connection setup. Incomplete transfers show as unavailable. |
| **17** | **Technical intelligence** | Submenu: capture quality, 802.11 frame intel, artifact index, hashcat jobs, PMF/WPA3 table, client/interface profilers, telemetry, the former Tools 11–15 analyzers, and **16 WPS PIN and lockout checker** (MAC-derived default PIN candidates plus `reaver` lockout/progress parsing). |
| **18** | **Network hopper** | Follow the adaptive channel plan: channels are ordered by observed value and each one is held for its planned dwell time instead of a fixed interval. |
| **19** | **Generate HTML session report** | Preview counts and select masked (default), private or cancel. Private reports can contain names and recent log entries. |
| **20** | **Probe SSIDs (client PNL)** | Rank SSIDs from airodump-ng **Probed ESSIDs**, including unassociated stations. The top usable name is the Evil Twin default when no broadcast target SSID is selected. |
| **21** | **Session browser** | Browse `handshake/`, `auto_hack_sessions/`, `logs/mitm/`, and hashcat jobs. Re-validate artifacts, queue a dictionary hashcat job, or attach rows to the Tools 19 HTML report. |
| **22** | **Rogue AP detector** | Defensive analysis over the scan snapshot (plus a bounded live sniff when the radio is monitoring): duplicate SSID from several BSSIDs, an **open clone** of a secured SSID, locally administered (spoofed) AP MACs, probed SSIDs advertised by many BSSIDs, WPS on open networks, and deauth floods. Findings are severity-ranked and logged. |
| **23** | **Import external scan** | Imports a **Kismet `.netxml`**, **Wigle CSV** or **airodump CSV** file, previews the parsed networks, and merges them into the current network list without overwriting richer existing records. Every import writes a provenance record (`logs/<session>/imports.json`: format, path, SHA-256, count) and refuses symlinks, unknown formats and files above 8 MiB. |
| **24** | **Lab toolkit** | One submenu for the maintenance utilities: **environment doctor**, **compare two exports**, **export an evidence bundle**, **merge capture hashes**, **WPS PIN runner**, **retention preview**, **radio role planner**, **user commands** and **scheduled checks**. Entries load lazily, so a missing optional component shows one clear message instead of breaking the menu. |

### Automated assessment workflow

Automated **lab-style** pipeline. Legal-use confirmation is requested once at startup; runtime modules do not repeat legal disclaimers or authorization prompts.

1. **Monitor mode** via the same adapter path as the main menu (`WiFiAdapterManager`).
2. **Discovery** — **60 seconds** of **`airodump-ng`** with the same live network table used by the main menu scan.
3. **Prioritization** — scores networks (clients, signal, cipher family, WPS, etc.) and shows a **prioritized table**.
4. **Target selection** — comma-separated indices or explicit `all`; empty or invalid input cancels instead of broadening scope.
5. **Skip report** — selections the playbook will not run (open, WEP and 802.1X targets, or any target with no associated stations) are listed with their reason in a **Skipped Targets** table and in the text report instead of being dropped silently.
6. **Sequential assessments** — one radio (`max_workers=1`). Each worker runs a **bounded deauth** burst (at most 5 clients, serial), an **airodump-ng** capture window, then a **sequential `hcxdumptool` PMKID phase** once the radio is free, and finally **`aircrack-ng`** / **`hashcat`** with bounded timeouts and output. Handshake/PMKID evaluation runs on a **widening interval** (20 s up to 60 s) instead of every tick, and the radio is never shared by two capture tools. **Live** status panel shows **per-target heartbeat**.
7. **Results table** and summary statistics; artifacts under **`auto_hack_sessions/<timestamp>/`**. Result tables and text and HTML summaries show recovered passphrases. Protect all stored artifacts.

### Logging, NAT, and session hygiene

- Repeated HTML exports from the same session retain the previous files. Later exports receive a unique suffix. HTML publishing uses exclusive creation when hard links are unavailable.
- Each session gets a private directory and isolated logs. Owner-only access is requested for newly created reports and logs.
- Masked HTML omits network identifiers, filenames and log text. Private HTML keeps recent events and labels. The export reads up to 500 rows and 256 KiB per log. The original files are unchanged. A partial history notice appears if either limit applies.
- Historical files may still contain passwords. Restrict access and review them before sharing. Redaction is best effort. Raw process output for the lab and MITM dashboards is discarded.
- **Startup reconciliation** removes only this application's own scoped `WIFIANGEL_ET_*` / `WIFIANGEL_MITM_NAT` chains left by a killed session. It never flushes host tables and never changes the adapter mode automatically; if a previous run left an interface in monitor mode, it prints a warning so you can switch back deliberately.
- The lab captive portal bounds the request body, the stored hit list and concurrent connections, and rejects oversized bodies with `413`.
- Closing an idle menu does not reset the adapter or restart NetworkManager. The shutdown routine retries a failed child process or adapter recovery once for transient errors. Long-lived children started by scans, capture, labs and MITM are registered with `CommandRunner`, so exit attempts to reap all of them. A persistent failure gives a nonzero exit status.

### Evidence, scope and reporting

| Area | What it does |
|------|----------------|
| **Session scope** | At startup the app asks once for an operator name, an authorization reference and an optional time limit, then stores it as `scope.json` in the session log directory (owner-only). The scope appears in the private report and the JSON export, so an assessment carries its authorization record. Declining is allowed and recorded as "no scope record". |
| **Evidence chain** | Session verification creates a SHA-256 baseline only when absent. Invalid or unreadable baselines are preserved. The first private report with capture attachments records at most 500 selected files. Later reports reuse that baseline. |
| **Report content** | The private HTML export now includes the session scope, capture evidence (file, size, shortened SHA-256, digest), rogue AP findings, an assessment-results table (module, target, status, detail), a defender-guidance column in the playbook and a merged timeline. Masked exports keep omitting identifiers, logs and evidence, and say that a private export is required for them. |
| **Assessment results** | Handshake, PMKID, hybrid, WEP, SAE and EAP runs record a bounded result row (module, target, status, detail) through the logger, so the report and the JSON export answer "what did this session actually achieve?" without reading raw logs. |
| **JSON/CSV export** | `reports/json_export.py` writes a stable `wifiangel/report/v1` payload, a flat CSV with a `section` column, and a `diff_payloads` helper for comparing two assessments (added/removed/changed networks and results). Files are owner-only. |
| **Timeline** | `wifi/timeline.py` merges the tab-separated session logs, manifest milestones and session rows into one chronological, bounded, redacted list, used by both the session browser and the private report. |
| **Target notes** | Operator notes per BSSID are stored in `logs/<session>/target_notes.json`, shown as a **Target notes** section in the private report, and exported as their own `note` rows in the JSON/CSV output. |
| **Report language** | The HTML report follows the menu language (or `WIFIANGEL_LANG`). Fixed labels — sections, columns, metrics, header/footer, toolbar and the masked/private lines — are translated to Turkish; target data, notes, log text and paths never are. |

### Bands, 6 GHz and the defender view

| Area | What it does |
|------|----------------|
| **Band model** | `wifi/bands.py` maps channel numbers to 2.4, 5 and **6 GHz** bands. Channel numbers overlap between bands, so an explicit band hint wins; above 177 the band is unambiguous, and 1-14 only means 2.4 GHz without a hint. |
| **6 GHz lab AP** | `hostapd` configs derive `hw_mode` from the band and, for 6 GHz, emit `band=6g`, `ieee80211ax=1` and `he_oper_chwidth=0` instead of HT parameters. The Evil Twin and SAE downgrade labs accept 6 GHz channels when the target record carries a 6 GHz band hint. |
| **Radio capability** | The adapter info view reports the bands found in `iw phy`, including whether the radio supports 6 GHz. **Scanning** 6 GHz is opt-in (main menu option **9** or `scan_band = "abg6"` in the config file) and requires an `airodump-ng` build with 6 GHz support; the default stays `abg`. |
| **Adaptive plan** | 6 GHz channels appear in the channel plan only when a record has a 6 GHz band hint and 6 GHz is requested, so a low-numbered 2.4 GHz channel is never mistaken for a 6 GHz one. |
| **Defender view** | Every assessment playbook now shows what the activity looks like to a defender, how to detect it (WIDS/IDS rule idea) and how to remove the exposure. The mapping lives in `app/defense.py`, is static and contains no target data, and it is covered by a test that keeps its module ids in sync with the playbook. |

### Safety and correctness guarantees

These behaviors are covered by regression tests and hold even when a tool misbehaves:

| Area | Guarantee |
|------|-----------|
| Radio ownership | `airodump-ng` and `hcxdumptool` never run on the same interface at the same time; the PMKID phase starts only after the capture process stops. |
| Capture truth | A handshake needs a non-zero handshake count and the target BSSID; a PMKID needs a `WPA*01` record whose `MAC_AP` field equals the target BSSID. |
| Deauth truth | The radio is locked to the target channel and a non-zero `aireplay-ng` exit is reported as a failure. |
| Cleanup safety | Only captures that do not reference the target are removed; a valid target capture is never deleted. |
| Firewall scope | Only `WIFIANGEL_ET_*` / `WIFIANGEL_MITM_NAT` chains are created, verified and removed; host tables are never flushed. |
| Startup recovery | A killed session's scoped chains are reconciled at startup; the adapter mode is never changed implicitly. |
| Queue safety | A hashcat job store that cannot be parsed is left on disk and writes are refused. |
| UI responsiveness | Long tool output is drained on a bounded reader thread, every probe has a timeout, and long-lived children are registered for session cleanup. |
| Input bounds | Portal bodies, stored hits and concurrent connections, MITM host ranges, and log reads are all bounded. |
| Untrusted names | SSIDs, ciphers and vendor strings from the air are rendered as literal text, so a beacon named `[/]` cannot raise a markup error or abort a module. |
| Symlink containment | Session discovery and artifact indexing skip symlinks, so a link inside `handshake/` cannot point exports or hashes at a directory outside the capture tree. |
| Bounded restarts | Evil Twin stops with a message after 5 failed `hostapd`/`dnsmasq` restarts (2 s doubling to 30 s) instead of respawning every tick. |
| Verified forwarding | MITM aborts before installing NAT when `sysctl net.ipv4.ip_forward=1` fails, so "sharing on" is never printed for a non-forwarding host. |
| Report publishing | Exports fall back to an exclusive owner-only write on filesystems without hard links (FAT/exFAT, some network mounts). |
| Bounded reads | Logs, captures, manifests, hash files and imported scans all have an explicit size or line limit. |
| Target verification | A handshake count only verifies the target when it appears on that BSSID's row of the `aircrack-ng` table; a count for another AP is not evidence. |
| WEP result | A WEP key is only reported when it validates as 5/13 ASCII or 10/26 hex; the capture is kept otherwise. |
| SAE result | The passive SAE/PMKID capture only reports success when the converted hash contains the target AP. |
| EAP scope | MSCHAPv2 extraction only reads a local lab capture, writes evidence with mode 0600, and never contacts a real 802.1X network. |
| Read-only defense | The rogue AP detector and the WPS PIN checker never change adapter state or transmit frames; the detector sniffs for a bounded window only. |
| Band ambiguity | A band is never inferred from an ambiguous low channel number when a hint exists, and 6 GHz is opt-in in the channel plan. |
| Dry-run safety | Rehearsal skips startup recovery, file writes and deletion. It allows read-only comparisons and retention previews. |
| Evidence integrity | Verification is read-only; changed or missing artifacts are reported with their relative path and never overwritten. |
| Scope handling | The authorization record is validated (no control characters, bounded lengths), stored owner-only, and redacted through the existing privacy helper. |
| Watchdog | A capture or scan stops with an actionable message when the interface disappears or leaves monitor mode; recovery never resurrects a stale session. |
| Deletion guard | Retention deletes nothing without two explicit confirmations and skips protected paths; symlinks and out-of-root paths are refused. |
| Scope limit | The recorded time limit is enforced: capture loops stop when it expires and the session is marked accordingly. |
| Doctor reads only | The environment doctor never changes state; `--doctor` needs no root and writes nothing. |
| User commands | Only argv lists from the local config file run, with validation, bounded output, a timeout and the dry-run journal. |

---

## Requirements

These requirements apply to interactive use. Offline diagnostics and reports only need Python 3.10 or newer.

- **OS:** Linux with a real wireless adapter (not WSL without USB passthrough; VMs need the device passed through).
- **Privileges:** **root** (`sudo`).
- **Python:** 3.10 or later. The launcher checks the existing virtual environment before making system changes. An incompatible environment is preserved and interactive startup stops.

### Python dependencies

```bash
pip install -r requirements.txt
```

Installed packages: `rich`, `scapy`, `netifaces`, `bleak`, `zeroconf`.

### Configuration file

Behavior can be tuned without editing code. Precedence, lowest to highest:

1. `config/defaults.py` (code defaults)
2. an optional TOML file
3. `WIFIANGEL_<SETTING>` environment variables
4. explicit values passed by the caller

~~~bash
cp wifiangel.toml.example wifiangel.toml   # optional; also WIFIANGEL_CONFIG=/path
~~~

Use `[wifiangel]` for settings and `[[commands]]` for optional command definitions. Unknown top-level keys or sections stop startup. The log root also applies to offline browsing, retention and export comparison. Relative log paths are resolved under the report base for offline browsing.

Only a small set is configurable, and every key has a real consumer: scan band, theme, dry-run, the three intervals/timeouts and the log root. Artifact paths (`handshake/`, `auto_hack_sessions/`, `tmp/`) and capture windows stay in `config/defaults.py`, because exposing them without wiring every reader would let the file silently disagree with the run. Unknown keys — including those removed for that reason — are a hard error, so a typo never changes behavior silently. `wifiangel.toml` is gitignored; the example file documents every key. Python 3.10 has no `tomllib`, so the loader falls back to a strict parser for the documented subset (section headers, strings, integers, floats, booleans, arrays, comments).

```toml
[wifiangel]
scan_band = "abg6"
dry_run = false
command_timeout_seconds = 15.0
scan_interval_seconds = 1.05
watchdog_interval_seconds = 5.0

[wifiangel.paths]
logs_root = "logs"
```

The `[[commands]]` operator commands live in the same file (see Tools → 24 → 8).

### System tools

**Checked at session start** (must be on `PATH`): `airmon-ng`, `airodump-ng`, `aireplay-ng`, `hashcat`, `hcxdumptool`.

**Commonly required for full feature set:**

| Area | Typical packages (Debian/Ubuntu) |
|------|----------------------------------|
| Core Wi‑Fi / crack | `aircrack-ng`, `hashcat`, `hcxdumptool`, `hcxtools` (`hcxpcapngtool`) |
| Evil Twin / EAP lab AP | `hostapd`, `dnsmasq`, `openssl`; `iptables`, `iproute2` |
| WPS | `reaver` |
| MITM | `bettercap` |
| Radio diagnostics | `rfkill`, `iw` (used read-only by the adapter info view) |
| Optional helpers | `curl`, `macchanger`, `net-tools` (`ifconfig`); `pyrit` and `cowpatty` for extra handshake verification; `asleap` or John the Ripper for the EAP lab crack |

Example:

```bash
sudo apt update
sudo apt install -y aircrack-ng hashcat hcxdumptool hcxtools hostapd dnsmasq openssl macchanger reaver curl iproute2 iptables rfkill iw
# Optional
sudo apt install -y bettercap
```

On startup, **`app.main`** also runs **`warn_optional_missing_tools`** so you see which optional binaries are missing before using specific menus. The optional list covers tools that are actually used; handshake verification uses `pyrit` and `cowpatty` when present and otherwise falls back to `aircrack-ng`.

---

## Installation

### Offline profile

For a fresh workspace without an existing `.venv`, the following creates a dedicated environment for report viewing and tests. The marker selects the offline profile for the launcher.

~~~bash
python3 -m venv .venv
touch .venv/.wifiangel-offline
.venv/bin/python -m pip install -r requirements-offline.txt
./run.sh --health --lang tr
~~~

### Original interactive environment

The following installation section only applies to workspaces without the offline marker.

```bash
git clone <repository-url>
cd wifiangel
chmod +x run.sh
./run.sh
```

`run.sh` installs required system packages (when the distro/package manager is known), creates `.venv` from `requirements.txt`, and starts the TUI. Package and pip installs run under a timeout (`WIFIANGEL_INSTALL_TIMEOUT`, default 900 s) and temporary installer files are removed on exit, so a stalled mirror cannot hang the launcher. WiFiAngel still needs **root** at runtime, so the script re-execs with `sudo` if you launched it as a normal user.

Manual install remains:

```bash
pip install -r requirements.txt
```

---

## Quick start

`./run.sh` reuses the project virtual environment, installs Python 3.10+ when it is missing, installs `requirements.txt`, exports `VIRTUAL_ENV` and `PYTHON`, and starts the application. Report commands such as `./run.sh --home` stay read-only.

```bash
./run.sh
```

Direct entry uses the system interpreter and skips launcher checks. Inside a marked offline environment, that direct entry opens the offline menu unless `WIFIANGEL_INTERACTIVE=1`.

```bash
sudo python3 wifiangel.py
```

The launcher:

1. Verifies **root**, **OS**, and **Python imports**
2. Creates **runtime directories** (`logs`, `tmp`, `handshake`, `auto_hack_sessions`)
3. Warns about **optional** missing tools
4. Reconciles leftovers from an unclean previous run (only this app's `WIFIANGEL_*` chains; a leftover monitor interface is reported, not changed)
5. Shows the **welcome banner** and **main menu**

![Welcome banner](images/welcome.png)

---

## Using the application

### Main menu

| Key | Action |
|-----|--------|
| **1** | Start **monitor mode** on the configured adapter |
| **2** | **Start** network scan (**airodump-ng** CSV loop + live table); **Ctrl+C** stops it |
| **3** | **Select target network** from the current scan results |
| **4** | Open **Attack techniques** submenu |
| **5** | Open **Tools** submenu |
| **6** | Run **Automated assessment workflow** |
| **7** | Switch the capture adapter back to **managed mode** |
| **8** | Toggle dry-run rehearsal during a live session |
| **9** | Cycle the **scan band** (`abg` / `abg6`) |
| **l** | Switch the menu language (**English** / **Türkçe**) |
| **r** | **Resume last scan** — load the newest persisted scan snapshot (`logs/<session>/scan.json`) |
| **n** | **Add a target note** for the selected network |
| **0** | **Exit** (stops background work and attempts pending session recovery) |

~~~text
╭─ WiFiAngel ──────────────────────────────────────────────────────────────────╮
│                                                                              │
│ Main menu                                                                    │
│ Adapter  wlan0                                                               │
│ Interface mode  Managed                                                      │
│    1  Start monitor mode                                                     │
│    2  Start network scan (Ctrl+C stops)                                      │
│    3  Select target network                                                  │
│    4  Attack techniques                                                      │
│    5  Tools                                                                  │
│    6  Automated assessment workflow                                          │
│    7  Switch to managed mode                                                 │
│    8  Toggle dry-run rehearsal                                               │
│    9  Scan band: abg (abg / abg6)                                            │
│    l  Language: English                                                      │
│    r  Resume last scan                                                       │
│    n  Add target note                                                        │
│    0  Exit                                                                   │
│                                                                              │
╰──────────────────────────────────────────────────── Enter the option number ─╯
~~~

**Ctrl+C** from the main menu stops an active scan or exits / returns depending on context. Unexpected crashes exit with code **1** after the same cleanup path.

While a scan is running, the same menu shows a `LIVE` banner and the **Networks in range** table. The menu holds the prompt while the scan runs instead of reading input over the live table, so drawing and input never interleave; **Ctrl+C** stops the scan and returns to the menu.

![Main menu with live scan](images/main_menu_scan.png)

### Rehearsal and band controls

- **8 Toggle dry-run rehearsal** lets a live session enter preview mode after outstanding system changes are restored. Operations that could change files or system state stop at a preview. The user-command journal keeps up to 200 entries in memory. Start with `./run.sh --dry-run`, `WIFIANGEL_DRY_RUN=1` or `dry_run = true` for a preview without root, adapters or a session directory. Restart without rehearsal to begin a live session. A preview requires Python and Rich already installed.
- **9 Scan band** cycles `abg` → `abg6`. `abg6` needs an `airodump-ng` build with 6 GHz support; without it the scan simply reports nothing extra. A surviving 6 GHz AP is only tagged with a band hint when its channel is unambiguous (above 177), because low channel numbers overlap the other bands and the CSV has no band column.
- **l** switches the menu language between English and Turkish. Machine-readable output (logs, JSON/CSV, argv, file names) stays English so scripts and evidence remain stable.

### Select target

Option **3** lists discovered APs with the playbook module id in the **Next** column, then the **Assessment playbook** for the chosen BSSID.

The playbook also carries a **Defender view** row. For the recommended module it shows what the activity looks like to the network operator, how a WIDS/IDS can detect it, and which configuration change removes the exposure. The mapping is static (`app/defense.py`), contains no target data, and is available for every playbook module, including WEP, 802.1X, Evil Twin and WPA3-SAE.

![Select target](images/select_target.png)

### Attack techniques

Option **4** opens the attack list. The target banner shows AKM, capture mode, and the recommended next module.

![Attack techniques](images/Attack_techniques.png)

Menus **1–10** cover the original paths (handshake, deauth, PMKID, dictionary, hybrid, WPS, Evil Twin, MITM, hashcat jobs, EAP lab AP). Menus **11–13** add the newer lab modules:

| Option | Module | First steps |
|--------|--------|-------------|
| **11** | WEP PTW / ARP replay | Select a WEP target, keep the capture radio in monitor mode, and run the module. It locks the target channel, sends fake authentication, keeps a single bounded ARP replay window open while IVs accumulate, and then runs the PTW crack. A key is only reported when it validates; otherwise the `handshake/wep/` capture is kept for a retry. |
| **12** | EAP/MSCHAPv2 lab capture + crack | First produce an EAP lab capture with **Attack 10** and a lab client, then choose this module, pick the capture and a wordlist. It extracts the MSCHAPv2 exchange, writes owner-only evidence under `handshake/eap/`, and runs `asleap` or John the Ripper offline. Nothing is transmitted and no real 802.1X network is contacted. |
| **13** | WPA3/SAE capture + downgrade lab | Submenu. **1** runs a passive SAE/PMKID capture on the target channel and only reports success when the converted hash contains the target AP. **2** starts a local PSK-only `hostapd` AP with the selected transition-mode SSID and channel after an explicit confirmation, shows what to watch for, and removes its temporary config when it stops. |

Deauthentication is a submenu: broadcast to all associated clients, or a single client MAC. Both lock the radio to the target channel first and report a round as complete only when `aireplay-ng` returned success.

![Deauthentication](images/deauthentication.png)

Handshake capture shows live EAPOL scoring, deauth strategy, session manifest, and a summary with optional hashcat job id.

![Handshake capture](images/handshake_capture.png)

Hashcat jobs (dictionary/rules, mask `-a 3`, run and `--restore`) live under Attacks **9** and Tools **17**.

![Hashcat job manager](images/hashcat_job_manager.png)

![Hashcat jobs table](images/hashcat_jobs.png)

Evil Twin lab AP status, DHCP clients, and scoped `WIFIANGEL_ET_*` NAT:

![Evil Twin](images/evil_twin.png)

The historical dashboard image predates privacy mode. Raw message contents are disabled.

![MITM dashboard](images/mitm_dashboard.png)

### Tools

Option **5** opens diagnostics, RF helpers, HTML report, probe SSIDs, and the session browser.

~~~text
╭─ WiFiAngel · Tools ──────────────────────────────────────────────────────────╮
│ Connection                            Analysis                               │
│  1  Wi-Fi adapter                      2  Network statistics                 │
│  4  MAC address                        3  Client history                     │
│  9  Bluetooth & IoT                    5  Signal history                     │
│ 10  Internet speed                     6  Channel usage                      │
│                                        7  Security audit                     │
│                                                                              │
│ Advanced                              Reports                                │
│  8  Hidden SSIDs                      19  Export HTML                        │
│ 17  Technical intelligence            21  Session browser                    │
│ 18  Network hopper                                                           │
│ 20  Probe SSIDs                                                              │
│ 22  Rogue AP detector                                                        │
│ 23  Import external scan                                                     │
│ 24  Lab toolkit                                                              │
╰─────────────────────────────────────────────────────────────── 0  Main menu ─╯
~~~

Capture NIC vs optional second **Evil Twin AP** NIC. **Show adapter info** also prints read-only `rfkill` and `iw reg get` state plus the bands reported by `iw phy`, so a blocked radio, an unexpected regulatory domain or a missing **6 GHz** capability is visible without leaving the TUI.

![Wi-Fi adapter](images/wifi_adapter.png)

Two tools are defensive and read-only:

- **22 Rogue AP detector** analyzes the scan snapshot (plus a bounded live sniff when the radio is in monitor mode): duplicate SSIDs from several BSSIDs, an open clone of a secured SSID, locally administered AP MACs, probed SSIDs advertised by many BSSIDs, WPS on open networks and deauth floods. Findings are severity-ranked and logged. An empty result is not proof of a clean RF environment.
- **17 → 16 WPS PIN and lockout checker** derives the well-known default PIN candidates from a target BSSID and summarizes a `reaver` log (rate limiting, wait time, progress). It never starts a scan or an attack.

Technical intelligence submenu (quality, frames, artifacts, PMF/WPA3, profilers):

![Technical intelligence](images/technical_intelligence.png)

PMF / WPA3 compatibility table:

![PMF WPA3](images/pmf_wpa3.png)

Network statistics and associated clients:

~~~text
Session history · Seen = distinct clients
                          Network statistics · 1–4 / 4

 Network                           Ch  dBm Seen Packets       Security  Updated
 ──────────────────────────────────────────────────────────────────────────────
 Lab-WPA2                           6  -42    2    1840  WPA2/CCMP/PSK 12:04:11
 Lab-WPA3                          36  -51    1     220  WPA3/CCMP/SAE 12:04:11
 Lab-Guest                          1  -38    0      12           OPEN 12:04:11
 Lab-WPS                           11  -47    1     640  WPA2/CCMP/PSK 12:04:11

                            Client history · 1–4 / 4

 Network                                                        Observed client
 ──────────────────────────────────────────────────────────────────────────────
 Lab-WPA2                                                     11:22:33:44:55:01
 Lab-WPA2                                                     11:22:33:44:55:02
 Lab-WPA3                                                     11:22:33:44:55:03
 Lab-WPS                                                      11:22:33:44:55:04

~~~

Probe SSIDs from airodump-ng **Probed ESSIDs** (Evil Twin default SSID source):

![Probe SSIDs](images/probe_ssids.png)

The session browser keeps row numbers visible and collapses the date and kind columns on smaller terminals. It uses a cached list. Press n or p to change pages, / to filter by date or label and 1 to refresh.

| Option | Action |
|--------|--------|
| 2 | Session detail |
| 3 | Re-validate the capture artifacts |
| 4 | Queue a dictionary hashcat job for the session hash |
| 5 | Attach the session to the next HTML report |
| 6 | Review, remove or clear report attachments |
| 7 | **Verify evidence**: create the manifest when absent, otherwise compare the session tree with `capture_manifest.evidence.json`, then print matched/changed/missing/extra and the manifest digest. It never deletes or repairs a file |
| 8 | **Export JSON/CSV** next to the session for machine use and diffing |
| 9 | **Timeline**: merged, chronologically sorted events from logs, manifest and the session row (bounded and redacted) |

Select the current log session for in-memory results and notes. Historical exports use the selected folder’s saved snapshot, scope, notes and evidence. Missing fields remain empty. The JSON payload has sorted keys and no raw log lines. The CSV contains network, result and note rows, or session metadata when there are no rows. Repeated exports keep earlier files and use a matching revision suffix for the new JSON and CSV. Publishing uses exclusive creation if the filesystem lacks hard-link support. Files are owner-only (`0600`).

~~~text
                    Sessions
    ╷            ╷        ╷           ╷
  # │ Date       │ Kind   │ Label     │ Status
╶───┼────────────┼────────┼───────────┼────────╴
  1 │ 2026-05-09 │ report │ Example 1 │ saved
  2 │ 2026-05-09 │ report │ Example 2 │ saved
  3 │ 2026-05-09 │ report │ Example 3 │ saved
    ╵            ╵        ╵           ╵
3 sessions · 1/1  n next  p previous  / filter
1 Refresh  2 Details  3 Re-validate  4 Queue  5 Attach
6 Manage attachments  0 Back
~~~

### Lab toolkit (Tools 24)

One submenu for the utilities that keep a lab maintainable:

| Entry | What it does |
|-------|----------------|
| **1 Environment doctor** | Read-only diagnosis: Python version, required/optional tools, root, `rfkill`, regulatory domain, `iw phy` bands, hashcat backend, free disk and virtual environment. Also available without the TUI as `python3 wifiangel.py --doctor` (exit 0 = no failures, 1 = failures, 2 = bad arguments). |
| **2 Compare two exports** | Lists original and versioned exports in the configured logs directory, handshake directory and saved automated sessions. Repeated observations remain separate. |
| **3 Export evidence bundle** | Includes the current log directory and explicitly attached capture files or folders. Previous tar archives are excluded. Verification checks member names, counts, sizes and SHA-256 hashes against both metadata files. |
| **4 Merge capture hashes** | Combines `.22000`/`.16800` files for all targets, de-duplicates records, warns about one BSSID with several ESSIDs, and writes a merged hash with `0600`. |
| **5 WPS PIN runner** | Derives the default-PIN candidates and drives `reaver` with a hard attempt and wall-clock cap; it stops on the first rate-limit signal instead of hammering the AP, and never logs a recovered PSK. |
| **6 Retention preview** | Lists all candidates before two confirmations. It protects the current session, scope and evidence records, referenced files, pending work and the newest N entries. Changed or newly protected items are skipped at deletion. |
| **7 Radio role planner** | Maps adapters to capture / lab AP / MITM / scan roles and states which combinations can run in parallel. |
| **8 User commands** | Runs named argv commands declared in `[[commands]]` in the config file, through the same runner (so dry-run journals them and timeouts apply). |
| **9 Scheduled checks** | Stores named check plans, shows when each is due, and runs a due plan only after confirmation. Recording happens on demand when the screen is opened — there is deliberately no background scheduler. |

### External scans and language

- **Tools 23 Import external scan** accepts a Kismet `.netxml`, a Wigle CSV or an airodump CSV, previews the networks and merges them after confirmation. Existing records are kept and only missing fields are filled, so an imported file cannot downgrade richer live data. Each import appends a provenance entry with the file's SHA-256 to `logs/<session>/imports.json`; symlinks, unknown formats and files over 8 MiB are refused.
- **Language** (`l` in the main menu, or `WIFIANGEL_LANG`) switches menu labels between English and Turkish. Log lines, JSON/CSV, argv and file names stay English, so evidence and scripts remain stable; any missing translation falls back to English rather than showing a blank label.

### Automated assessment

Option **6** ranks networks, runs sequential per-target capture, and prints results. Saved summaries show recovered passphrases.

![Automated assessment](images/automated_assessment.png)

### Typical manual flow

1. Choose adapter at startup (if prompted).
2. **1** — monitor mode (or rely on **2** to auto-enable when scanning).
3. **2** — start the live scan; **Ctrl+C** stops it and returns to the menu.
4. **3** — pick target AP (the **Next** column and playbook recommend the next module).
5. **4** — run a specific attack or lab module. Capture modules verify monitor mode first.

### Wordlists

Default paths are defined in **`config/defaults.py`**: `wordlists/1mil-AD-passwords.txt`, with a fallback hint to `/usr/share/wordlists/rockyou.txt`. Dictionary, automated assessment and the EAP lab crack prompt or fall back if files are missing.

---

## Screenshots

The PNG gallery contains illustrative historical screens. The menu examples above use the shared Rich renderers with sample data.

| Screen | File |
|--------|------|
| Welcome | `images/welcome.png` |
| Main menu | `images/main_menu.png` |
| Main menu + live scan | `images/main_menu_scan.png` |
| Attack techniques | `images/Attack_techniques.png` |
| Deauthentication | `images/deauthentication.png` |
| Handshake capture | `images/handshake_capture.png` |
| Hashcat job manager | `images/hashcat_job_manager.png` |
| Hashcat jobs | `images/hashcat_jobs.png` |
| Evil Twin lab | `images/evil_twin.png` |
| MITM dashboard | `images/mitm_dashboard.png` |
| Tools | `images/tools.png` |
| Wi-Fi adapter | `images/wifi_adapter.png` |
| Technical intelligence | `images/technical_intelligence.png` |
| PMF / WPA3 | `images/pmf_wpa3.png` |
| Network statistics | `images/network_statistics.png` |
| Probe SSIDs | `images/probe_ssids.png` |
| Session browser | `images/session_browser.png` |
| Select target | `images/select_target.png` |
| Automated assessment | `images/automated_assessment.png` |

See [Using the application](#using-the-application) for current text examples. The modules added most recently (WEP, EAP lab crack, SAE, rogue AP detector, WPS PIN checker) are documented as text examples only; the PNG gallery has not been regenerated for them.

---

## Runtime files and reports

| Path | Purpose |
|------|---------|
| `logs/` | Per-run log trees (`main.log`, `attacks.log`, …) |
| `handshake/` | Handshake `.cap` / related capture material |
| `handshake/wep/` | WEP PTW captures, kept for a manual retry when no key was recovered |
| `handshake/eap/` | Owner-only EAP lab MSCHAPv2 evidence (`mschapv2_*.txt` plus a JSON manifest) |
| `handshake/**/capture_manifest.evidence.json` | SHA-256 evidence manifest for a capture tree (path, size, digest) |
| `logs/<session>/scope.json` | Authorized-test scope record (operator, reference, targets, time limit) |
| `logs/<session>/imports.json` | Provenance of imported external scan files (format, path, SHA-256, count) |
| `logs/<session>/scan.json` | Persisted scan snapshot used by **Resume last scan** |
| `logs/<session>/target_notes.json` | Operator notes per BSSID, included in the private report |
| `logs/<session>/schedules.json` | Scheduled check plans and their bounded run history |
| `logs/<session>/wifiangel_bundle_<timestamp>.tar.gz` | Evidence handoff bundle with `SHA256SUMS` |
| `handshake/<ssid>_<bssid>_<timestamp>/capture_manifest.json` | Advanced handshake session manifest with quality history, deauth strategy, targeted clients, artifacts, and optional hashcat job metadata |
| `tmp/` | Temporary **`airodump-ng`** prefixes and scratch files |
| `auto_hack_sessions/` | Timestamped automated assessment outputs and reports |
| `logs/mitm/` | Bettercap-centric MITM session folders |
| `tmp/hashcat_jobs.json` | Hashcat job queue used by Attacks 9, Tools 17, and Tools 21. A file that cannot be parsed is left untouched and new writes are refused with an explicit error instead of replacing it. |

---

## Repository layout

| Path | Role |
|------|------|
| `wifiangel.py` | Entry point → `app.main:main` |
| `app/wifi_angel.py` | Thin orchestrator facade (menus, delegates) |
| `app/main.py` | Environment checks and app bootstrap |
| `app/controllers/` | Main, attack, and tools menu loops; capture modules gate on monitor mode |
| `app/services/` | Scan, capture (handshake, PMKID, hybrid, WEP, SAE, EAP lab), lab AP, MITM, tools, startup recovery, lifecycle |
| `app/ui/` | Rich theme (`theme.py`) and shared widgets (`components.py`) |
| `app/logger.py` | File logging and report hook |
| `app/defense.py` | Static defender guidance for each playbook module (offline safe) |
| `app/i18n.py` | English/Turkish menu catalog with an English fallback |
| `wifi/evidence.py` | SHA-256 evidence manifest, verification and stable digest |
| `wifi/timeline.py` | Chronological, redacted session timeline |
| `wifi/importers.py` | Kismet/Wigle/airodump import parsing |
| `reports/json_export.py` | Stable JSON/CSV export and payload diff |
| `reports/bundle.py` | Evidence bundle writer and verifier |
| `wifi/doctor.py` | Read-only environment checks |
| `wifi/hashmerge.py` | PMKID/EAPOL record parsing, dedup and merge |
| `app/controllers/lab_toolkit.py` | Lab toolkit submenu with lazy loading |
| `config/settings.py` | Layered settings loader (defaults → TOML → env → overrides) |
| `adapters/system_tools/` | `CommandRunner`, `WiFiAdapterManager`, speed/ping helpers |
| `attacks/` | External command builders, output parsers, and hashcat job store |
| `wifi/` | `airodump-ng` CSV parsing, band model, frame helpers, capture quality, artifact indexing, telemetry, rogue AP rules, WPS PIN helpers and profiling |
| `cleanup/` | Scoped iptables helpers (`WIFIANGEL_ET_*`, `WIFIANGEL_MITM_NAT`), also used by startup reconciliation |
| `config/` | Defaults, `PATH` checks, runtime dir creation |
| `reports/` | HTML / security report generation |
| `scripts/capture_tui_screens.py` | Regenerates README screenshots from Rich panels |
| `tests/` | `pytest` suite |
| `wordlists/` | Bundled or placeholder wordlists (large lists may be gitignored) |

---

## Development

The offline checks run in both terminal themes with warnings treated as errors. They use synthetic data and simulated system results. They do not require an adapter. Use a Python environment with pytest and Rich.

Development and CI dependencies live in `requirements-dev.txt` (`pytest`, `pytest-cov`, `hypothesis`, `ruff`).

~~~bash
python3 -m pip install -r requirements-dev.txt
python3 -m pytest tests -q                 # the suite only
python3 -m pytest tests -q --cov            # with the coverage floor
python3 -m ruff check app wifi attacks config reports cleanup adapters --select F,E9,B
python3 wifiangel.py --doctor               # read-only environment diagnosis
~~~

GitHub Actions runs the same suite on Python 3.10 through 3.13 for every push and pull request (`.github/workflows/tests.yml`). It compiles every package, checks the shell launcher with `bash -n`, runs the tests, checks overall coverage (60%) and separate 75% floors for retention, bundle verification, evidence and structured exports, lints with `ruff --select F,E9,B` (real errors, undefined names and likely-bug rules) and runs `--doctor`. No job needs a radio, root or network access.

~~~bash
bash scripts/check_offline.sh
~~~

The browser check uses a synthetic export in Chromium at 320, 768 and 1280 pixels. It exercises both color schemes, filtering, keyboard focus and print rendering. It needs Node.js, Playwright Core and Chromium. Use the PLAYWRIGHT_MODULE and CHROMIUM environment variables for nonstandard installation paths.

~~~bash
PYTHON=.venv/bin/python node scripts/check_report.cjs
~~~

Full project suite (requires additional dependencies outside the offline profile)

```bash
python -m pytest
```

The suite includes regression coverage for the safety guarantees above: PMKID target matching, recursive capture discovery, radio serialization, bounded tool output, corrupt job-store refusal, Evil Twin mode rollback and band-aware channels, portal bounds, and netmask-aware MITM ranges. The newer modules add their own cases: WEP command construction and key validation, SAE target matching and downgrade config, MSCHAPv2 payload parsing and evidence permissions, rogue AP rules, WPS checksum/PIN derivation, the 6 GHz band model, defender-guidance coverage for every playbook module, the layered settings loader, property-based parser tests, evidence verification, JSON/CSV export and the capture guard (624 tests at the time of writing). All of it runs offline with mocked tools.

Refresh README screenshots (needs Chromium + ImageMagick):

```bash
python3 scripts/capture_tui_screens.py
```

---

## Recent changes

This section summarizes recent behavior changes. It documents current behavior; older screenshots may still show previous wording.

### New modules

- **Attack 11 — WEP PTW / ARP replay**: fake auth, one bounded replay window, then `aircrack-ng -z`; the playbook now routes WEP targets here instead of only recording a finding.
- **Attack 12 — EAP/MSCHAPv2 lab capture + crack**: offline extraction and cracking of the local EAP lab's exchange, with private evidence files.
- **Attack 13 — WPA3/SAE capture + downgrade lab**: passive SAE capture submenu plus a local PSK-only downgrade demonstration; the playbook routes SAE-only targets here and keeps transition-mode targets on the handshake module.
- **Tools 22 — Rogue AP detector**: defensive, read-only analysis with severity-ranked findings.
- **Tools 17 → 16 — WPS PIN and lockout checker**: default-PIN candidates plus `reaver` lockout/progress parsing.
- **6 GHz / Wi-Fi 6E**: band model, 6 GHz `hostapd` AP configuration, `iw phy` band reporting and opt-in 6 GHz channel-plan entries.
- **Defender view**: every playbook now shows the detection and hardening guidance for the recommended module.

### Delivery and tooling

- **Configuration file** with explicit precedence (defaults → TOML → env → overrides), strict validation and a Python 3.10 fallback parser.
- **CI**: GitHub Actions runs the suite on Python 3.10–3.13, compiles every package, checks the launcher and enforces a coverage floor.
- **Property-based tests** with Hypothesis for the parsers that consume hostile tool output (airodump CSV, hashcat, iw phy, WPS PIN math).
- **Dry-run rehearsal** for training and CI smoke checks.

### Hardening changes

**Capture and cracking**

- The scan's client set is replaced from each CSV snapshot, so departed stations no longer stay in deauth or targeting decisions.
- PMKID capture runs on the target channel and only counts as success when the hash file contains the target AP.
- `airodump-ng` and `hcxdumptool` are serialized on one radio in the handshake, hybrid and automated flows.
- Hybrid deauth is a single bounded burst (at most 5 clients) outside the live refresh loop.
- Hybrid cleanup keeps captures that reference the target and never deletes a usable target file.
- The hybrid flow now performs the documented dictionary crack after a capture.
- The dictionary attack finds captures in session subdirectories and consumes tool output through a bounded queue.
- Automated evaluation runs on a widening interval (20 s → 60 s) with bounded output and serial deauth.
- A corrupt hashcat job store is preserved and new writes are refused; jobs can be run and resumed from the TUI.

**Radio, labs and MITM**

- Evil Twin restores the previous radio mode when it exits before the AP starts, and derives `hw_mode`/channel from the target band.
- Evil Twin reads the dnsmasq log incrementally, caches conntrack reads, and reaps a crashed daemon before restarting it.
- Evil Twin checks every `sysctl` result and binds the captive portal before installing portal DNAT; success is reported last.
- The lab portal bounds body size, stored hits and concurrent connections.
- MITM derives its host range from address + netmask (bounded), and name resolution plus `ifconfig`/`arp` probes have timeouts.
- Deauth locks the target channel and reports tool failures instead of assuming success.

**Session and startup**

- Startup reconciliation removes only this application's scoped firewall chains and warns about a leftover monitor interface.
- Long-lived children from scans, capture, labs and MITM are registered with `CommandRunner` so exit can reap them.
- `run.sh` bounds package/pip installs with `WIFIANGEL_INSTALL_TIMEOUT` (default 900 s) and cleans its temporary file on exit.

**Interface**

- Main menu option **2** starts the scan and **Ctrl+C** stops it; the menu no longer prompts over the live table.
- Capture modules require monitor mode and enable it first.
- The target table's **Next** column shows the module id.
- The network hopper follows the adaptive channel plan and its dwell times.
- Adapter info includes read-only `rfkill` and `iw reg get` state.
- The 802.1X playbook points at **Attack 10 (EAP lab AP)**.
- The optional tool warning lists only tools that are actually used.

---

## License and disclaimer

This project is licensed under the **GNU General Public License v3.0**. See the `LICENSE` file.

The authors and contributors are **not** responsible for misuse. You alone are responsible for complying with applicable laws and for obtaining **proper authorization** before testing any network.
