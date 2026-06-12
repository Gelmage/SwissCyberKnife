# Swiss Cyber Knife

A PyQt6 desktop front-end that wraps common network-security tools behind a
single GUI. Pick a tool in the sidebar, double-click a preset command (or
select it and press **Run Selected**), and watch live output stream into the
tabbed log area at the bottom. Each running command can be stopped
independently.

> **Authorized use only.** These tools perform active scanning, ARP/DNS
> spoofing, MITM and credential interception. Only run them against networks
> and systems you own or have explicit written permission to test.

## Features

Global toolbar inputs (shared by the panels that use them):

- **Target(s)** – host / CIDR / hostname (used by Nmap).
- **Ports** – optional port list (used by Nmap).
- **Interface** – auto-populated from your system's interfaces, plus `any`.
  The tool presets substitute the selected interface at run time.

Tool panels:

| Panel       | What it drives                                                |
|-------------|---------------------------------------------------------------|
| Bettercap   | net.probe, ARP/DNS spoof, sniffers, HTTP(S)/any proxy, wifi recon, ticker |
| Nmap        | host discovery, common/stealth/aggressive scans, UDP, NSE script scans (categorized tree) |
| Ettercap    | unified sniff, ARP MITM, bridged sniff, dns_spoof plugin       |
| Responder   | LLMNR/NBT-NS/MDNS poisoning, analyze mode, DHCP+WPAD, force WPAD auth |
| Driftnet    | image capture on the selected or all interfaces                |

## Requirements

- A Debian/Kali-based Linux system (uses `apt`).
- Root privileges (the app relaunches itself with `sudo`).
- PyQt6 and the CLI tools: `nmap`, `bettercap`, `ettercap`, `responder`,
  `driftnet`.

## Install

```bash
./install.sh            # installs PyQt6 + all CLI tools via apt
```

If a CLI tool is missing when you launch the app, it will also offer to
install it for you.

## Run

```bash
sudo python3 main.py
```

The program re-launches itself with `sudo -E` if not started as root.

## Project layout

| File                        | Purpose                                          |
|-----------------------------|--------------------------------------------------|
| `main.py`                   | Entry point: privilege check, dependency check, app start |
| `main_window.py`            | Main window, global inputs, log tabs, shutdown handling |
| `tool_panel.py`             | Shared base class for the simple command panels  |
| `bettercap/ettercap/responder/driftnet_panel.py` | Per-tool command presets (subclasses) |
| `nmap_panel.py`             | Nmap panel (categorized tree of scans)           |
| `external_process_thread.py`| Background process runner (streams output, clean stop) |
| `dependencies.py`           | Missing-tool detection + apt install dialog      |
| `install.sh`                | One-time apt installer                            |
