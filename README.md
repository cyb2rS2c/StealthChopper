# StealthChopper

> **Network Sniffer, MITM Launcher & PCAP Intelligence Toolkit**

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)
![Platform](https://img.shields.io/badge/Platform-Linux-green?logo=linux)
![License](https://img.shields.io/badge/License-MIT-yellow)
![Version](https://img.shields.io/badge/Version-5.0.0-orange)
![API Keys](https://img.shields.io/badge/API%20Keys-Not%20Required-brightgreen)

---

StealthChopper is a Python-based network monitoring and security analysis toolkit. It brings together **Ettercap**, **Bettercap**, and **Wireshark** to support authorized packet inspection and MITM testing, and includes command-line and Streamlit-based tools for analyzing captured network traffic.

The PCAP web interface has been updated with a redesigned **PCAP Intelligence Console**, interactive traffic filters, DNS activity charts, geographic visualization, CSV export, improved MAC-vendor lookup handling, and clearer reporting of truncated capture records.

**The updated PCAP web interface does not require API keys or access tokens.** Its map uses public OpenStreetMap tiles. An internet connection is still needed to load online map tiles and, when no local copy is available, the world-boundary GeoJSON data.

> Use StealthChopper only on systems and networks that you own or are explicitly authorized to assess.

## Contents

- [Features](#features)
- [What's New in 5.0.0](#whats-new-in-500)
- [Requirements](#requirements)
- [Installation](#installation)
- [Main Tool Usage](#main-tool-usage)
- [PCAP Analyzer - CLI](#pcap-analyzer---cli)
- [PCAP Analyzer - Web Dashboard](#pcap-analyzer---web-dashboard)
- [Understanding the PCAP Results](#understanding-the-pcap-results)
- [Project Structure](#project-structure)
- [Screenshots](#screenshots)
- [Educational Purposes](#educational-purposes)
- [Author](#author)
- [License](#license)
- [Disclaimer](#disclaimer)

## Features

### Network monitoring and MITM launcher

1. **Custom Ettercap filter generator** - Generates and compiles an Ettercap filter file to restrict captured traffic to the selected target, according to the configured filter logic.
2. **Wireshark auto-launch with display filters** - Starts Wireshark with a display filter for the selected target IP and, where configured, domains listed in `assets/url_file.txt`.
3. **Bettercap and Ettercap integration** - Launches the configured network tools in separate terminal sessions for authorized testing and packet inspection.
4. **Interactive setup modes** - Supports manual target/interface selection, scan-assisted setup, and interactive mode.

### PCAP analysis

5. **Command-line PCAP analyzer** - Searches captured DNS activity using domain, IP, country, time, MAC-address, vendor, and hostname filters supported by the CLI.
6. **PCAP web dashboard** - Provides a Streamlit interface for interactive analysis of `.pcap`, `.pcapng`, and `.cap` captures.
7. **DNS-domain extraction and validation** - Extracts base domains from DNS questions and validates them using the project's extraction and validation modules.
8. **Client and device context** - Displays source IP, MAC address, MAC vendor, and hostname information. Reverse-DNS hostname resolution is optional in the web interface.
9. **Geographic view** - Displays country-level DNS activity using a Folium map and public OpenStreetMap tiles. No map API key is required.
10. **Charts and export** - Summarizes top queried domains, source-IP activity, and country distribution, and allows filtered records to be exported as CSV.

## What's New in 5.0.0

This release updates the PCAP web interface and addresses issues reported during packet analysis.

### Redesigned PCAP Intelligence Console

- Replaced the basic Streamlit page with a responsive, dark-themed dashboard.
- Added a dashboard header and capture overview metrics for packets read, DNS queries, source IPs, unique domains, and mapped countries.
- Added an **Overview** tab with charts for the most queried domains, busiest source IPs, and country distribution.
- Added a **Geographic view** tab with country-level activity shading, hover details, a map legend, fullscreen control, and coordinate display.
- Added a **Records** tab with a sortable/filterable results table and CSV export.
- Moved capture selection and traffic filters into the sidebar.

### API-key-free map tiles

- Removed the CartoDB tile provider that generated an API-key warning.
- Uses public OpenStreetMap tiles instead.
- No CartoDB key, map token, or other API key is required by the dashboard.
- Map tiles and remote world-boundary data still require internet access. A local `assets/world-countries.json` file can be used for the country boundaries instead of downloading that file.

### MAC vendor lookup fix

- Uses the synchronous `MacLookup` interface when available.
- Detects and safely resolves an awaitable lookup result if the installed lookup implementation returns one.
- Caches vendor results during a capture analysis to avoid repeating the same lookup for the same MAC address.
- Displays `Unknown` if the lookup package or vendor entry is unavailable.

### Improved PCAP reading and truncation reporting

- Reads captures incrementally with Scapy's `PcapReader` rather than loading the entire capture into memory at once.
- Supports `.pcap`, `.pcapng`, and `.cap` uploads in the web interface.
- Counts Scapy's `Pcap: packet has been truncated` warnings and reports the count in the dashboard instead of repeatedly filling the terminal with the same warning.
- Continues with records that Scapy can read. Missing bytes in a truncated capture cannot be reconstructed; for important investigations, create or export a clean capture again.

### Additional dashboard improvements

- Added quick search across source IP, hostname, vendor, MAC address, domain, and country.
- Added sidebar selectors for source IP, domain, MAC vendor, and country.
- Added an optional **Resolve hostnames** switch. It is off by default because reverse-DNS lookups can add time to large captures.
- Improved handling of missing TLD mappings and unavailable map data so the results table can remain available where possible.

## Requirements

- Linux environment (the main launcher is designed for Linux).
- Python **3.10 or newer** for the updated PCAP web application.
- Root privileges may be required for network-interface operations and launching packet interception tools.
- System tools used by the launcher, such as Ettercap, Bettercap, and Wireshark, must be installed separately and available on the system.
- Python packages used by the PCAP web dashboard:
  - `scapy`
  - `pandas`
  - `streamlit`
  - `folium`
  - `streamlit-folium`
  - `requests`
  - `mac-vendor-lookup`
- Project files `src/extraction.py`, `src/validation.py`, and `assets/tld.txt` are required for the project's domain extraction and country mapping workflow.

## Installation

### Option 1: Clone the repository

```bash
git clone https://github.com/cyb2rS2c/StealthChopper.git
cd StealthChopper
```

### Option 2: Run the setup script

```bash
chmod +x setup.sh
source ./setup.sh
```

The setup script provides the project's interactive installation/setup workflow.

### Optional pip-based setup

```bash
curl -LO https://raw.githubusercontent.com/cyb2rS2c/StealthChopper/refs/heads/main/setup_pip.sh
chmod +x setup_pip.sh
source ./setup_pip.sh
```

### Install PCAP web dashboard dependencies manually

When setting up the dashboard separately, install its Python dependencies in the active virtual environment:

```bash
python -m pip install scapy pandas streamlit folium streamlit-folium requests mac-vendor-lookup
```

Check that the `assets/tld.txt` file is present before analyzing captures. The dashboard can still start if the TLD mapping cannot be loaded, but country mapping and domain extraction may be limited.

## Main Tool Usage

Run the launcher with a target IP address and network interface.

### Option 1: Manual target and interface

```bash
stealth-chopper <target_ip> <interface>
```

### Option 2: Scan-assisted wizard

```bash
stealth-chopper --scan
```

### Option 3: Interactive mode

```bash
stealth-chopper --interactive
```

### Example

```bash
stealth-chopper 192.168.1.121 wlan0
```

- `<target_ip>` - IPv4 address selected for the authorized test.
- `<interface>` - Network interface to use, such as `eth0` or `wlan0`.

Depending on the selected mode and local configuration, the launcher will:

1. Validate the target IP and network interface.
2. Check for `assets/url_file.txt` and generate it using the project's URL helper when required.
3. Generate the configured Ettercap filter file.
4. Compile the filter for Ettercap.
5. Launch the configured Ettercap, Bettercap, and Wireshark processes in separate terminal sessions.
6. Apply a Wireshark display filter for the target IP and, where configured, domains from `assets/url_file.txt`.

Use `Ctrl+C` in the main terminal to stop the launcher gracefully.

For command help:

```bash
stealth-chopper -h
```

## PCAP Analyzer - CLI

The command-line analyzer is intended for filtering and reviewing DNS-domain observations in a capture.

### Usage

```bash
stealth-chopper-pcap -f <pcap_file> [-s <filter_url>] [-i <filter_ip>] [-c <country>] [-t <time_filter>] [-v <vendor>] [-H <hostname>] [-m <mac_address>]
```

Use the built-in help to see the exact options supported by your installed version:

```bash
stealth-chopper-pcap -h
```

### 1. Check whether a client queried LinkedIn

```bash
# Match domains containing "linkedin.com" for one source IP.
stealth-chopper-pcap -f 192.168.0.121_filtered_activity.pcap -s ".*linkedin.com" -i "192.168.1.121"

# A shorter search also matches domains containing "linkedin".
stealth-chopper-pcap -f 192.168.0.121_filtered_activity.pcap -s "linkedin" -i "192.168.1.121"
```

### 2. List domains queried by one source IP

```bash
stealth-chopper-pcap -f 192.168.0.121_filtered_activity.pcap -i "192.168.1.121"
```

### 3. Find source IPs associated with a domain search

```bash
stealth-chopper-pcap -f 192.168.0.121_filtered_activity.pcap -s "linkedin"
```

### 4. Filter by country

```bash
stealth-chopper-pcap -f 192.168.0.121_filtered_activity.pcap -s "linkedin" -c "US"
```

### 5. Filter by date or time

The time filter accepts the formats supported by the CLI, including a date, a full timestamp, or a time-of-day expression.

```bash
# Match a specific date and time.
stealth-chopper-pcap -f 192.168.0.121_filtered_activity.pcap -s "linkedin" -t "2025-12-07 13:20:30"

# Match a date.
stealth-chopper-pcap -f 192.168.0.121_filtered_activity.pcap -t "2025-12-07"

# Match a time of day.
stealth-chopper-pcap -f 192.168.0.121_filtered_activity.pcap -t "13:20"
```

### 6. Filter by vendor, hostname, or MAC address

The CLI supports device-related filters for vendor, hostname, and MAC address:

```bash
stealth-chopper-pcap \
  -f 192.168.0.121_filtered_activity.pcap \
  -v "Liteon" \
  -H "router" \
  -m "00:00:00:00:00:00"
```

Domain, IP, and time filters may support regular expressions. Quote expressions so the shell passes them to the application unchanged. Refer to `stealth-chopper-pcap -h` for the installed version's exact argument behavior.

## PCAP Analyzer - Web Dashboard

The updated Streamlit interface provides an interactive view of DNS activity without requiring API keys.

### Start the dashboard

From the repository root, activate the project's virtual environment and run:

```bash
stealth-chopper-webcap
```

If your installation provides a `stealth-chopper-web` entry-point command, you can use that command instead.

### Load a capture

1. Open the dashboard in your browser using the local URL printed by Streamlit.
2. Use **Choose a capture** in the sidebar to upload a `.pcap`, `.pcapng`, or `.cap` file.
3. If no file is uploaded, the dashboard checks the current working directory and selects the most recently modified matching capture file.
4. Wait for the capture to be parsed and the overview metrics to populate.

### Dashboard sections

| Section | Description |
|---|---|
| **Capture overview** | Shows packets read, matching DNS questions, distinct source IPs, unique domains, and mapped countries. |
| **Overview** | Charts the most queried domains, source-IP activity, and country distribution. |
| **Geographic view** | Maps country-level domain observations. Hover over a country for its count and click for client/domain details. |
| **Records** | Displays the filtered client-to-domain records and provides a CSV export. |

### Filters and controls

The sidebar provides:

- **Quick search** - Searches source IP, hostname, vendor, MAC address, visited domain, and country.
- **Client IP** - Selects a source IP.
- **Domain** - Selects a visited base domain.
- **MAC vendor** - Selects a detected device vendor.
- **Country** - Selects the country associated with the domain's TLD mapping.
- **Resolve hostnames** - Enables reverse-DNS lookups. This option is off by default and may increase processing time.

Use **Export filtered records (CSV)** in the Records tab to download the currently filtered dataset.

### Map and API-key information

The dashboard uses public OpenStreetMap tiles and does not ask for a CartoDB key, token, or other API key. The map also needs country-boundary GeoJSON data. It first checks for a local `assets/world-countries.json` file and otherwise downloads the data from the Folium project's public GitHub repository.

An internet connection is required for online map tiles. If the world-boundary data cannot be loaded, the dashboard displays a warning and keeps the records view available where possible.

## Understanding the PCAP Results

The analyzer extracts **DNS query questions** and associates them with the source IP that issued the query. A result row includes:

| Column | Meaning |
|---|---|
| `Source IP` | Client/source IP address associated with the DNS question. |
| `Hostname` | Reverse-DNS hostname when hostname resolution is enabled; otherwise `Not resolved` in the web dashboard. |
| `Vendor` | MAC-address vendor identified by the local MAC-vendor lookup package, where available. |
| `MAC Address` | Source MAC address from the captured Ethernet frame, when present. |
| `Visited Domain` | Extracted and validated base domain from the DNS question. |
| `Visited` | Indicates that a matching DNS query was observed in the capture. |
| `Country` | Country label mapped from the domain's TLD using `assets/tld.txt`. |
| `Time Visited` | First observed timestamp for that client/domain pair in the analyzed capture. |
| `DNS Queries` | Number of matching DNS question observations for that client/domain pair. |

**Important interpretation note:** A DNS query is evidence that a name was queried, not conclusive proof that a user opened or viewed the website. DNS can be triggered by background services, prefetching, applications, or other devices and processes. The analyzer is focused on DNS visibility; it does not decrypt HTTPS traffic or reveal page contents.

If a capture contains no DNS questions, uses encrypted DNS, or does not include the relevant packets, the analyzer may not show the corresponding domain activity.

## Project Structure

```text
StealthChopper/
├── assets/
│   ├── targets.txt
│   ├── tld.txt
│   └── url_file.txt
├── LICENSE
├── README.md
├── requirements.txt
├── setup.sh
├── setup_pip.sh                 # Optional pip-based setup
└── src/
    ├── animation.py
    ├── common_url.py
    ├── extraction.py
    ├── listenOnSomeOne.py
    ├── recon_scan.py
    ├── process_pcap.py
    ├── pcap_web.py
    └── validation.py
```


## Screenshots

### StealthChopper Main Interface
[View Main Interface](https://github.com/user-attachments/assets/0015662b-6fb6-46b7-bab8-d5adbe999b3e)

### Web Analysis Interface

**View 1**
[View Screenshot](https://github.com/user-attachments/assets/8bbdc509-a7eb-4b1f-ad45-3be880b7c0b5)

**View 2**
[View Screenshot](https://github.com/user-attachments/assets/c982473f-ca49-485d-8ac2-8917ccf9858e)

**View 3**
[View Screenshot](https://github.com/user-attachments/assets/30025703-03ee-4959-9685-f8a6d2306aaa)

## Educational Purposes

StealthChopper is provided for educational use and authorized security testing. It demonstrates interaction with system commands, network interfaces, packet-capture tools, and PCAP analysis libraries. Do not use the toolkit to monitor, intercept, or modify traffic without the network owner's permission and any other required authorization.

## Author

**cyb2rS2c** - [GitHub Profile](https://github.com/cyb2rS2c)

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

## Disclaimer

This software is provided **"as is"**, without warranty of any kind. The author is not responsible for misuse, unauthorized activity, data loss, or damage arising from the use of this software. You are responsible for complying with applicable laws, policies, and authorization requirements.
