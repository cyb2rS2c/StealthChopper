"""StealthChopper PCAP Analyzer - API-key-free Streamlit dashboard.

This app analyses DNS queries in PCAP/PCAPNG captures. It keeps processing
readable packets when a capture ends in a truncated record and reports that
condition in the dashboard.
"""

from __future__ import annotations

import asyncio
import html
import inspect
import logging
import os
import re
import socket
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

import folium
import pandas as pd
import requests
import streamlit as st
from folium.plugins import Fullscreen, MousePosition
from scapy.all import DNS, DNSQR, Ether, IP, PcapReader
from streamlit_folium import st_folium

from extraction import extract_base_domain, load_tld_mapping
from validation import is_valid_domain

try:
    # MacLookup is the synchronous interface. It uses the library's local OUI
    # data and does not require an API key.
    from mac_vendor_lookup import MacLookup

    MAC_LOOKUP = MacLookup()
except ImportError:
    MAC_LOOKUP = None


# -----------------------------------------------------------------------------
# Streamlit page setup and theme
# -----------------------------------------------------------------------------
st.set_page_config(
    page_title="StealthChopper | PCAP Intelligence",
    page_icon="🛰️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
      @import url('https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=Manrope:wght@400;500;600;700;800&display=swap');

      :root {
        --sc-bg: #07111f;
        --sc-panel: rgba(15, 29, 48, .82);
        --sc-panel-strong: #10233a;
        --sc-border: rgba(148, 183, 215, .16);
        --sc-text: #e8f1fb;
        --sc-muted: #93a9bf;
        --sc-cyan: #3dd6d0;
        --sc-blue: #60a5fa;
      }

      html, body, [class*="css"] {
        font-family: 'Manrope', sans-serif;
      }
      [data-testid="stAppViewContainer"] {
        background:
          radial-gradient(ellipse at 12% 0%, rgba(19, 105, 127, .22), transparent 34%),
          radial-gradient(ellipse at 92% 8%, rgba(37, 99, 235, .17), transparent 32%),
          linear-gradient(180deg, #07111f 0%, #091625 52%, #07111f 100%);
        color: var(--sc-text);
      }
      [data-testid="stHeader"] { background: rgba(7, 17, 31, .55); }
      .block-container { max-width: 1600px; padding-top: 1.7rem; padding-bottom: 3rem; }
      [data-testid="stSidebar"] {
        background: linear-gradient(180deg, #0b1b2d 0%, #091625 100%);
        border-right: 1px solid var(--sc-border);
      }
      [data-testid="stSidebar"] * { color: var(--sc-text); }
      [data-testid="stFileUploader"] section {
        background: rgba(18, 39, 61, .7);
        border: 1px dashed rgba(96, 165, 250, .55);
        border-radius: 15px;
      }
      [data-testid="stMetric"] {
        background: linear-gradient(145deg, rgba(17, 39, 62, .92), rgba(11, 27, 45, .92));
        border: 1px solid var(--sc-border);
        border-radius: 17px;
        padding: 17px 18px;
        box-shadow: 0 12px 30px rgba(0,0,0,.16);
      }
      [data-testid="stMetricLabel"] { color: #9db4ca !important; }
      [data-testid="stMetricValue"] { color: #f3f8ff !important; }
      [data-testid="stTabs"] button { font-weight: 700; }
      [data-testid="stDataFrame"] {
        border: 1px solid var(--sc-border);
        border-radius: 14px;
        overflow: hidden;
      }
      .sc-hero {
        position: relative;
        overflow: hidden;
        border: 1px solid rgba(103, 210, 221, .24);
        border-radius: 24px;
        padding: 28px 32px;
        margin: 0 0 22px 0;
        background:
          radial-gradient(circle at 85% 12%, rgba(61, 214, 208, .18), transparent 26%),
          linear-gradient(115deg, rgba(15, 42, 64, .97), rgba(13, 30, 52, .94) 56%, rgba(14, 43, 64, .94));
        box-shadow: 0 18px 55px rgba(0,0,0,.20);
      }
      .sc-hero:after {
        content: "";
        position: absolute;
        right: -85px; top: -115px;
        width: 310px; height: 310px;
        border: 1px solid rgba(61,214,208,.16);
        border-radius: 50%;
        box-shadow: 0 0 0 28px rgba(61,214,208,.035), 0 0 0 58px rgba(61,214,208,.025);
        pointer-events: none;
      }
      .sc-kicker {
        color: #75e4df;
        font: 500 11px 'DM Mono', monospace;
        letter-spacing: .18em;
        text-transform: uppercase;
        margin-bottom: 10px;
      }
      .sc-title {
        color: #f3f8ff;
        font-size: clamp(26px, 3.5vw, 42px);
        line-height: 1.12;
        font-weight: 800;
        letter-spacing: -.04em;
        margin: 0;
      }
      .sc-subtitle {
        color: #a9bfd3;
        max-width: 760px;
        margin-top: 12px;
        font-size: 14px;
        line-height: 1.7;
      }
      .sc-pills { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 18px; }
      .sc-pill {
        display: inline-block;
        color: #bcefeb;
        border: 1px solid rgba(61,214,208,.28);
        background: rgba(61,214,208,.075);
        border-radius: 999px;
        padding: 6px 10px;
        font: 500 10px 'DM Mono', monospace;
        letter-spacing: .07em;
      }
      .sc-section-title {
        color: #eaf4ff;
        font-size: 17px;
        font-weight: 800;
        letter-spacing: -.02em;
        margin: 8px 0 3px 0;
      }
      .sc-section-caption { color: var(--sc-muted); font-size: 12px; margin-bottom: 12px; }
      .sc-panel {
        background: linear-gradient(145deg, rgba(16, 35, 57, .88), rgba(10, 25, 42, .88));
        border: 1px solid var(--sc-border);
        border-radius: 17px;
        padding: 17px 19px;
        min-height: 100%;
      }
      .sc-panel-label {
        color: #92abc1;
        text-transform: uppercase;
        letter-spacing: .12em;
        font: 500 10px 'DM Mono', monospace;
      }
      .sc-panel-value {
        color: #f1f7ff;
        font-size: 25px;
        font-weight: 800;
        margin-top: 6px;
      }
      .sc-panel-note { color: #8ca5bc; font-size: 11px; margin-top: 3px; }
      .sc-empty {
        border: 1px dashed rgba(116, 159, 194, .35);
        border-radius: 20px;
        background: rgba(15, 33, 53, .58);
        padding: 36px;
        text-align: center;
        color: #9db4ca;
      }
      .sc-empty-icon { font-size: 34px; margin-bottom: 8px; }
      .sc-mono { font-family: 'DM Mono', monospace; }
      div[data-testid="stAlert"] { border-radius: 13px; }
      .stButton button, .stDownloadButton button {
        border-radius: 11px;
        border: 1px solid rgba(61,214,208,.3);
      }
      footer { visibility: hidden; }
    </style>
    """,
    unsafe_allow_html=True,
)


# -----------------------------------------------------------------------------
# Project data
# -----------------------------------------------------------------------------
PROJECT_DIR = Path(__file__).resolve().parent
TLD_CANDIDATES = [
    PROJECT_DIR / "assets" / "tld.txt",
    PROJECT_DIR.parent / "assets" / "tld.txt",
    Path.cwd() / "assets" / "tld.txt",
]
TLD_FILE_PATH = next((candidate for candidate in TLD_CANDIDATES if candidate.exists()), TLD_CANDIDATES[0])

try:
    TLD_TO_COUNTRY = load_tld_mapping(str(TLD_FILE_PATH))
    TLD_LOAD_ERROR: str | None = None
except Exception as exc:  # Keep the dashboard usable if the mapping is missing.
    TLD_TO_COUNTRY = {}
    TLD_LOAD_ERROR = str(exc)


# -----------------------------------------------------------------------------
# Small helpers
# -----------------------------------------------------------------------------
def empty_results() -> pd.DataFrame:
    return pd.DataFrame(
        columns=[
            "Source IP",
            "Hostname",
            "Vendor",
            "MAC Address",
            "Visited Domain",
            "Visited",
            "Country",
            "Time Visited",
            "DNS Queries",
        ]
    )


def format_timestamp(timestamp: Any) -> str:
    return datetime.fromtimestamp(float(timestamp)).strftime("%Y-%m-%d %H:%M:%S")


def parse_time_filter(time_input: Any) -> datetime | str | None:
    """Accept a date, full timestamp, HH:MM[:SS], or a regular expression."""
    if not time_input:
        return None

    if isinstance(time_input, datetime):
        text = time_input.strftime("%Y-%m-%d %H:%M:%S")
    elif isinstance(time_input, date):
        text = time_input.strftime("%Y-%m-%d")
    else:
        text = str(time_input).strip()

    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        return datetime.strptime(text, "%Y-%m-%d")
    if re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", text):
        return datetime.strptime(text, "%Y-%m-%d %H:%M:%S")
    if re.fullmatch(r"\d{2}:\d{2}(?::\d{2})?", text):
        return text

    # Treat any other valid regular expression as a time-of-day matcher.
    try:
        re.compile(text)
        return text
    except re.error:
        st.error(
            "Invalid time filter. Use YYYY-MM-DD, YYYY-MM-DD HH:MM:SS, "
            "HH:MM[:SS], or a valid regular expression."
        )
        return None


def run_awaitable_sync(awaitable: Any) -> Any:
    """Resolve an awaitable safely from Streamlit's synchronous execution path."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(awaitable)

    # A running event loop already exists in this thread. Run this independent
    # coroutine in a helper thread with its own event loop instead of leaving it
    # un-awaited or attempting a nested asyncio.run().
    with ThreadPoolExecutor(max_workers=1) as executor:
        return executor.submit(asyncio.run, awaitable).result()


def lookup_mac_vendor(mac_address: str) -> str:
    if not MAC_LOOKUP or not mac_address or mac_address == "Unknown":
        return "Unknown"
    try:
        result = MAC_LOOKUP.lookup(mac_address)
        if inspect.isawaitable(result):
            result = run_awaitable_sync(result)
        return str(result) if result else "Unknown"
    except Exception:
        return "Unknown"


@lru_cache(maxsize=2048)
def reverse_dns_lookup(ip_address: str) -> str:
    try:
        return socket.gethostbyaddr(ip_address)[0]
    except (OSError, socket.herror, socket.gaierror):
        return "Unknown"


def apply_time_filter(packet_time: datetime, time_filter: datetime | str | None) -> bool:
    if time_filter is None:
        return True
    if isinstance(time_filter, datetime):
        if time_filter.hour == 0 and time_filter.minute == 0 and time_filter.second == 0:
            return packet_time.date() == time_filter.date()
        return packet_time.replace(microsecond=0) == time_filter.replace(microsecond=0)

    packet_time_text = packet_time.strftime("%H:%M:%S")
    try:
        return bool(
            packet_time_text.startswith(time_filter)
            or re.search(time_filter, packet_time_text)
        )
    except re.error:
        return False


class PcapTruncationFilter(logging.Filter):
    """Count Scapy's truncated-record warnings and keep the terminal readable."""

    def __init__(self) -> None:
        super().__init__()
        self.count = 0

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        if "Pcap: packet has been truncated" in message:
            self.count += 1
            return False
        return True


# -----------------------------------------------------------------------------
# PCAP processing
# -----------------------------------------------------------------------------
def process_pcap(
    pcap_file: Any,
    filter_ip: str | None = None,
    filter_url: str | None = None,
    filter_country: str | None = None,
    filter_time: Any = None,
    search_string: str | None = None,
    filter_mac: str | None = None,
    filter_vendor: str | None = None,
    filter_hostname: str | None = None,
    resolve_hostnames: bool = False,
) -> pd.DataFrame:
    """Read DNS queries from a PCAP/PCAPNG file without loading it all at once."""
    visited_domains_by_ip: dict[str, set[str]] = {}
    visited_time_by_ip: dict[str, dict[str, str]] = {}
    query_counts_by_ip: dict[str, dict[str, int]] = {}
    mac_by_ip: dict[str, str] = {}
    hostnames_by_ip: dict[str, str] = {}
    vendors_by_ip: dict[str, str] = {}
    vendor_cache: dict[str, str] = {}

    time_filter = parse_time_filter(filter_time)
    packet_count = 0
    dns_query_count = 0

    # Scapy writes this condition through its scapy.runtime logger. Count the
    # warnings here so the UI can report them once, rather than flooding logs.
    scapy_runtime_logger = logging.getLogger("scapy.runtime")
    truncation_filter = PcapTruncationFilter()
    scapy_runtime_logger.filters.insert(0, truncation_filter)

    try:
        if hasattr(pcap_file, "seek"):
            pcap_file.seek(0)

        with PcapReader(pcap_file) as packet_reader:
            for packet in packet_reader:
                packet_count += 1

                if IP not in packet:
                    continue

                source_ip = packet[IP].src

                if Ether in packet:
                    source_mac = packet[Ether].src
                else:
                    source_mac = "Unknown"
                mac_by_ip.setdefault(source_ip, source_mac)

                if source_mac not in vendor_cache:
                    vendor_cache[source_mac] = lookup_mac_vendor(source_mac)
                vendors_by_ip[source_ip] = vendor_cache[source_mac]

                if source_ip not in hostnames_by_ip:
                    hostnames_by_ip[source_ip] = (
                        reverse_dns_lookup(source_ip) if resolve_hostnames else "Not resolved"
                    )

                if filter_ip and not re.search(filter_ip, source_ip):
                    continue
                if filter_mac and not re.search(filter_mac, mac_by_ip.get(source_ip, ""), re.I):
                    continue
                if filter_vendor and filter_vendor.lower() not in vendors_by_ip.get(source_ip, "").lower():
                    continue
                if filter_hostname and filter_hostname.lower() not in hostnames_by_ip.get(source_ip, "").lower():
                    continue

                # Treat outgoing DNS questions as visits. This associates the
                # domain with the querying client, rather than the DNS server's
                # response packet.
                if DNS not in packet or DNSQR not in packet or int(packet[DNS].qr) != 0:
                    continue

                packet_time = datetime.fromtimestamp(float(packet.time))
                if not apply_time_filter(packet_time, time_filter):
                    continue

                raw_question = packet[DNSQR].qname
                if isinstance(raw_question, bytes):
                    dns_query = raw_question.decode("utf-8", errors="ignore").rstrip(".")
                else:
                    dns_query = str(raw_question).rstrip(".")
                if not dns_query:
                    continue

                try:
                    base_domain, _ = extract_base_domain(dns_query, TLD_TO_COUNTRY)
                except Exception:
                    continue

                if not base_domain or not is_valid_domain(base_domain):
                    continue
                if search_string and not re.search(search_string, base_domain, re.IGNORECASE):
                    continue
                if filter_url and not re.search(filter_url, dns_query, re.IGNORECASE):
                    continue

                base_domain = base_domain.rstrip(".").lower()
                tld = "." + base_domain.split(".")[-1]
                country = TLD_TO_COUNTRY.get(tld, "Unknown")
                if filter_country and filter_country.casefold() != str(country).casefold():
                    continue

                visited_domains_by_ip.setdefault(source_ip, set()).add(base_domain)
                visited_time_by_ip.setdefault(source_ip, {})
                query_counts_by_ip.setdefault(source_ip, {})
                visited_time_by_ip[source_ip].setdefault(base_domain, format_timestamp(packet.time))
                query_counts_by_ip[source_ip][base_domain] = (
                    query_counts_by_ip[source_ip].get(base_domain, 0) + 1
                )
                dns_query_count += 1

    except FileNotFoundError:
        st.error(f"PCAP file not found: {pcap_file}")
        result = empty_results()
    except Exception as exc:
        st.error(f"Could not read this capture: {exc}")
        result = empty_results()
    else:
        rows: list[list[Any]] = []
        for source_ip, domains in visited_domains_by_ip.items():
            source_mac = mac_by_ip.get(source_ip, "Unknown")
            vendor = vendors_by_ip.get(source_ip, "Unknown")
            hostname = hostnames_by_ip.get(source_ip, "Unknown")

            for domain in sorted(domains):
                tld = "." + domain.split(".")[-1]
                rows.append(
                    [
                        source_ip,
                        hostname,
                        vendor,
                        source_mac,
                        domain,
                        "Yes",
                        TLD_TO_COUNTRY.get(tld, "Unknown"),
                        visited_time_by_ip[source_ip].get(domain, ""),
                        query_counts_by_ip[source_ip].get(domain, 0),
                    ]
                )
        result = pd.DataFrame(
            rows,
            columns=[
                "Source IP",
                "Hostname",
                "Vendor",
                "MAC Address",
                "Visited Domain",
                "Visited",
                "Country",
                "Time Visited",
                "DNS Queries",
            ],
        )

    finally:
        try:
            scapy_runtime_logger.filters.remove(truncation_filter)
        except ValueError:
            pass

    result.attrs["capture_stats"] = {
        "packets_read": packet_count,
        "dns_queries_matched": dns_query_count,
        "truncated_records": truncation_filter.count,
    }
    return result


# -----------------------------------------------------------------------------
# Map rendering (OpenStreetMap only - no API key)
# -----------------------------------------------------------------------------
GEOJSON_URL = (
    "https://raw.githubusercontent.com/python-visualization/folium/"
    "master/examples/data/world-countries.json"
)


@st.cache_data(ttl=24 * 60 * 60, show_spinner=False)
def load_world_geojson() -> dict[str, Any]:
    local_candidates = [
        PROJECT_DIR / "assets" / "world-countries.json",
        PROJECT_DIR.parent / "assets" / "world-countries.json",
        Path.cwd() / "assets" / "world-countries.json",
    ]
    for candidate in local_candidates:
        if candidate.exists():
            import json

            with candidate.open("r", encoding="utf-8") as file_handle:
                return json.load(file_handle)

    response = requests.get(GEOJSON_URL, timeout=15)
    response.raise_for_status()
    return response.json()


def normalize_country_name(value: Any) -> str:
    name = str(value or "Unknown").strip()
    aliases = {
        "United States": "United States of America",
        "USA": "United States of America",
        "US": "United States of America",
        "UK": "United Kingdom",
        "Russia": "Russian Federation",
        "South Korea": "Republic of Korea",
        "North Korea": "Democratic People's Republic of Korea",
        "DR Congo": "Democratic Republic of the Congo",
        "Congo, Democratic Republic of the": "Democratic Republic of the Congo",
        "Congo": "Republic of the Congo",
        "Vatican City": "Vatican",
    }
    return aliases.get(name, name)


def visualize_countries_on_map(dataframe: pd.DataFrame) -> None:
    if dataframe.empty:
        st.info("There are no DNS observations to plot on the map yet.")
        return

    known_countries = dataframe[
        dataframe["Country"].notna()
        & ~dataframe["Country"].astype(str).str.casefold().isin(["unknown", "international"])
    ]
    if known_countries.empty:
        st.info("The TLD mapping did not identify mappable countries for these domains.")
        return

    try:
        geo_json = load_world_geojson()
    except Exception as exc:
        st.warning(
            "The country map could not load its world-boundary data. "
            f"The results table is still available. Details: {exc}"
        )
        return

    country_info: dict[str, list[str]] = {}
    for _, row in known_countries.iterrows():
        country_key = normalize_country_name(row["Country"]).casefold()
        record = (
            f"{html.escape(str(row['Source IP']))} &rarr; "
            f"{html.escape(str(row['Visited Domain']))} "
            f"({int(row.get('DNS Queries', 0))} queries)"
        )
        country_info.setdefault(country_key, []).append(record)

    for feature in geo_json.get("features", []):
        country_name = feature.get("properties", {}).get("name", "Unknown")
        records = country_info.get(normalize_country_name(country_name).casefold(), [])
        feature.setdefault("properties", {})["desc"] = "<br>".join(records[:80])
        if len(records) > 80:
            feature["properties"]["desc"] += f"<br>… and {len(records) - 80} more records"
        feature["properties"]["traffic_count"] = len(records)

    traffic_colors = ["#155e75", "#0e7490", "#0f9f9a", "#65a30d", "#f59e0b"]
    max_traffic = max(
        (feature["properties"].get("traffic_count", 0) for feature in geo_json["features"]),
        default=1,
    )

    map_view = folium.Map(
        location=[20, 0],
        zoom_start=2,
        min_zoom=1,
        max_zoom=18,
        tiles=None,
        control_scale=True,
        prefer_canvas=True,
        zoom_control=True,
    )

    # Explicit public OpenStreetMap tile URL avoids Folium's CartoDB provider,
    # which now prompts for a key. No API key or token is used by this layer.
    folium.TileLayer(
        tiles="https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png",
        attr="&copy; <a href='https://www.openstreetmap.org/copyright'>OpenStreetMap contributors</a>",
        name="OpenStreetMap",
        overlay=False,
        control=True,
        show=True,
        max_zoom=19,
    ).add_to(map_view)

    def style_function(feature: dict[str, Any]) -> dict[str, Any]:
        count = feature["properties"].get("traffic_count", 0)
        if count:
            denominator = max(max_traffic - 1, 1)
            color_index = min(
                len(traffic_colors) - 1,
                int(((count - 1) / denominator) * len(traffic_colors)),
            )
            return {
                "fillColor": traffic_colors[color_index],
                "color": "#b8e4ed",
                "weight": 0.9,
                "opacity": 0.9,
                "fillOpacity": 0.68,
                "lineJoin": "round",
            }
        return {
            "fillColor": "#1e293b",
            "color": "#64748b",
            "weight": 0.65,
            "opacity": 0.55,
            "fillOpacity": 0.24,
            "lineJoin": "round",
        }

    tooltip = folium.GeoJsonTooltip(
        fields=["name", "traffic_count"],
        aliases=["COUNTRY", "OBSERVED DOMAIN RECORDS"],
        labels=True,
        sticky=True,
        style=(
            "background: rgba(8,15,30,.96); color: #e2e8f0; "
            "border: 1px solid #38bdf8; border-radius: 8px; "
            "box-shadow: 0 8px 24px rgba(0,0,0,.35); "
            "font-family: Arial, sans-serif; font-size: 12px; padding: 9px 12px;"
        ),
        max_width=360,
    )
    popup = folium.GeoJsonPopup(
        fields=["desc"],
        aliases=["Observed client → domain"],
        labels=True,
        localize=False,
        style="max-height:260px; overflow-y:auto; font-size:12px; line-height:1.6;",
        max_width=480,
        max_height=300,
    )

    folium.GeoJson(
        geo_json,
        name="DNS activity by country",
        style_function=style_function,
        highlight_function=lambda _feature: {
            "color": "#f8fafc",
            "weight": 2.4,
            "opacity": 1,
            "fillOpacity": 0.88,
        },
        tooltip=tooltip,
        popup=popup,
        smooth_factor=0.15,
        zoom_on_click=False,
    ).add_to(map_view)

    legend_html = """
    <div style="position:fixed;bottom:28px;left:18px;z-index:9999;width:220px;
      padding:13px 15px;background:rgba(8,15,30,.95);border:1px solid rgba(148,163,184,.35);
      border-radius:12px;box-shadow:0 8px 24px rgba(0,0,0,.30);color:#e2e8f0;
      font-family:Arial,sans-serif;font-size:11px;">
      <div style="font-weight:700;letter-spacing:.10em;margin-bottom:9px;">DNS ACTIVITY</div>
      <div style="height:8px;border-radius:6px;background:linear-gradient(90deg,#155e75,#0e7490,#0f9f9a,#65a30d,#f59e0b);"></div>
      <div style="display:flex;justify-content:space-between;margin-top:5px;color:#cbd5e1;">
        <span>Lower</span><span>Higher</span>
      </div>
      <div style="display:flex;align-items:center;gap:7px;margin-top:9px;color:#cbd5e1;">
        <span style="width:10px;height:10px;display:inline-block;border-radius:2px;background:#1e293b;border:1px solid #64748b;"></span>
        No observed domains
      </div>
      <div style="margin-top:7px;color:#94a3b8;font-size:10px;">
        Hover for counts. Click a country for client and domain details.
      </div>
    </div>
    """
    map_view.get_root().html.add_child(folium.Element(legend_html))

    Fullscreen(
        position="topleft",
        title="Expand map",
        title_cancel="Exit full screen",
        force_separate_button=True,
    ).add_to(map_view)
    MousePosition(
        position="bottomright",
        separator=" | ",
        prefix="LAT / LON",
        num_digits=5,
    ).add_to(map_view)
    folium.LayerControl(position="topright", collapsed=True).add_to(map_view)
    st_folium(map_view, width=1200, height=660)


# -----------------------------------------------------------------------------
# Dashboard UI
# -----------------------------------------------------------------------------
def render_hero() -> None:
    st.markdown(
        """
        <section class="sc-hero">
          <div class="sc-kicker">STEALTHCHOPPER / NETWORK FORENSICS</div>
          <h1 class="sc-title">PCAP Intelligence Console</h1>
          <div class="sc-subtitle">
            Inspect DNS activity, map destination domains, and pivot across client
            IPs, MAC vendors, hostnames, and countries from a single capture workspace.
          </div>
          <div class="sc-pills">
            <span class="sc-pill">NO API KEYS</span>
            <span class="sc-pill">PCAP / PCAPNG</span>
            <span class="sc-pill">DNS VISIBILITY</span>
            <span class="sc-pill">LOCAL OUI LOOKUPS</span>
          </div>
        </section>
        """,
        unsafe_allow_html=True,
    )


def metric_card(column: Any, label: str, value: str, note: str) -> None:
    with column:
        st.markdown(
            f"""
            <div class="sc-panel">
              <div class="sc-panel-label">{html.escape(label)}</div>
              <div class="sc-panel-value">{html.escape(value)}</div>
              <div class="sc-panel-note">{html.escape(note)}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )


def filter_dataframe(dataframe: pd.DataFrame) -> pd.DataFrame:
    filtered = dataframe.copy()

    st.sidebar.markdown("---")
    st.sidebar.markdown("### <span class='sc-mono'>02 / FILTER TRAFFIC</span>", unsafe_allow_html=True)

    search = st.sidebar.text_input(
        "Quick search",
        placeholder="Domain, IP, hostname, MAC…",
        help="Searches across the visible traffic fields.",
    ).strip()

    filter_columns = [
        ("Source IP", "Client IP"),
        ("Visited Domain", "Domain"),
        ("Vendor", "MAC vendor"),
        ("Country", "Country"),
    ]
    selections: dict[str, str] = {}
    for column, label in filter_columns:
        options = sorted(
            {str(value) for value in filtered[column].dropna().unique() if str(value)},
            key=str.casefold,
        )
        selected = st.sidebar.selectbox(label, ["All"] + options, key=f"filter_{column}")
        selections[column] = selected
        if selected != "All":
            filtered = filtered[filtered[column].astype(str) == selected]

    if search:
        search_columns = [
            "Source IP", "Hostname", "Vendor", "MAC Address", "Visited Domain", "Country"
        ]
        row_mask = pd.Series(False, index=filtered.index)
        for column in search_columns:
            row_mask |= filtered[column].astype(str).str.contains(
                search, case=False, regex=False, na=False
            )
        filtered = filtered[row_mask]

    st.sidebar.caption(f"{len(filtered):,} matching domain records")
    return filtered


def main() -> None:
    render_hero()

    st.sidebar.markdown("## 🛰️ Control center")
    st.sidebar.caption("01 / CAPTURE SOURCE")
    uploaded_file = st.sidebar.file_uploader(
        "Choose a capture",
        type=["pcap", "pcapng", "cap"],
        help="Upload a PCAP or PCAPNG file. No API key is required.",
    )
    resolve_hostnames = st.sidebar.toggle(
        "Resolve hostnames",
        value=False,
        help="Performs reverse DNS lookups via your configured system resolver. Can slow large captures.",
    )

    pcap_source: Any = None
    capture_name = ""
    if uploaded_file is not None:
        pcap_source = uploaded_file
        capture_name = uploaded_file.name
        st.sidebar.success(f"Loaded: {capture_name}")
    else:
        candidates = []
        for pattern in ("*.pcap", "*.pcapng", "*.cap"):
            candidates.extend(Path.cwd().glob(pattern))
        if candidates:
            latest = max(candidates, key=lambda path: path.stat().st_mtime)
            pcap_source = str(latest)
            capture_name = latest.name
            st.sidebar.info(f"Using latest local capture: {capture_name}")
        else:
            st.sidebar.info("Upload a capture to begin analysis.")

    st.sidebar.markdown("---")
    st.sidebar.markdown("### <span class='sc-mono'>ANALYSIS PIPELINE</span>", unsafe_allow_html=True)
    st.sidebar.markdown(
        "<div class='sc-section-caption'>Capture → DNS parsing → domain validation → traffic pivots</div>",
        unsafe_allow_html=True,
    )

    if TLD_LOAD_ERROR:
        st.warning(
            f"The TLD/country mapping could not be loaded from `{TLD_FILE_PATH}`. "
            "Domain extraction may be limited. "
            f"Details: {TLD_LOAD_ERROR}"
        )

    if MAC_LOOKUP is None:
        st.warning(
            "The `mac-vendor-lookup` package is not installed. Vendor values will be shown as Unknown. "
            "Install it with `pip install mac-vendor-lookup`."
        )

    if pcap_source is None:
        st.markdown(
            """
            <div class="sc-empty">
              <div class="sc-empty-icon">📡</div>
              <h3 style="color:#e5f1fc;margin:0 0 8px 0;">Waiting for a capture</h3>
              <div>Upload a <span class="sc-mono">.pcap</span> or <span class="sc-mono">.pcapng</span> file
              from the control center to start inspecting DNS activity.</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        return

    with st.spinner("Reading capture and extracting DNS observations…"):
        results = process_pcap(pcap_source, resolve_hostnames=resolve_hostnames)

    capture_stats = results.attrs.get("capture_stats", {})
    packet_count = int(capture_stats.get("packets_read", 0))
    dns_observations = int(capture_stats.get("dns_queries_matched", 0))
    truncated_records = int(capture_stats.get("truncated_records", 0))

    st.markdown(
        f"<div class='sc-section-title'>Capture overview</div>"
        f"<div class='sc-section-caption'><span class='sc-mono'>{html.escape(capture_name)}</span> · analysis complete</div>",
        unsafe_allow_html=True,
    )

    if truncated_records:
        st.warning(
            f"Scapy detected {truncated_records:,} truncated PCAP record warning(s). "
            "The capture appears to end before all bytes declared for one or more records were available. "
            "Readable packets were still analysed, but missing bytes cannot be reconstructed. "
            "Try exporting or capturing the traffic again."
        )

    unique_ips = results["Source IP"].nunique() if not results.empty else 0
    unique_domains = results["Visited Domain"].nunique() if not results.empty else 0
    country_count = (
        results.loc[~results["Country"].astype(str).str.casefold().isin(["unknown", "international"]), "Country"].nunique()
        if not results.empty else 0
    )

    metric_columns = st.columns(5)
    metric_card(metric_columns[0], "Packets read", f"{packet_count:,}", "Readable packet records")
    metric_card(metric_columns[1], "DNS queries", f"{dns_observations:,}", "Matching DNS questions")
    metric_card(metric_columns[2], "Source IPs", f"{unique_ips:,}", "Distinct querying clients")
    metric_card(metric_columns[3], "Unique domains", f"{unique_domains:,}", "Validated base domains")
    metric_card(metric_columns[4], "Countries", f"{country_count:,}", "Mapped destination TLDs")

    if results.empty:
        st.info(
            "The capture was read, but no matching DNS query records were found. "
            "Check that the file contains DNS traffic and that `assets/tld.txt` is available."
        )
        return

    filtered_results = filter_dataframe(results)
    st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)

    overview_tab, map_tab, records_tab = st.tabs(
        ["◈  Overview", "◎  Geographic view", "▤  Records"]
    )

    with overview_tab:
        left, right = st.columns([1.15, 1])
        with left:
            st.markdown("<div class='sc-section-title'>Most queried domains</div>", unsafe_allow_html=True)
            st.markdown("<div class='sc-section-caption'>Ranked by DNS query observations</div>", unsafe_allow_html=True)
            if filtered_results.empty:
                st.info("No records match the current filters.")
            else:
                domain_counts = (
                    filtered_results.groupby("Visited Domain", as_index=False)["DNS Queries"]
                    .sum()
                    .sort_values("DNS Queries", ascending=False)
                    .head(10)
                    .set_index("Visited Domain")
                )
                st.bar_chart(domain_counts, height=310)

        with right:
            st.markdown("<div class='sc-section-title'>Source activity</div>", unsafe_allow_html=True)
            st.markdown("<div class='sc-section-caption'>Clients generating the most DNS observations</div>", unsafe_allow_html=True)
            if filtered_results.empty:
                st.info("No source activity to display.")
            else:
                source_counts = (
                    filtered_results.groupby("Source IP", as_index=False)["DNS Queries"]
                    .sum()
                    .sort_values("DNS Queries", ascending=False)
                    .head(10)
                    .set_index("Source IP")
                )
                st.bar_chart(source_counts, height=310)

        st.markdown("<div class='sc-section-title'>Country distribution</div>", unsafe_allow_html=True)
        if not filtered_results.empty:
            country_counts = (
                filtered_results.groupby("Country", as_index=False)["DNS Queries"]
                .sum()
                .sort_values("DNS Queries", ascending=False)
                .head(12)
                .set_index("Country")
            )
            st.bar_chart(country_counts, height=260)

    with map_tab:
        st.markdown("<div class='sc-section-title'>Destination footprint</div>", unsafe_allow_html=True)
        st.markdown(
            "<div class='sc-section-caption'>Country shading represents observed domain records in the current filtered view.</div>",
            unsafe_allow_html=True,
        )
        visualize_countries_on_map(filtered_results)

    with records_tab:
        st.markdown("<div class='sc-section-title'>DNS activity records</div>", unsafe_allow_html=True)
        st.markdown(
            "<div class='sc-section-caption'>Filtered client-to-domain observations, including the first observed timestamp.</div>",
            unsafe_allow_html=True,
        )
        st.dataframe(
            filtered_results.sort_values(
                ["DNS Queries", "Time Visited"], ascending=[False, True]
            ),
            use_container_width=True,
            hide_index=True,
            height=520,
            column_config={
                "Source IP": st.column_config.TextColumn("Source IP", width="medium"),
                "Hostname": st.column_config.TextColumn("Hostname", width="medium"),
                "Vendor": st.column_config.TextColumn("Vendor", width="medium"),
                "MAC Address": st.column_config.TextColumn("MAC Address", width="medium"),
                "Visited Domain": st.column_config.TextColumn("Visited Domain", width="large"),
                "DNS Queries": st.column_config.NumberColumn("DNS Queries", format="%d"),
                "Time Visited": st.column_config.TextColumn("First Seen", width="medium"),
            },
        )
        csv_bytes = filtered_results.to_csv(index=False).encode("utf-8")
        st.download_button(
            "⬇  Export filtered records (CSV)",
            data=csv_bytes,
            file_name="stealthchopper_pcap_results.csv",
            mime="text/csv",
            use_container_width=False,
        )

    st.markdown(
        """
        <div style="margin-top:28px;padding-top:13px;border-top:1px solid rgba(148,183,215,.12);
          color:#6f879d;font-size:10px;font-family:DM Mono,monospace;letter-spacing:.08em;">
          STEALTHCHOPPER · PCAP INTELLIGENCE · NO API KEYS REQUIRED
        </div>
        """,
        unsafe_allow_html=True,
    )


if __name__ == "__main__":
    main()
