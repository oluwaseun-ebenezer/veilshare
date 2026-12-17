#!/usr/bin/env python3
"""Minimal map + time-bucket view over the Pattern Hub's already-generalized
data (docs/dataset-schema.md section 2).

Reads only from the Hub's public HTTP API (`GET /generalized-sightings`,
`GET /patterns`) - the same data any registered node or reviewer can see,
never a node's raw database. This is a demo aid, not a core deliverable;
see docs/dataset-schema.md and app/hub/patterns.py for what it renders.

Usage:
    streamlit run scripts/visualize.py
    HUB_URL=http://localhost:8000 streamlit run scripts/visualize.py
"""
from __future__ import annotations

import os

import folium
import httpx
import streamlit as st
from streamlit_folium import st_folium

DEFAULT_HUB_URL = os.environ.get("HUB_URL", "http://localhost:8000")

ORG_COLORS = {
    # Stable per-org color so the same org always renders the same way
    # across markers; falls back to gray for any org not listed here.
}
FALLBACK_COLORS = ["#1f77b4", "#ff7f0e", "#2ca02c", "#d62728", "#9467bd"]


def org_color(org_id: str) -> str:
    if org_id not in ORG_COLORS:
        ORG_COLORS[org_id] = FALLBACK_COLORS[len(ORG_COLORS) % len(FALLBACK_COLORS)]
    return ORG_COLORS[org_id]


def parse_grid_cell(grid_cell: str) -> tuple[float, float]:
    lat_str, lon_str = grid_cell.split(",")
    return float(lat_str), float(lon_str)


@st.cache_data(ttl=10)
def fetch(hub_url: str) -> tuple[list[dict], list[dict]]:
    with httpx.Client(timeout=10.0) as client:
        sightings = client.get(f"{hub_url}/generalized-sightings", params={"limit": 100_000}).json()
        patterns = client.get(f"{hub_url}/patterns").json()["patterns"]
    return sightings, patterns


def main() -> None:
    st.set_page_config(page_title="Veilshare Pattern Hub", layout="wide")
    st.title("Veilshare: cross-org drone-activity patterns")
    st.caption(
        "Generalized, signed views only - grid cell + time bucket + count. "
        "No raw GPS, exact timestamp, or reporter identity ever reaches "
        "the Hub or this view (docs/dataset-schema.md)."
    )

    hub_url = st.sidebar.text_input("Pattern Hub URL", DEFAULT_HUB_URL)
    flagged_only = st.sidebar.checkbox("Flagged patterns only (multi-org or recurring)", value=False)

    try:
        sightings, patterns = fetch(hub_url)
    except httpx.HTTPError as exc:
        st.error(f"Could not reach the Pattern Hub at {hub_url}: {exc}")
        st.stop()

    if not sightings:
        st.info("No generalized sightings on the Hub yet - run scripts/seed_via_api.py and share some sightings.")
        st.stop()

    time_buckets = sorted({row["time_bucket"] for row in sightings})
    selected_bucket = st.sidebar.select_slider(
        "Time bucket", options=["(all)"] + time_buckets, value="(all)"
    )

    if flagged_only:
        patterns = [p for p in patterns if p["flagged"]]
    if selected_bucket != "(all)":
        sightings = [row for row in sightings if row["time_bucket"] == selected_bucket]
        patterns = [p for p in patterns if p["time_bucket"] == selected_bucket]

    lats = [parse_grid_cell(row["grid_cell"])[0] for row in sightings]
    lons = [parse_grid_cell(row["grid_cell"])[1] for row in sightings]
    center = [sum(lats) / len(lats), sum(lons) / len(lons)]

    flagged_cells = {(p["grid_cell"], p["time_bucket"]) for p in patterns if p["flagged"]}

    fmap = folium.Map(location=center, zoom_start=10)
    for row in sightings:
        lat, lon = parse_grid_cell(row["grid_cell"])
        is_flagged = (row["grid_cell"], row["time_bucket"]) in flagged_cells
        folium.CircleMarker(
            location=[lat, lon],
            radius=6 + 2 * row["count"],
            color="red" if is_flagged else org_color(row["origin_org_id"]),
            fill=True,
            fill_opacity=0.6 if is_flagged else 0.4,
            popup=folium.Popup(
                f"<b>{row['origin_org_id']}</b><br>"
                f"grid cell: {row['grid_cell']}<br>"
                f"time bucket: {row['time_bucket']}<br>"
                f"drone type: {row['drone_type']}<br>"
                f"count: {row['count']}<br>"
                f"level: {row['generalization_level']}"
                + ("<br><b>flagged pattern</b>" if is_flagged else ""),
                max_width=250,
            ),
        ).add_to(fmap)

    col_map, col_side = st.columns([3, 2])
    with col_map:
        st.subheader("Generalized sightings")
        st.caption("Red = flagged pattern (multi-org bucket, or a grid cell recurring over time).")
        st_folium(fmap, width=None, height=520)

    with col_side:
        st.subheader(f"Flagged patterns ({len([p for p in patterns if p['flagged']])})")
        for p in sorted(patterns, key=lambda p: not p["flagged"]):
            if not p["flagged"]:
                continue
            st.markdown(
                f"**{p['grid_cell']}** @ `{p['time_bucket']}` - "
                f"orgs: {', '.join(p['distinct_orgs'])}, "
                f"reasons: {', '.join(p['flag_reasons'])}, "
                f"total count: {p['total_count']}"
            )

    st.subheader("All generalized records")
    st.dataframe(sightings, width="stretch")


if __name__ == "__main__":
    main()
