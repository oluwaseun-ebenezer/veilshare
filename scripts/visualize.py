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
    flagged_only = st.sidebar.checkbox("Flagged patterns only", value=False)
    high_confidence_only = st.sidebar.checkbox(
        "High-confidence cross-org patterns only (cross_org_recurring)", value=False
    )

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
    if high_confidence_only:
        patterns = [p for p in patterns if "cross_org_recurring" in p["flag_reasons"]]
    if selected_bucket != "(all)":
        sightings = [row for row in sightings if row["time_bucket"] == selected_bucket]
        patterns = [p for p in patterns if p["time_bucket"] == selected_bucket]

    lats = [parse_grid_cell(row["grid_cell"])[0] for row in sightings]
    lons = [parse_grid_cell(row["grid_cell"])[1] for row in sightings]
    center = [sum(lats) / len(lats), sum(lons) / len(lons)]

    # Two tiers, not one: cross_org_recurring (app/hub/patterns.py) is the
    # same site pair co-occurring repeatedly - the signal actually worth
    # trusting as a real pattern. multi_org / recurring_time_bucket /
    # a lone cross_org_temporal match are weaker, more easily coincidental
    # signals at this synthetic demo's scale (see patterns.py's docstring)
    # - shown, but not conflated with the stronger one.
    high_confidence_cells = {
        (p["grid_cell"], p["time_bucket"])
        for p in patterns
        if "cross_org_recurring" in p["flag_reasons"]
    }
    flagged_cells = {(p["grid_cell"], p["time_bucket"]) for p in patterns if p["flagged"]}

    fmap = folium.Map(location=center, zoom_start=10)
    for row in sightings:
        lat, lon = parse_grid_cell(row["grid_cell"])
        key = (row["grid_cell"], row["time_bucket"])
        if key in high_confidence_cells:
            color, fill_opacity, label = "darkred", 0.85, "<br><b>high-confidence cross-org pattern</b>"
        elif key in flagged_cells:
            color, fill_opacity, label = "orange", 0.55, "<br><i>flagged (weaker signal)</i>"
        else:
            color, fill_opacity, label = org_color(row["origin_org_id"]), 0.35, ""
        folium.CircleMarker(
            location=[lat, lon],
            radius=6 + 2 * row["count"],
            color=color,
            fill=True,
            fill_opacity=fill_opacity,
            popup=folium.Popup(
                f"<b>{row['origin_org_id']}</b><br>"
                f"grid cell: {row['grid_cell']}<br>"
                f"time bucket: {row['time_bucket']}<br>"
                f"drone type: {row['drone_type']}<br>"
                f"count: {row['count']}<br>"
                f"level: {row['generalization_level']}" + label,
                max_width=250,
            ),
        ).add_to(fmap)

    col_map, col_side = st.columns([3, 2])
    with col_map:
        st.subheader("Generalized sightings")
        st.caption(
            "Dark red = high-confidence cross-org pattern (cross_org_recurring). "
            "Orange = flagged but weaker (multi_org / recurring_time_bucket / a "
            "single cross_org_temporal match). Org color = unflagged."
        )
        st_folium(fmap, width=None, height=520)

    with col_side:
        high_conf = [p for p in patterns if "cross_org_recurring" in p["flag_reasons"]]
        other_flagged = [p for p in patterns if p["flagged"] and p not in high_conf]

        st.subheader(f"High-confidence cross-org patterns ({len(high_conf)})")
        for p in sorted(high_conf, key=lambda p: (p["grid_cell"], p["time_bucket"])):
            partners = ", ".join(
                f"{c['grid_cell']} ({', '.join(c['orgs'])}) @ {c['time_bucket']}"
                for c in p["correlated_with"]
            )
            st.markdown(
                f"**{p['grid_cell']}** @ `{p['time_bucket']}` - "
                f"orgs: {', '.join(p['distinct_orgs'])}, drone type(s): {', '.join(p['drone_types'])}\n"
                f"  correlated with: {partners}"
            )

        st.subheader(f"Other flagged patterns ({len(other_flagged)})")
        for p in sorted(other_flagged, key=lambda p: (p["grid_cell"], p["time_bucket"])):
            st.markdown(
                f"{p['grid_cell']} @ `{p['time_bucket']}` - "
                f"orgs: {', '.join(p['distinct_orgs'])}, "
                f"reasons: {', '.join(p['flag_reasons'])}, "
                f"total count: {p['total_count']}"
            )

    st.subheader("All generalized records")
    st.dataframe(sightings, width="stretch")


if __name__ == "__main__":
    main()
