#!/usr/bin/env python3
"""Minimal map + filter view over the Pattern Hub's already-generalized
data. This is a demo aid, not a core deliverable; see
docs/dataset-schema.md and app/hub/patterns.py for what it renders.

Reads only from the Hub's public HTTP API (`GET /generalized-sightings`,
`GET /patterns`) - the same data any registered node or reviewer can see,
never a node's raw database.

Usage:
    streamlit run scripts/visualize.py
    HUB_URL=http://localhost:8000 streamlit run scripts/visualize.py
"""
from __future__ import annotations

import os
import time

import folium
import httpx
import streamlit as st
from folium.plugins import AntPath
from streamlit_folium import st_folium

DEFAULT_HUB_URL = os.environ.get("HUB_URL", "http://localhost:8000")

# Colorblind-safe (Okabe-Ito), and deliberately split by role: org identity
# stays calm/neutral, amber/red are reserved for flagged/high-confidence
# patterns so the two kinds of meaning are never visually confused.
ORG_PALETTE = ["#0072B2", "#009E73", "#56B4E9", "#CC79A7", "#999999"]
WEAK_SIGNAL_COLOR = "#E69F00"  # flagged, but a single/coincidental-prone signal
STRONG_SIGNAL_COLOR = "#D55E00"  # cross_org_recurring: the trustworthy signal

# Internal codes translated for the viewer; raw codes stay visible in the
# data table at the bottom, for technical reviewers who want them.
GENERALIZATION_LEVEL_LABELS = {
    "grid_15min": "Fine-grained (15-min buckets)",
    "grid_1h": "Standard (1-hour buckets)",
    "aggregate_count_only": "Counts only (coarsest)",
}
FLAG_REASON_LABELS = {
    "multi_org": "Multiple orgs, same place & time",
    "recurring_time_bucket": "Same site, recurring over time",
    "cross_org_temporal": "Possible cross-org match",
    "cross_org_recurring": "Confirmed cross-org pattern",
}


def level_label(code: str) -> str:
    return GENERALIZATION_LEVEL_LABELS.get(code, code)


def reason_labels(codes: list[str]) -> str:
    return ", ".join(FLAG_REASON_LABELS.get(c, c) for c in codes)


def org_color(org_id: str, all_orgs: list[str]) -> str:
    """Deterministic per-org color, stable across reruns and filter
    changes: based on `org_id`'s position in the full, sorted org list
    seen in the data, not fetch or insertion order."""
    if org_id not in all_orgs:
        return "#999999"
    return ORG_PALETTE[all_orgs.index(org_id) % len(ORG_PALETTE)]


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
    st.caption("Generalized, signed views only - grid cell + time bucket + count, never raw data.")
    with st.expander("What this shows"):
        st.write(
            "Every marker is a generalized view a node's own policy already "
            "approved for sharing: grid cell, time bucket, drone type, and "
            "count, never exact GPS, exact timestamp, or reporter identity. "
            "Origin org id is still visible, deliberately - it's needed for "
            "signature verification and cross-org correlation, and is not "
            "the same as reporter identity. See T1 in docs/threat-model.md "
            "for what that can still reveal."
        )

    with st.sidebar.expander("Advanced"):
        hub_url = st.text_input("Pattern Hub URL", DEFAULT_HUB_URL)

    try:
        sightings, patterns = fetch(hub_url)
    except httpx.HTTPError as exc:
        st.error(f"Could not reach the Pattern Hub at {hub_url}: {exc}")
        st.stop()

    if not sightings:
        st.info("No generalized sightings on the Hub yet - run scripts/seed_via_api.py and share some sightings.")
        st.stop()

    all_orgs = sorted({row["origin_org_id"] for row in sightings})
    all_drone_types = sorted({row["drone_type"] for row in sightings})
    time_buckets = sorted({row["time_bucket"] for row in sightings})

    selected_orgs = st.sidebar.multiselect("Org", all_orgs, default=all_orgs)
    selected_drone_types = st.sidebar.multiselect("Drone type", all_drone_types, default=all_drone_types)
    high_confidence_only = st.sidebar.checkbox(
        "High-confidence cross-org patterns only",
        value=False,
        help="Only cross_org_recurring: the same pair of sites recurring across "
        "2+ occurrences, not a single possibly-coincidental match.",
    )
    range_start, selected_range_end = st.sidebar.select_slider(
        "Time range", options=time_buckets, value=(time_buckets[0], time_buckets[-1])
    )
    selected_end_idx = time_buckets.index(selected_range_end)

    # Replay: a separate, additive control that auto-steps the *end* of the
    # chosen window forward one bucket at a time, revealing sightings
    # progressively within it - the range slider above still does the
    # manual windowing on its own, this never touches its state directly.
    if "reveal_idx" not in st.session_state:
        st.session_state.reveal_idx = selected_end_idx
    if "playing" not in st.session_state:
        st.session_state.playing = False

    play_col, reset_col = st.sidebar.columns(2)
    if play_col.button("Pause" if st.session_state.playing else "Play replay", width="stretch"):
        st.session_state.playing = not st.session_state.playing
        if st.session_state.playing:
            st.session_state.reveal_idx = time_buckets.index(range_start)
    if reset_col.button("Reset replay", width="stretch"):
        st.session_state.playing = False
        st.session_state.reveal_idx = selected_end_idx

    if st.session_state.playing:
        range_end = time_buckets[min(st.session_state.reveal_idx, selected_end_idx)]
    else:
        range_end = selected_range_end

    sightings = [
        row
        for row in sightings
        if row["origin_org_id"] in selected_orgs
        and row["drone_type"] in selected_drone_types
        and range_start <= row["time_bucket"] <= range_end
    ]
    patterns = [
        p
        for p in patterns
        if any(org in selected_orgs for org in p["distinct_orgs"])
        and any(dt in selected_drone_types for dt in p["drone_types"])
        and range_start <= p["time_bucket"] <= range_end
    ]
    if high_confidence_only:
        patterns = [p for p in patterns if "cross_org_recurring" in p["flag_reasons"]]

    if not sightings:
        st.warning("No generalized sightings match the current filters.")
        st.stop()

    high_confidence_cells = {
        (p["grid_cell"], p["time_bucket"]) for p in patterns if "cross_org_recurring" in p["flag_reasons"]
    }
    flagged_cells = {(p["grid_cell"], p["time_bucket"]) for p in patterns if p["flagged"]}

    lats = [parse_grid_cell(row["grid_cell"])[0] for row in sightings]
    lons = [parse_grid_cell(row["grid_cell"])[1] for row in sightings]
    center = [sum(lats) / len(lats), sum(lons) / len(lons)]

    fmap = folium.Map(location=center, zoom_start=10)
    for row in sightings:
        lat, lon = parse_grid_cell(row["grid_cell"])
        key = (row["grid_cell"], row["time_bucket"])
        if key in high_confidence_cells:
            color, fill_opacity, label = STRONG_SIGNAL_COLOR, 0.85, "<br><b>high-confidence cross-org pattern</b>"
        elif key in flagged_cells:
            color, fill_opacity, label = WEAK_SIGNAL_COLOR, 0.55, "<br><i>flagged (weaker signal)</i>"
        else:
            color, fill_opacity, label = org_color(row["origin_org_id"], all_orgs), 0.35, ""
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
                f"level: {level_label(row['generalization_level'])}" + label,
                max_width=250,
            ),
        ).add_to(fmap)

    # Animated "same drone, site A -> site B" journeys: one AntPath per
    # correlated grid-cell pair, de-duplicated since correlated_with is
    # symmetric (each side lists the other). Only drawn for the two
    # correlation signals that actually mean "likely the same object
    # moving between sites" (app/hub/patterns.py), not multi_org/
    # recurring_time_bucket, which are same-cell signals with nowhere to
    # draw a path to.
    drawn_pairs = set()
    for p in patterns:
        reasons = p["flag_reasons"]
        if "cross_org_temporal" not in reasons and "cross_org_recurring" not in reasons:
            continue
        strong = "cross_org_recurring" in reasons
        for c in p["correlated_with"]:
            pair_key = frozenset({(p["grid_cell"], p["time_bucket"]), (c["grid_cell"], c["time_bucket"])})
            if pair_key in drawn_pairs:
                continue
            drawn_pairs.add(pair_key)
            AntPath(
                locations=[parse_grid_cell(p["grid_cell"]), parse_grid_cell(c["grid_cell"])],
                color=STRONG_SIGNAL_COLOR if strong else WEAK_SIGNAL_COLOR,
                weight=4 if strong else 2,
                delay=700,
                dash_array=[10, 20],
            ).add_to(fmap)

    col_map, col_side = st.columns([3, 2])
    with col_map:
        st.subheader("Generalized sightings")
        st.caption("Dark red = confirmed cross-org pattern. Amber = flagged, weaker signal. Org color = unflagged.")
        st_folium(fmap, width=None, height=520)

    with col_side:
        high_conf = [p for p in patterns if "cross_org_recurring" in p["flag_reasons"]]
        other_flagged = [p for p in patterns if p["flagged"] and p not in high_conf]

        tab_high, tab_other = st.tabs(
            [f"High-confidence ({len(high_conf)})", f"Other flagged ({len(other_flagged)})"]
        )
        with tab_high, st.container(height=400):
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
        with tab_other, st.container(height=400):
            for p in sorted(other_flagged, key=lambda p: (p["grid_cell"], p["time_bucket"])):
                st.markdown(
                    f"{p['grid_cell']} @ `{p['time_bucket']}` - "
                    f"orgs: {', '.join(p['distinct_orgs'])}, "
                    f"reasons: {reason_labels(p['flag_reasons'])}, "
                    f"total count: {p['total_count']}"
                )

    with st.expander("Audit & signature trail"):
        st.caption(
            "Every record is Ed25519-signed and sequence-numbered by its origin "
            "org; each org's local audit-log chain head is anchored here too, so "
            "neither can be rewritten undetected after the fact."
        )
        example = sightings[0]
        st.json(
            {
                k: example[k]
                for k in (
                    "origin_org_id",
                    "grid_cell",
                    "time_bucket",
                    "drone_type",
                    "count",
                    "generalization_level",
                    "sequence_number",
                    "signature",
                )
            }
        )
        for org in all_orgs:
            try:
                anchors = httpx.get(f"{hub_url}/audit/anchors/{org}", timeout=5.0).json()["anchors"]
            except httpx.HTTPError:
                anchors = []
            if anchors:
                latest = anchors[-1]
                st.caption(f"{org}: chain head `{latest['chain_head'][:16]}…` anchored {latest['anchored_at']}")

    st.subheader("All generalized records")
    st.dataframe(sightings, width="stretch")

    # Auto-advance the replay (see the "Play replay" button above): render
    # the current frame first, then pause briefly and step the window's
    # end forward by one bucket, so the map visibly reveals sightings
    # bucket by bucket instead of jumping straight to the end state.
    if st.session_state.playing:
        if st.session_state.reveal_idx < selected_end_idx:
            time.sleep(0.6)
            st.session_state.reveal_idx += 1
            st.rerun()
        else:
            st.session_state.playing = False


if __name__ == "__main__":
    main()
