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
from datetime import datetime

import folium
import httpx
import streamlit as st
from folium.plugins import Fullscreen
from streamlit_folium import st_folium

DEFAULT_HUB_URL = os.environ.get("HUB_URL", "http://localhost:8000")

# Shared height for the map and the two side panels, so the panels fill
# the same vertical space as the map instead of looking cramped next to it.
MAP_HEIGHT = 560

# ---------------------------------------------------------------------------
# Color palette. Every color used in the app is defined once, here, grouped
# by what it means, so nothing drifts out of sync with a hardcoded hex
# elsewhere in the file.
#
#   brand  - Veilshare's identity: the title and UI theme (.streamlit/
#            config.toml's primaryColor is this same blue, kept in sync by
#            hand since a Python constant can't reach into a .toml file).
#   org    - Colorblind-safe (Okabe-Ito), identifies *which org* reported a
#            sighting. Never reused for signal strength.
#   signal - Reserved for flagged/high-confidence patterns. Never reused for
#            org identity, so the two kinds of meaning are never confused.
#   text   - Secondary/caption text. Near-black rather than gray, for
#            legibility; Streamlit's default caption gray was too faint.
# ---------------------------------------------------------------------------
BRAND_BLUE = "#0072B2"
BRAND_BLUE_TINT = "#E8F2FA"  # light tint of BRAND_BLUE, used as a highlight background

UNKNOWN_ORG_COLOR = "#999999"  # org id not in the known/sorted list
ORG_PALETTE = [BRAND_BLUE, "#009E73", "#56B4E9", "#CC79A7", UNKNOWN_ORG_COLOR]

WEAK_SIGNAL_COLOR = "#E69F00"  # flagged, but a single/coincidental-prone signal
# cross_org_recurring, the trustworthy signal. A shade off pure #FF0000 so it
# stays visually distinct from WEAK_SIGNAL_COLOR for colorblind viewers.
STRONG_SIGNAL_COLOR = "#E00000"

TEXT_COLOR = "#111111"  # near-black, for legibility

# Three deliberately distinct tiers per marker, not just color. Border
# color/opacity never changes (always fully opaque); only its thickness and
# how solid the fill is move together, so "light vs. solid" always reads as
# "confidence", never as a different meaning:
#   - unflagged: thin border, mostly-empty fill -> org identity only, no claim
#   - flagged:   medium border, half-solid fill -> weaker, single-signal flag
#   - confirmed: thick border, fully solid fill -> confirmed cross-org pattern
MARKER_TIERS = {
    "confirmed": {"fill_opacity": 1.0, "weight": 3, "radius": 7, "color": STRONG_SIGNAL_COLOR},
    "flagged": {"fill_opacity": 0.55, "weight": 2, "radius": 6, "color": WEAK_SIGNAL_COLOR},
    "unflagged": {"fill_opacity": 0.15, "weight": 1, "radius": 5, "color": None},
}
MARKER_LABELS = {
    "confirmed": "<br><b>high-confidence cross-org pattern</b>",
    "flagged": "<br><i>flagged (weaker signal)</i>",
    "unflagged": "",
}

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

# Friendly names for the demo orgs, standing in for the kind of real customer
# this solution targets (an airport operator, a grid operator) - shown
# everywhere an org appears in the UI. The raw org_id is kept alongside it
# (it's what signatures/certs/JWTs are actually issued to, and what the demo
# script's curl commands reference), except in the full records table at the
# bottom, which stays raw-only for technical reviewers.
ORG_LABELS = {
    "org-a": "Stockholm Airport Authority",
    "org-b": "Stockholm Grid Operator",
}


def legend_dot(color: str, filled: bool = True, size: int = 16) -> str:
    """A circle swatch, same shape language as the map markers (just
    bigger, for legibility), so the legend shows what you're looking for
    instead of just naming a color."""
    fill = f"background:{color};" if filled else f"border:3px solid {color};"
    return (
        f'<span style="display:inline-block; width:{size}px; height:{size}px; '
        f'border-radius:50%; flex-shrink:0; {fill}"></span>'
    )


def legend_row(dot_html: str, text: str) -> str:
    return (
        f'<div style="display:flex; align-items:center; gap:10px; margin-bottom:8px;">'
        f"{dot_html}<span>{text}</span></div>"
    )


def render_map_legend() -> None:
    """Vertically stacked, one tier per row, each with a legend-sized dot -
    easier to scan than a single run-on sentence of color names."""
    rows = (
        legend_row(legend_dot(STRONG_SIGNAL_COLOR), "Confirmed cross-org pattern (solid fill, thick border)")
        + legend_row(legend_dot(WEAK_SIGNAL_COLOR), "Flagged, weaker signal (half-solid fill, medium border)")
        + legend_row(
            legend_dot(UNKNOWN_ORG_COLOR, filled=False), "Unflagged, org color only (light fill, thin border)"
        )
    )
    st.markdown(
        f"""
        <div style="font-size:12px; color:{TEXT_COLOR};">
          {rows}
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_title() -> None:
    """st.title() can't color part of its text; this replicates its look
    with "Veilshare" in the brand blue (.streamlit/config.toml's
    primaryColor), rest in the normal heading color."""
    st.markdown(
        f'<h1 style="font-size:2.25rem; font-weight:700; line-height:1.2; '
        f'margin:0 0 0.5rem 0;">'
        f'<span style="color:{BRAND_BLUE};">Veilshare</span>, '
        f"the cross-org drone-activity patterns</h1>",
        unsafe_allow_html=True,
    )


def level_label(code: str) -> str:
    return GENERALIZATION_LEVEL_LABELS.get(code, code)


def reason_labels(codes: list[str]) -> str:
    return ", ".join(FLAG_REASON_LABELS.get(c, c) for c in codes)


def org_label(org_id: str) -> str:
    """"Friendly Name (org_id)" if known, otherwise just the org_id."""
    name = ORG_LABELS.get(org_id)
    return f"{name} ({org_id})" if name else org_id


def org_labels(org_ids: list[str]) -> str:
    return ", ".join(org_label(o) for o in org_ids)


def org_color(org_id: str, all_orgs: list[str]) -> str:
    """Deterministic per-org color, stable across reruns and filter
    changes: based on `org_id`'s position in the full, sorted org list
    seen in the data, not fetch or insertion order."""
    if org_id not in all_orgs:
        return UNKNOWN_ORG_COLOR
    return ORG_PALETTE[all_orgs.index(org_id) % len(ORG_PALETTE)]


def marker_tier(key: tuple[str, str], high_confidence_cells: set, flagged_cells: set) -> str:
    if key in high_confidence_cells:
        return "confirmed"
    if key in flagged_cells:
        return "flagged"
    return "unflagged"


def parse_grid_cell(grid_cell: str) -> tuple[float, float]:
    lat_str, lon_str = grid_cell.split(",")
    return float(lat_str), float(lon_str)


def format_time_bucket(value: str) -> str:
    """Short display form for the time-range slider: the full ISO time
    bucket (e.g. "2026-01-01T10:00:00Z") overflowed the slider's hover
    label and the track-end labels in the narrow sidebar. Only the
    slider's *display* changes - the value it returns is still the
    original string, used everywhere else."""
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).strftime("%b %d, %H:%M")
    except ValueError:
        return value


@st.cache_data(ttl=10)
def fetch(hub_url: str) -> tuple[list[dict], list[dict]]:
    with httpx.Client(timeout=10.0) as client:
        sightings = client.get(f"{hub_url}/generalized-sightings", params={"limit": 100_000}).json()
        patterns = client.get(f"{hub_url}/patterns").json()["patterns"]
    return sightings, patterns


def inject_base_css() -> None:
    st.markdown(
        f"""
        <style>
        /* Streamlit's captions/help text can render below 12px; floor
           every non-heading element at 12px. Headings (h1-h6: title,
           header, subheader) are excluded so they keep their own,
           larger sizes instead of collapsing to the 12px floor. */
        [data-testid="stAppViewContainer"] :not(h1):not(h2):not(h3):not(h4):not(h5):not(h6) {{
            font-size: max(12px, 1em) !important;
        }}
        /* Captions/help text default to a light gray that's hard to read;
           darken it. */
        [data-testid="stCaptionContainer"],
        [data-testid="stCaptionContainer"] * {{
            color: {TEXT_COLOR} !important;
        }}
        /* Streamlit reserves a lot of empty space above the first element
           by default; the title doesn't need that much clearance. */
        [data-testid="stMainBlockContainer"] {{
            padding-top: 1.5rem;
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )


def format_correlated(correlated: list[dict]) -> str:
    """One correlated site per line (a markdown list), not comma-joined -
    easier to scan when a pattern has more than one."""
    lines = "\n".join(
        f"- {c['grid_cell']} ({org_labels(c['orgs'])}) @ {c['time_bucket']}" for c in correlated
    )
    return f"**correlated with:**\n{lines}"


def high_conf_label(p: dict) -> str:
    return f"**{p['grid_cell']}** @ `{p['time_bucket']}`"


def high_conf_summary(p: dict) -> str:
    """Each field on its own line (markdown paragraph breaks), not one
    run-on sentence - easier to scan down a list of these."""
    lines = [
        f"**orgs:** {org_labels(p['distinct_orgs'])}",
        f"**drone type(s):** {', '.join(p['drone_types'])}",
        format_correlated(p["correlated_with"]),
    ]
    return "\n\n".join(lines)


def other_flagged_label(p: dict) -> str:
    return f"{p['grid_cell']} @ `{p['time_bucket']}`"


def other_flagged_summary(p: dict) -> str:
    """Each field on its own line (markdown paragraph breaks), not one
    run-on sentence - easier to scan down a list of these."""
    lines = [
        f"**orgs:** {org_labels(p['distinct_orgs'])}",
        f"**reasons:** {reason_labels(p['flag_reasons'])}",
        f"**total count:** {p['total_count']}",
    ]
    if p["correlated_with"]:
        lines.append(format_correlated(p["correlated_with"]))
    return "\n\n".join(lines)


def select_pattern(pattern_key: tuple[str, str] | None) -> None:
    st.session_state.selected_pattern = pattern_key


def render_pattern_list(
    items: list[dict],
    label_fn,
    summary_fn,
    key_prefix: str,
    selected_pattern: tuple[str, str] | None,
    height: int,
    empty_message: str,
) -> None:
    """Each pattern is a clickable button, not just text: clicking it jumps
    the map straight to that pattern's exact moment and location (see
    render_patterns_view), which also draws the connection to any
    correlated site - no separate link needed here. Clicking the
    already-selected one deselects it."""
    with st.container(height=height):
        if not items:
            st.caption(empty_message)
            return
        for i, p in enumerate(items):
            pattern_key = (p["grid_cell"], p["time_bucket"])
            is_selected = selected_pattern == pattern_key
            with st.container(border=True):
                st.button(
                    label_fn(p),
                    key=f"{key_prefix}-{i}",
                    type="primary" if is_selected else "secondary",
                    width="stretch",
                    on_click=select_pattern,
                    args=(None if is_selected else pattern_key,),
                )
                st.caption(summary_fn(p))


@st.fragment
def render_patterns_view(
    sightings: list[dict],
    patterns: list[dict],
    all_orgs: list[str],
    selected_orgs: list[str],
    selected_drone_types: list[str],
    high_confidence_only: bool,
    range_start: str,
    selected_range_end: str,
) -> None:
    """Map + side panels. Clicking a pattern in either list below snaps the
    map straight to that pattern's exact moment and location; "Reset view"
    (or clicking the same pattern again) returns to the full window the
    sidebar filters already describe. This replaces an earlier auto-playing
    replay control, which was heavier to use than just picking the moment
    you want from the list.

    A fragment so clicking a pattern or the reset button only reruns this
    piece of the page - the sidebar filters, audit panel, and full records
    table stay untouched.
    """
    if "selected_pattern" not in st.session_state:
        st.session_state.selected_pattern = None
    selected_pattern: tuple[str, str] | None = st.session_state.selected_pattern

    # The selected pattern's own record (with its correlated_with list),
    # looked up before any filtering below.
    selected_pattern_obj = None
    correlated = []
    if selected_pattern is not None:
        selected_pattern_obj = next(
            (p for p in patterns if (p["grid_cell"], p["time_bucket"]) == selected_pattern), None
        )
        correlated = selected_pattern_obj["correlated_with"] if selected_pattern_obj else []

    if selected_pattern is not None:
        # The selected pattern's own moment plus every correlated site's
        # moment, and only those sites' grid cells - a focused view of just
        # this one story, wide enough that the correlated site(s) it's
        # connected to are actually visible alongside it.
        relevant_cells = {selected_pattern[0]} | {c["grid_cell"] for c in correlated}
        relevant_buckets = {selected_pattern[1]} | {c["time_bucket"] for c in correlated}
        effective_start, effective_end = min(relevant_buckets), max(relevant_buckets)
    else:
        relevant_cells = None
        effective_start, effective_end = range_start, selected_range_end

    sightings = [
        row
        for row in sightings
        if row["origin_org_id"] in selected_orgs
        and row["drone_type"] in selected_drone_types
        and effective_start <= row["time_bucket"] <= effective_end
        and (relevant_cells is None or row["grid_cell"] in relevant_cells)
    ]
    patterns = [
        p
        for p in patterns
        if any(org in selected_orgs for org in p["distinct_orgs"])
        and any(dt in selected_drone_types for dt in p["drone_types"])
        and effective_start <= p["time_bucket"] <= effective_end
        and (relevant_cells is None or p["grid_cell"] in relevant_cells)
    ]
    # Only applied to the general browsing view: a selected pattern should
    # always stay visible once picked, even if it isn't cross_org_recurring.
    if high_confidence_only and selected_pattern is None:
        patterns = [p for p in patterns if "cross_org_recurring" in p["flag_reasons"]]

    if not sightings:
        st.warning("No generalized sightings match the current filters.")
        if selected_pattern is not None:
            st.button("Reset view", on_click=select_pattern, args=(None,))
        st.stop()

    high_confidence_cells = {
        (p["grid_cell"], p["time_bucket"]) for p in patterns if "cross_org_recurring" in p["flag_reasons"]
    }
    flagged_cells = {(p["grid_cell"], p["time_bucket"]) for p in patterns if p["flagged"]}

    lats = [parse_grid_cell(row["grid_cell"])[0] for row in sightings]
    lons = [parse_grid_cell(row["grid_cell"])[1] for row in sightings]
    center = [sum(lats) / len(lats), sum(lons) / len(lons)]
    zoom_start = 10 if selected_pattern is None else 14

    fmap = folium.Map(location=center, zoom_start=zoom_start)
    if selected_pattern is not None and len(relevant_cells) > 1:
        # Zoom/pan to fit the selected site and every site it's connected
        # to, rather than a fixed zoom that might crop a correlated site
        # out of view.
        fmap.fit_bounds([[min(lats), min(lons)], [max(lats), max(lons)]])
    Fullscreen(position="topleft", title="Full screen", title_cancel="Exit full screen").add_to(fmap)

    for row in sightings:
        lat, lon = parse_grid_cell(row["grid_cell"])
        key = (row["grid_cell"], row["time_bucket"])
        tier = marker_tier(key, high_confidence_cells, flagged_cells)
        style = MARKER_TIERS[tier]
        color = style["color"] or org_color(row["origin_org_id"], all_orgs)
        if key == selected_pattern:
            # A dashed halo ring behind the marker, so the picked pattern is
            # obvious at a glance among the others on the map.
            folium.CircleMarker(
                location=[lat, lon],
                radius=style["radius"] + 6,
                color=BRAND_BLUE,
                weight=2,
                dash_array="4,4",
                fill=False,
            ).add_to(fmap)
        folium.CircleMarker(
            location=[lat, lon],
            radius=style["radius"],
            color=color,
            weight=style["weight"],
            opacity=1.0,
            fill=True,
            fill_color=color,
            fill_opacity=style["fill_opacity"],
            popup=folium.Popup(
                f"<b>{org_label(row['origin_org_id'])}</b><br>"
                f"grid cell: {row['grid_cell']}<br>"
                f"time bucket: {row['time_bucket']}<br>"
                f"drone type: {row['drone_type']}<br>"
                f"count: {row['count']}<br>"
                f"level: {level_label(row['generalization_level'])}" + MARKER_LABELS[tier],
                max_width=250,
            ),
        ).add_to(fmap)

    # "Same drone, site A -> site B" connections: drawn only for the
    # selected pattern, straight to each of its correlated sites - not for
    # every pattern on the map at once. Reset (or picking nothing) takes
    # them off entirely.
    if selected_pattern is not None and correlated:
        strong = "cross_org_recurring" in selected_pattern_obj["flag_reasons"]
        for c in correlated:
            folium.PolyLine(
                locations=[parse_grid_cell(selected_pattern[0]), parse_grid_cell(c["grid_cell"])],
                color=STRONG_SIGNAL_COLOR if strong else WEAK_SIGNAL_COLOR,
                weight=4 if strong else 2,
                opacity=0.9,
            ).add_to(fmap)

    col_map, col_side = st.columns([3, 2])
    with col_map:
        st.subheader("Generalized sightings")
        render_map_legend()
        if selected_pattern is not None:
            status_col, reset_col = st.columns([4, 1])
            status_col.caption(f"Showing the moment of **{selected_pattern[0]}** @ `{selected_pattern[1]}`.")
            reset_col.button("Reset view", on_click=select_pattern, args=(None,), width="stretch")
        st_folium(fmap, width=None, height=MAP_HEIGHT)

    with col_side:
        high_conf = [p for p in patterns if "cross_org_recurring" in p["flag_reasons"]]
        other_flagged = [p for p in patterns if p["flagged"] and p not in high_conf]

        tab_high, tab_other = st.tabs(
            [f"High-confidence ({len(high_conf)})", f"Other flagged ({len(other_flagged)})"]
        )
        panel_height = MAP_HEIGHT - 48  # leaves room for the tab bar above it
        with tab_high:
            render_pattern_list(
                sorted(high_conf, key=lambda p: (p["grid_cell"], p["time_bucket"])),
                high_conf_label,
                high_conf_summary,
                "hc",
                selected_pattern,
                panel_height,
                "No high-confidence cross-org patterns match the current filters.",
            )
        with tab_other:
            render_pattern_list(
                sorted(other_flagged, key=lambda p: (p["grid_cell"], p["time_bucket"])),
                other_flagged_label,
                other_flagged_summary,
                "of",
                selected_pattern,
                panel_height,
                "No other flagged patterns match the current filters.",
            )


def main() -> None:
    st.set_page_config(page_title="Veilshare Pattern Hub", layout="wide")
    inject_base_css()
    render_title()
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
        st.caption("See the legend under the map for what marker fill and border mean.")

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

    selected_orgs = st.sidebar.multiselect("Org", all_orgs, default=all_orgs, format_func=org_label)
    selected_drone_types = st.sidebar.multiselect("Drone type", all_drone_types, default=all_drone_types)
    high_confidence_only = st.sidebar.checkbox(
        "High-confidence cross-org patterns only",
        value=False,
        help="Only cross_org_recurring: the same pair of sites recurring across "
        "2+ occurrences, not a single possibly-coincidental match.",
    )
    # Grouped in its own bordered block, separate from the org/drone-type
    # filters above. The slider already displays its own selected From/To
    # values (on hover and below the track), so no extra caption repeats
    # them - that duplication was cluttering this section.
    with st.sidebar.container(border=True):
        st.markdown("**Time range**")
        range_start, selected_range_end = st.select_slider(
            "Select range",
            options=time_buckets,
            value=(time_buckets[0], time_buckets[-1]),
            format_func=format_time_bucket,
            label_visibility="collapsed",
        )
        st.caption(f"**End of available data:** {time_buckets[-1]}")
    # Org+drone filtered, independent of a clicked-pattern's single moment -
    # used below for the reference table and audit panel, which always show
    # the full filtered set regardless of what's selected on the map.
    base_sightings = [
        row for row in sightings if row["origin_org_id"] in selected_orgs and row["drone_type"] in selected_drone_types
    ]
    if not base_sightings:
        st.warning("No generalized sightings match the current filters.")
        st.stop()

    render_patterns_view(
        sightings,
        patterns,
        all_orgs,
        selected_orgs,
        selected_drone_types,
        high_confidence_only,
        range_start,
        selected_range_end,
    )

    with st.expander("Audit & signature trail"):
        st.caption(
            "Every record is Ed25519-signed and sequence-numbered by its origin "
            "org; each org's local audit-log chain head is anchored here too, so "
            "neither can be rewritten undetected after the fact."
        )
        example = base_sightings[0]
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
                st.caption(
                    f"{org_label(org)}: chain head `{latest['chain_head'][:16]}…` anchored {latest['anchored_at']}"
                )

    st.subheader("All generalized records")
    st.dataframe(base_sightings, width="stretch")


if __name__ == "__main__":
    main()
