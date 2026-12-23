"""Local Share — Clean, instant Send Anywhere-style local file sharing over Wi-Fi."""

from __future__ import annotations

from pathlib import Path

import streamlit as st

from core.network import build_share_url, get_local_ips, resolve_base_url
from core.qr import format_key, generate_qr_png_bytes, parse_key_input
from core.store import (
    FilePayload,
    TransferRecord,
    TransferStore,
    format_countdown,
    format_size,
)

APP_DIR = Path(__file__).resolve().parent
STORAGE_DIR = APP_DIR / ".transfers"

EXPIRY_OPTIONS: dict[str, int] = {
    "5 minutes": 300,
    "10 minutes": 600,
    "30 minutes": 1800,
    "1 hour": 3600,
}

SEND_TAB = "📤  Send"
RECEIVE_TAB = "📥  Receive"


@st.cache_resource
def get_store() -> TransferStore:
    """Singleton thread-safe disk store shared across all connected devices."""
    return TransferStore(STORAGE_DIR)


def get_file_icon(filename: str) -> str:
    ext = Path(filename).suffix.lower()
    if ext in {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".heic", ".bmp"}:
        return "🖼️"
    if ext in {".mp4", ".mov", ".mkv", ".webm", ".avi", ".m4v"}:
        return "🎬"
    if ext in {".mp3", ".wav", ".m4a", ".flac", ".ogg", ".aac"}:
        return "🎵"
    if ext in {".zip", ".tar", ".gz", ".tgz", ".7z", ".rar"}:
        return "🗜️"
    if ext in {".pdf", ".doc", ".docx", ".txt", ".md", ".rtf"}:
        return "📄"
    if ext in {".csv", ".xlsx", ".xls", ".json", ".xml"}:
        return "📊"
    if ext in {".py", ".js", ".ts", ".tsx", ".jsx", ".html", ".css", ".go", ".rs", ".java", ".c", ".cpp"}:
        return "💻"
    return "📦"


def get_current_base_url() -> str:
    host_header = None
    try:
        headers = st.context.headers
        if headers:
            host_header = headers.get("Host") or headers.get("host")
    except Exception:
        host_header = None

    try:
        default_port = int(st.get_option("server.port") or 8501)
    except Exception:
        default_port = 8501

    override_ip = st.session_state.get("override_lan_ip") or None
    return resolve_base_url(host_header=host_header, default_port=default_port, override_ip=override_ip)


def inject_styles() -> None:
    st.markdown(
        """
        <style>
        .block-container {
            max-width: 780px;
            padding-top: 2rem;
            padding-bottom: 3rem;
        }
        header[data-testid="stHeader"] {
            background: transparent;
        }
        .ls-brand-title {
            font-size: 1.65rem;
            font-weight: 700;
            color: #0F172A;
            letter-spacing: -0.02em;
            margin: 0;
            line-height: 1.2;
        }
        .ls-brand-sub {
            font-size: 0.92rem;
            color: #64748B;
            margin: 0.2rem 0 0 0;
        }
        .ls-key-label {
            font-size: 0.75rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.08em;
            color: #64748B;
            margin-bottom: 0.35rem;
        }
        .ls-key-box {
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
            font-size: 2.2rem;
            font-weight: 700;
            letter-spacing: 0.14em;
            color: #0F172A;
            background: #F1F5F9;
            border: 1px solid #CBD5E1;
            border-radius: 12px;
            padding: 0.75rem 1rem;
            text-align: center;
            user-select: all;
            margin-bottom: 0.5rem;
        }
        .ls-key-box-sm {
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
            font-size: 1.75rem;
            font-weight: 700;
            letter-spacing: 0.14em;
            color: #0F172A;
            background: #F1F5F9;
            border: 1px solid #CBD5E1;
            border-radius: 10px;
            padding: 0.6rem 0.9rem;
            text-align: center;
            user-select: all;
            margin-bottom: 0.45rem;
        }
        .ls-pill-row {
            display: flex;
            flex-wrap: wrap;
            gap: 0.45rem;
            margin: 0.4rem 0 0.75rem 0;
        }
        .ls-pill {
            display: inline-flex;
            align-items: center;
            gap: 0.3rem;
            font-size: 0.8rem;
            font-weight: 500;
            padding: 0.25rem 0.65rem;
            border-radius: 999px;
            background: #F1F5F9;
            color: #334155;
            border: 1px solid #E2E8F0;
        }
        .ls-pill-blue {
            background: #EFF6FF;
            color: #1D4ED8;
            border-color: #BFDBFE;
        }
        .ls-pill-green {
            background: #ECFDF5;
            color: #047857;
            border-color: #A7F3D0;
        }
        .ls-file-row {
            display: flex;
            align-items: center;
            justify-content: space-between;
            padding: 0.55rem 0.75rem;
            background: #F8FAFC;
            border: 1px solid #E2E8F0;
            border-radius: 10px;
            margin-bottom: 0.4rem;
            font-size: 0.9rem;
        }
        .ls-file-name {
            font-weight: 500;
            color: #0F172A;
            word-break: break-all;
        }
        .ls-file-meta {
            font-size: 0.8rem;
            color: #64748B;
            white-space: nowrap;
            margin-left: 0.75rem;
        }
        .ls-muted {
            font-size: 0.82rem;
            color: #64748B;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def init_session_state() -> None:
    st.session_state.setdefault("uploader_nonce", 0)
    st.session_state.setdefault("active_sent_key", None)
    st.session_state.setdefault("my_sent_keys", [])
    st.session_state.setdefault("active_receive_key", None)
    st.session_state.setdefault("receive_pair_key", None)
    st.session_state.setdefault("paired_target_key", "")
    st.session_state.setdefault("last_consumed_key", None)
    st.session_state.setdefault("handled_query_token", None)

    # Auto-route once per distinct URL query token (?key=XXXXXX or ?pair=XXXXXX)
    qp_key = st.query_params.get("key", "")
    qp_pair = st.query_params.get("pair", "")
    qp_mode = st.query_params.get("mode", "")
    query_token = f"k={qp_key}|p={qp_pair}|m={qp_mode}"

    if st.session_state.handled_query_token != query_token:
        st.session_state.handled_query_token = query_token
        parsed_key, _ = parse_key_input(qp_key)
        parsed_pair, _ = parse_key_input(qp_pair)

        if parsed_key:
            st.session_state["nav_mode"] = RECEIVE_TAB
            st.session_state["active_receive_key"] = parsed_key
            st.session_state["receive_input_box"] = format_key(parsed_key)
        elif parsed_pair:
            st.session_state["nav_mode"] = SEND_TAB
            st.session_state["paired_target_key"] = parsed_pair
        elif qp_mode.lower() == "receive":
            st.session_state["nav_mode"] = RECEIVE_TAB
        elif qp_mode.lower() == "send":
            st.session_state["nav_mode"] = SEND_TAB

    st.session_state.setdefault("nav_mode", SEND_TAB)


def render_header(base_url: str) -> None:
    col_title, col_net = st.columns([3.2, 1.3], vertical_alignment="center")
    with col_title:
        st.markdown(
            '<p class="ls-brand-title">Local Share</p>'
            '<p class="ls-brand-sub">Fast local file sharing via 6-digit key or QR code</p>',
            unsafe_allow_html=True,
        )
    with col_net:
        with st.popover("📱 Connect Device", width="stretch"):
            st.markdown("**Open on another device**")
            st.caption("Connect both devices to the same Wi-Fi network and scan or open:")
            qr_bytes = generate_qr_png_bytes(f"{base_url}/")
            st.image(qr_bytes, width=200)
            st.code(base_url, language=None)

            local_ips = get_local_ips()
            if len(local_ips) > 1:
                selected_ip = st.selectbox(
                    "Network interface IP",
                    options=local_ips,
                    index=0,
                    help="Switch if you have multiple network adapters (e.g. Wi-Fi vs VPN).",
                )
                if st.button("Use selected IP", width="stretch"):
                    st.session_state["override_lan_ip"] = selected_ip
                    st.rerun()

            custom_host = st.text_input(
                "Custom IP or Host (optional)",
                value=st.session_state.get("override_lan_ip", ""),
                placeholder="e.g. 192.168.1.42",
            )
            if custom_host != st.session_state.get("override_lan_ip", ""):
                st.session_state["override_lan_ip"] = custom_host.strip()
                st.rerun()


def render_transfer_downloads(store: TransferStore, record: TransferRecord, context_prefix: str) -> None:
    """Render ready-to-download files and optional text note for an unlocked transfer."""
    pills_html = [
        f'<span class="ls-pill ls-pill-green">✓ Ready</span>',
        f'<span class="ls-pill">⏱ Expires in {format_countdown(record.remaining_seconds)}</span>',
    ]
    if record.files:
        pills_html.append(
            f'<span class="ls-pill">{len(record.files)} file{"s" if len(record.files) != 1 else ""} · '
            f"{format_size(record.total_size)}</span>"
        )
    if record.one_time:
        pills_html.append('<span class="ls-pill ls-pill-blue">1-time download</span>')
    st.markdown(f'<div class="ls-pill-row">{"".join(pills_html)}</div>', unsafe_allow_html=True)

    if record.note:
        st.markdown("**Attached Note**")
        st.code(record.note, language=None)

    if len(record.files) > 1:
        zip_name = f"local-share-{record.key}.zip"

        def _load_zip(k: str = record.key) -> bytes:
            data = store.get_zip_bytes(k, record_download=True)
            if record.one_time:
                st.session_state["last_consumed_key"] = k
            return data

        st.download_button(
            label=f"⬇  Download All as ZIP ({format_size(record.total_size)})",
            data=_load_zip,
            file_name=zip_name,
            mime="application/zip",
            type="primary",
            width="stretch",
            key=f"{context_prefix}_zip_{record.key}",
        )
        st.caption("Or download individual files:")

    for idx, finfo in enumerate(record.files):
        icon = get_file_icon(finfo.name)
        is_single = len(record.files) == 1

        def _load_single(k: str = record.key, fname: str = finfo.name) -> bytes:
            data = store.get_file_bytes(k, fname, record_download=True)
            if record.one_time and len(record.files) == 1:
                st.session_state["last_consumed_key"] = k
            return data

        if is_single:
            st.markdown(
                f'<div class="ls-file-row">'
                f'<span class="ls-file-name">{icon} {finfo.name}</span>'
                f'<span class="ls-file-meta">{format_size(finfo.size)}</span>'
                f"</div>",
                unsafe_allow_html=True,
            )
            st.download_button(
                label=f"⬇  Download {finfo.name}",
                data=_load_single,
                file_name=finfo.name,
                mime=finfo.mime,
                type="primary",
                width="stretch",
                key=f"{context_prefix}_dl_{record.key}_{idx}",
            )
        else:
            c_info, c_btn = st.columns([3.2, 1.3], vertical_alignment="center")
            with c_info:
                st.markdown(
                    f'<div class="ls-file-row" style="margin-bottom:0;">'
                    f'<span class="ls-file-name">{icon} {finfo.name}</span>'
                    f'<span class="ls-file-meta">{format_size(finfo.size)}</span>'
                    f"</div>",
                    unsafe_allow_html=True,
                )
            with c_btn:
                st.download_button(
                    label="Download",
                    data=_load_single,
                    file_name=finfo.name,
                    mime=finfo.mime,
                    width="stretch",
                    key=f"{context_prefix}_dl_{record.key}_{idx}",
                )


@st.fragment(run_every=2)
def render_active_outgoing_card(base_url: str) -> None:
    """Live-updating card displaying the 6-digit key, QR code, countdown, and download count."""
    store = get_store()
    active_key = st.session_state.get("active_sent_key")
    if not active_key:
        return

    record = store.get_transfer(active_key)
    if record is None:
        with st.container(border=True):
            st.info(f"Transfer **{format_key(active_key)}** has completed or expired.")
            if st.button("Start New Transfer", type="primary", key="clear_expired_sent"):
                st.session_state["active_sent_key"] = None
                st.rerun()
        return

    receive_url = build_share_url(base_url, key=record.key)
    qr_png = generate_qr_png_bytes(receive_url)

    with st.container(border=True):
        col_key, col_qr = st.columns([1.35, 1.0], gap="medium", vertical_alignment="center")

        with col_key:
            st.markdown('<div class="ls-key-label">6-Digit Share Key</div>', unsafe_allow_html=True)
            st.markdown(f'<div class="ls-key-box">{format_key(record.key)}</div>', unsafe_allow_html=True)

            dl_badge = (
                f'<span class="ls-pill ls-pill-green">✓ Downloaded {record.downloads}×</span>'
                if record.downloads > 0
                else '<span class="ls-pill ls-pill-blue">Waiting for receiver…</span>'
            )
            timer_badge = f'<span class="ls-pill">⏱ {format_countdown(record.remaining_seconds)}</span>'
            summary_badge = (
                f'<span class="ls-pill">{len(record.files)} file{"s" if len(record.files) != 1 else ""} · '
                f"{format_size(record.total_size)}</span>"
                if record.files
                else '<span class="ls-pill">Text note</span>'
            )
            st.markdown(
                f'<div class="ls-pill-row">{dl_badge}{timer_badge}{summary_badge}</div>',
                unsafe_allow_html=True,
            )

            st.caption("Enter this 6-digit key in **Receive**, or copy the direct link:")
            st.code(receive_url, language=None)

            b1, b2 = st.columns(2)
            with b1:
                if st.button("Stop Sharing", width="stretch", key=f"stop_{record.key}"):
                    store.delete_transfer(record.key)
                    st.session_state["active_sent_key"] = None
                    if record.key in st.session_state["my_sent_keys"]:
                        st.session_state["my_sent_keys"].remove(record.key)
                    st.rerun()
            with b2:
                if st.button("Send Another", type="primary", width="stretch", key=f"new_{record.key}"):
                    st.session_state["active_sent_key"] = None
                    st.rerun()

        with col_qr:
            st.markdown(
                '<div style="text-align:center;">'
                '<div class="ls-key-label">Scan QR to Receive</div>'
                "</div>",
                unsafe_allow_html=True,
            )
            _, qr_center, _ = st.columns([0.1, 1.8, 0.1])
            with qr_center:
                st.image(qr_png, width="stretch")
            st.markdown(
                '<p class="ls-muted" style="text-align:center; margin-top:0.2rem;">'
                "Point your phone camera at the QR code to open & download instantly."
                "</p>",
                unsafe_allow_html=True,
            )


def render_send_section(base_url: str) -> None:
    store = get_store()
    paired_key = st.session_state.get("paired_target_key", "").strip()

    # Show active outgoing transfer at top if one was just created
    if st.session_state.get("active_sent_key"):
        render_active_outgoing_card(base_url)

    with st.container(border=True):
        if paired_key:
            target_rec = store.get_transfer(paired_key)
            if target_rec is not None:
                pcol1, pcol2 = st.columns([3.4, 1.1], vertical_alignment="center")
                with pcol1:
                    st.info(
                        f"🔗 **Paired with Receiver `{format_key(paired_key)}`** — "
                        "drop your files below to push them straight to that screen."
                    )
                with pcol2:
                    if st.button("Unpair", width="stretch"):
                        st.session_state["paired_target_key"] = ""
                        st.query_params.clear()
                        st.rerun()
            else:
                st.warning(f"Receiver key `{format_key(paired_key)}` expired. Sending will generate a new 6-digit key.")
                st.session_state["paired_target_key"] = ""
                paired_key = ""

        uploaded_files = st.file_uploader(
            "Select files to share",
            accept_multiple_files=True,
            key=f"file_uploader_{st.session_state.uploader_nonce}",
            help="Drag and drop one or multiple files (up to 1 GB).",
        )

        col_exp, col_opt = st.columns([1.3, 1.7], vertical_alignment="bottom")
        with col_exp:
            expiry_label = st.selectbox(
                "Expires after",
                options=list(EXPIRY_OPTIONS.keys()),
                index=1,  # Default: 10 minutes
            )
        with col_opt:
            one_time = st.checkbox(
                "Delete immediately after download",
                value=False,
                help="Automatically remove files from the server once downloaded.",
            )

        with st.expander("More options (note or send directly to a receiver's 6-digit key)"):
            note_text = st.text_input(
                "Optional note or text snippet",
                placeholder="Add a message or URL along with your files…",
                key=f"note_{st.session_state.uploader_nonce}",
            )
            manual_receiver_key = st.text_input(
                "Receiver's 6-digit key (optional key exchange)",
                value=format_key(paired_key) if paired_key else "",
                placeholder="Leave blank to generate a new key, or enter receiver's key e.g. 739 201",
                key=f"manual_pair_{st.session_state.uploader_nonce}",
            )

        effective_target_raw = manual_receiver_key.strip() or paired_key
        has_content = bool(uploaded_files) or bool(note_text.strip())
        btn_label = (
            f"Send Directly to {format_key(effective_target_raw)}"
            if effective_target_raw
            else "Send & Generate 6-Digit Key"
        )

        if st.button(btn_label, type="primary", width="stretch", disabled=not has_content):
            payloads = [
                FilePayload(name=uf.name, data=uf, mime=uf.type or None)
                for uf in (uploaded_files or [])
            ]
            ttl = EXPIRY_OPTIONS[expiry_label]

            if effective_target_raw:
                parsed_target, _ = parse_key_input(effective_target_raw)
                if not parsed_target:
                    st.error("Please enter a valid 6-digit receiver key (or leave it blank to generate a new key).")
                    return
                try:
                    record = store.fulfill_receive_session(
                        key=parsed_target,
                        payloads=payloads,
                        ttl_seconds=ttl,
                        one_time=one_time,
                        note=note_text,
                    )
                except KeyError:
                    st.error(
                        f"Receiver key `{format_key(parsed_target)}` was not found or expired. "
                        "Check the key on the receiving screen and try again."
                    )
                    return

                st.session_state["paired_target_key"] = ""
                st.session_state["uploader_nonce"] += 1
                st.session_state["active_sent_key"] = record.key
                if record.key not in st.session_state["my_sent_keys"]:
                    st.session_state["my_sent_keys"].insert(0, record.key)
                st.query_params.clear()
                st.toast(f"Sent to receiver {format_key(record.key)}!", icon="✅")
                st.rerun()
            else:
                record = store.create_transfer(
                    payloads=payloads,
                    ttl_seconds=ttl,
                    one_time=one_time,
                    note=note_text,
                )
                st.session_state["active_sent_key"] = record.key
                st.session_state["my_sent_keys"].insert(0, record.key)
                st.session_state["uploader_nonce"] += 1
                st.rerun()

    # Show other active transfers created in this browser session
    other_keys = [
        k
        for k in st.session_state.get("my_sent_keys", [])
        if k != st.session_state.get("active_sent_key") and store.get_transfer(k) is not None
    ]
    if other_keys:
        with st.expander(f"Your other active transfers ({len(other_keys)})"):
            for k in other_keys:
                rec = store.get_transfer(k)
                if not rec:
                    continue
                c1, c2, c3 = st.columns([2.4, 1.1, 1.0], vertical_alignment="center")
                with c1:
                    label_summary = (
                        f"{len(rec.files)} file{'s' if len(rec.files) != 1 else ''} ({format_size(rec.total_size)})"
                        if rec.files
                        else "Text note"
                    )
                    st.markdown(
                        f"**`{format_key(rec.key)}`** — {label_summary} · "
                        f"`{format_countdown(rec.remaining_seconds)}` left"
                    )
                with c2:
                    if st.button("Show QR", key=f"focus_{rec.key}", width="stretch"):
                        st.session_state["active_sent_key"] = rec.key
                        st.rerun()
                with c3:
                    if st.button("Delete", key=f"del_hist_{rec.key}", width="stretch"):
                        store.delete_transfer(rec.key)
                        st.session_state["my_sent_keys"].remove(rec.key)
                        st.rerun()


@st.fragment(run_every=1.5)
def render_qr_receive_pairing_card(base_url: str) -> None:
    """Live QR + 6-digit Receive Key section: scan from another device to push files directly here."""
    store = get_store()
    pair_key = st.session_state.get("receive_pair_key")
    record = store.get_transfer(pair_key) if pair_key else None

    if record is None:
        # Check if a one-time transfer was just consumed right here
        if pair_key and st.session_state.get("last_consumed_key") == pair_key:
            with st.container(border=True):
                st.success("Download complete! One-time files were automatically cleared.")
                if st.button("Generate New Receive QR", type="primary", key="reset_after_consume"):
                    st.session_state["last_consumed_key"] = None
                    new_rec = store.create_receive_session(ttl_seconds=600)
                    st.session_state["receive_pair_key"] = new_rec.key
                    st.rerun()
            return

        record = store.create_receive_session(ttl_seconds=600)
        st.session_state["receive_pair_key"] = record.key

    with st.container(border=True):
        if record.status == "ready":
            head_l, head_r = st.columns([3.0, 1.3], vertical_alignment="center")
            with head_l:
                st.markdown(f"#### 📥 Incoming Transfer (`{format_key(record.key)}`)")
            with head_r:
                if st.button("Receive Another", width="stretch", key=f"recv_next_{record.key}"):
                    new_rec = store.create_receive_session(ttl_seconds=600)
                    st.session_state["receive_pair_key"] = new_rec.key
                    st.rerun()

            render_transfer_downloads(store, record, context_prefix="pair_recv")
            return

        # Waiting state: show scannable QR code + 6-digit Receive Key
        pair_url = build_share_url(base_url, pair=record.key)
        qr_png = generate_qr_png_bytes(pair_url)

        col_info, col_qr = st.columns([1.35, 1.0], gap="medium", vertical_alignment="center")
        with col_info:
            st.markdown("#### 📱 Receive via QR or Key Exchange")
            st.caption(
                "Scan this QR code with the sending device — or enter this 6-digit Receive Key "
                "in the sender's **Send** tab — and files will appear right here automatically."
            )
            st.markdown('<div class="ls-key-label">Your Receive Key</div>', unsafe_allow_html=True)
            st.markdown(f'<div class="ls-key-box-sm">{format_key(record.key)}</div>', unsafe_allow_html=True)

            st.markdown(
                f'<div class="ls-pill-row">'
                f'<span class="ls-pill ls-pill-blue">Waiting for sender…</span>'
                f'<span class="ls-pill">⏱ {format_countdown(record.remaining_seconds)}</span>'
                f"</div>",
                unsafe_allow_html=True,
            )

            if st.button("Refresh QR / New Key", key=f"refresh_pair_{record.key}"):
                store.delete_transfer(record.key)
                new_rec = store.create_receive_session(ttl_seconds=600)
                st.session_state["receive_pair_key"] = new_rec.key
                st.rerun()

        with col_qr:
            _, qr_mid, _ = st.columns([0.1, 1.8, 0.1])
            with qr_mid:
                st.image(qr_png, width="stretch")
            st.markdown(
                '<p class="ls-muted" style="text-align:center; margin-top:0.2rem;">'
                "Scan on phone to send files straight to this screen"
                "</p>",
                unsafe_allow_html=True,
            )


def render_receive_section(base_url: str) -> None:
    store = get_store()

    with st.container(border=True):
        st.markdown("#### 🔑 Enter 6-Digit Key")
        with st.form("receive_key_lookup_form", border=False):
            c_in, c_btn = st.columns([3.2, 1.2], vertical_alignment="bottom")
            with c_in:
                raw_input = st.text_input(
                    "6-digit transfer key or share link",
                    placeholder="e.g. 482 910",
                    label_visibility="collapsed",
                    key="receive_input_box",
                )
            with c_btn:
                submitted = st.form_submit_button("Receive", type="primary", width="stretch")

        if submitted:
            parsed_key, kind = parse_key_input(raw_input)
            if not parsed_key:
                st.error("Enter a valid 6-digit key (for example `482 910`) or paste a share link.")
                st.session_state["active_receive_key"] = None
            elif kind == "pair":
                # User pasted a receiver pairing link into Receive; offer jump to Send
                st.session_state["paired_target_key"] = parsed_key
                st.session_state["nav_mode"] = SEND_TAB
                st.rerun()
            else:
                st.session_state["active_receive_key"] = parsed_key

        lookup_key = st.session_state.get("active_receive_key")
        if lookup_key:
            record = store.get_transfer(lookup_key)
            if record is None:
                if st.session_state.get("last_consumed_key") == lookup_key:
                    st.success(
                        f"Download complete! One-time transfer **{format_key(lookup_key)}** has been cleared."
                    )
                else:
                    st.error(
                        f"No active transfer found for key **{format_key(lookup_key)}** — "
                        "it may have expired or been cancelled."
                    )
            elif record.status == "waiting":
                st.info(
                    f"Key **{format_key(lookup_key)}** is a waiting Receive Key (no files uploaded yet). "
                    "Switch to **Send** to upload files to it."
                )
                if st.button(f"Send files to {format_key(lookup_key)}", type="primary"):
                    st.session_state["paired_target_key"] = lookup_key
                    st.session_state["nav_mode"] = SEND_TAB
                    st.rerun()
            else:
                st.divider()
                render_transfer_downloads(store, record, context_prefix="key_recv")

    render_qr_receive_pairing_card(base_url)


def main() -> None:
    st.set_page_config(
        page_title="Local Share",
        page_icon="⚡",
        layout="centered",
        initial_sidebar_state="collapsed",
    )
    inject_styles()
    init_session_state()

    base_url = get_current_base_url()
    render_header(base_url)

    st.write("")
    mode = st.segmented_control(
        "Mode",
        options=[SEND_TAB, RECEIVE_TAB],
        selection_mode="single",
        required=True,
        label_visibility="collapsed",
        width="stretch",
        key="nav_mode",
    )

    if mode == RECEIVE_TAB:
        render_receive_section(base_url)
    else:
        render_send_section(base_url)


if __name__ == "__main__":
    main()
