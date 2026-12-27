"""Local Share — Fast file & note sharing via 6-digit key or QR code."""

from __future__ import annotations

import base64
import html
import inspect
import os
import re
import uuid
from pathlib import Path

import streamlit as st

from core.network import (
    build_share_url,
    get_local_ips,
    is_local_origin,
    resolve_base_url,
    validate_custom_host,
)
from core.qr import format_key, generate_qr_png_bytes, parse_key_input
from core.store import (
    MAX_NOTE_LENGTH,
    AccessDeniedError,
    AuthError,
    FilePayload,
    RateLimitError,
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

SEND_TAB = "⬆️  Send"
RECEIVE_TAB = "⬇️  Receive"

_SUPPORTS_UNSAFE_JS = "unsafe_allow_javascript" in inspect.signature(st.html).parameters


@st.cache_resource
def get_store() -> TransferStore:
    """Singleton thread-safe disk store shared across all connected devices."""
    storage_path = Path(os.environ.get("LOCAL_SHARE_STORAGE_DIR") or STORAGE_DIR)
    return TransferStore(storage_path)


@st.cache_data(ttl=30)
def get_cached_local_ips() -> list[str]:
    """Cache local interface discovery briefly so reruns stay fast."""
    return get_local_ips()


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


def _get_header(headers: object, *names: str) -> str | None:
    if not headers:
        return None
    for name in names:
        try:
            val = headers.get(name)
        except Exception:
            val = None
        if val:
            return str(val)
    return None


def get_origin_context() -> tuple[str, bool, str]:
    """Return (effective_base_url, is_local_mode, detected_base_url)."""
    browser_url: str | None = None
    headers = None
    try:
        browser_url = st.context.url
        headers = st.context.headers
    except Exception:
        browser_url = None
        headers = None

    host_header = _get_header(headers, "Host", "host")
    forwarded_host = _get_header(headers, "X-Forwarded-Host", "x-forwarded-host")
    forwarded_proto = _get_header(headers, "X-Forwarded-Proto", "x-forwarded-proto")

    try:
        default_port = int(st.get_option("server.port") or 8501)
    except Exception:
        default_port = 8501

    detected_url = resolve_base_url(
        host_header=host_header,
        default_port=default_port,
        override_ip=None,
        browser_url=browser_url,
        forwarded_proto=forwarded_proto,
        forwarded_host=forwarded_host,
    )
    local_mode = is_local_origin(detected_url)

    if not local_mode:
        # Never allow local custom-host overrides to hijack public/cloud share links.
        st.session_state["override_lan_ip"] = ""
        return detected_url, False, detected_url

    override_ip = (st.session_state.get("override_lan_ip") or "").strip() or None
    effective_url = resolve_base_url(
        host_header=host_header,
        default_port=default_port,
        override_ip=override_ip,
        browser_url=browser_url,
        forwarded_proto=forwarded_proto,
        forwarded_host=forwarded_host,
    )
    return effective_url, True, detected_url


def get_client_id() -> str:
    """Best-effort client identifier for server-side rate limiting."""
    try:
        headers = st.context.headers
        xff = _get_header(headers, "X-Forwarded-For", "x-forwarded-for")
        if xff:
            first_ip = xff.split(",")[0].strip()
            if first_ip:
                return f"ip:{first_ip}"
        ip_addr = st.context.ip_address
        if ip_addr:
            return f"ip:{ip_addr}"
    except Exception:
        pass
    return f"sess:{st.session_state['client_session_id']}"


def render_copy_button(text: str, label: str, key: str) -> None:
    """Render an accessible client-side copy button with visible '✓ Copied!' feedback."""
    safe_id = "ls_copy_" + re.sub(r"[^A-Za-z0-9_-]", "_", key)
    b64_text = base64.b64encode((text or "").encode("utf-8")).decode("ascii")
    escaped_label = html.escape(label)

    snippet = f"""
    <div class="ls-copy-wrap">
      <button type="button" id="{safe_id}" class="ls-copy-btn" data-b64="{b64_text}" data-label="{escaped_label}">
        {escaped_label}
      </button>
    </div>
    <script>
      (() => {{
        const btn = document.getElementById("{safe_id}");
        if (!btn) return;
        window.__lsCopyTimers = window.__lsCopyTimers || {{}};
        const showCopied = () => {{
          btn.textContent = "✓ Copied!";
          btn.classList.add("ls-copied");
        }};
        const resetLabel = () => {{
          btn.textContent = btn.dataset.label || "Copy";
          btn.classList.remove("ls-copied");
        }};
        const activeUntil = window.__lsCopyTimers["{safe_id}"] || 0;
        if (Date.now() < activeUntil) {{
          showCopied();
          setTimeout(() => {{
            if (Date.now() >= (window.__lsCopyTimers["{safe_id}"] || 0)) resetLabel();
          }}, activeUntil - Date.now());
        }}
        if (btn.dataset.bound === "1") return;
        btn.dataset.bound = "1";
        btn.addEventListener("click", async () => {{
          const raw = btn.dataset.b64 || "";
          const bin = atob(raw);
          const bytes = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
          const value = new TextDecoder().decode(bytes);
          let ok = false;
          if (navigator.clipboard && window.isSecureContext) {{
            try {{
              await navigator.clipboard.writeText(value);
              ok = true;
            }} catch (_) {{}}
          }}
          if (!ok) {{
            const ta = document.createElement("textarea");
            ta.value = value;
            ta.setAttribute("readonly", "");
            ta.style.position = "fixed";
            ta.style.left = "-9999px";
            document.body.appendChild(ta);
            ta.focus();
            ta.select();
            try {{
              ok = document.execCommand("copy");
            }} catch (_) {{}}
            document.body.removeChild(ta);
          }}
          if (ok) {{
            const until = Date.now() + 2000;
            window.__lsCopyTimers["{safe_id}"] = until;
            showCopied();
            setTimeout(() => {{
              if (Date.now() >= (window.__lsCopyTimers["{safe_id}"] || 0)) resetLabel();
            }}, 2050);
          }}
        }});
      }})();
    </script>
    """
    if _SUPPORTS_UNSAFE_JS:
        st.html(snippet, unsafe_allow_javascript=True)
    else:
        st.components.v1.html(snippet, height=40)


def inject_styles() -> None:
    st.markdown(
        """
        <style>
        .block-container {
            max-width: 780px;
            padding-top: 1.75rem;
            padding-bottom: 5.5rem;
        }
        header[data-testid="stHeader"] {
            background: transparent;
        }
        [data-testid="stHeaderActionElements"],
        .stMarkdown h1 a,
        .stMarkdown h2 a,
        .stMarkdown h3 a,
        .stMarkdown h4 a {
            display: none !important;
        }
        footer {
            visibility: hidden;
            height: 0;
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
        .ls-notice {
            font-size: 0.82rem;
            line-height: 1.45;
            color: #334155;
            background: #F1F5F9;
            border: 1px solid #E2E8F0;
            border-radius: 10px;
            padding: 0.55rem 0.8rem;
            margin: 0.55rem 0 0.25rem 0;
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
            font-size: 2.15rem;
            font-weight: 700;
            letter-spacing: 0.14em;
            color: #0F172A;
            background: #F1F5F9;
            border: 1px solid #CBD5E1;
            border-radius: 12px;
            padding: 0.7rem 1rem;
            text-align: center;
            user-select: all;
            margin-bottom: 0.45rem;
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
        .ls-url-box, .ls-note-box {
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
            font-size: 0.84rem;
            line-height: 1.45;
            color: #0F172A;
            background: #F8FAFC;
            border: 1px solid #CBD5E1;
            border-radius: 10px;
            padding: 0.55rem 0.75rem;
            word-break: break-all;
            overflow-wrap: anywhere;
            user-select: all;
            margin-bottom: 0.35rem;
        }
        .ls-note-box {
            font-family: inherit;
            font-size: 0.92rem;
            word-break: normal;
            white-space: pre-wrap;
        }
        .ls-copy-wrap {
            width: 100%;
            margin-bottom: 0.35rem;
        }
        .ls-copy-btn {
            width: 100%;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 0.35rem;
            font-size: 0.86rem;
            font-weight: 600;
            color: #0F172A;
            background: #FFFFFF;
            border: 1px solid #CBD5E1;
            border-radius: 8px;
            padding: 0.44rem 0.75rem;
            cursor: pointer;
            transition: background-color 0.15s ease, border-color 0.15s ease, color 0.15s ease;
        }
        .ls-copy-btn:hover {
            background: #F1F5F9;
            border-color: #94A3B8;
        }
        .ls-copy-btn.ls-copied {
            background: #ECFDF5;
            border-color: #10B981;
            color: #047857;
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
        .ls-pill-amber {
            background: #FFFBEB;
            color: #B45309;
            border-color: #FDE68A;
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
        @media (max-width: 640px) {
            .block-container {
                padding-top: 1.15rem;
                padding-bottom: 6.5rem;
            }
            .ls-key-box {
                font-size: 1.85rem;
            }
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def init_session_state() -> None:
    st.session_state.setdefault("client_session_id", uuid.uuid4().hex)
    st.session_state.setdefault("uploader_nonce", 0)
    st.session_state.setdefault("active_sent_key", None)
    st.session_state.setdefault("my_sent_keys", [])
    st.session_state.setdefault("active_receive_key", None)
    st.session_state.setdefault("receive_lookup_error", None)
    st.session_state.setdefault("pending_deep_link_key", None)
    st.session_state.setdefault("receive_pair_key", None)
    st.session_state.setdefault("receive_tokens", {})
    st.session_state.setdefault("unlocked_keys", set())
    st.session_state.setdefault("viewed_keys", set())
    st.session_state.setdefault("revealed_notes", {})
    st.session_state.setdefault("paired_target_key", "")
    st.session_state.setdefault("pair_link_error", None)
    st.session_state.setdefault("pending_toast", None)
    st.session_state.setdefault("handled_query_token", None)
    st.session_state.setdefault("custom_host_error", None)
    st.session_state.setdefault("receive_ttl_label", "10 minutes")

    # Auto-route once per distinct URL query token (?key=XXXXXX or ?pair=XXXXXX)
    qp_key = str(st.query_params.get("key", "") or "")
    qp_pair = str(st.query_params.get("pair", "") or "")
    qp_mode = str(st.query_params.get("mode", "") or "")
    query_token = f"k={qp_key}|p={qp_pair}|m={qp_mode}"

    if st.session_state.handled_query_token != query_token:
        st.session_state.handled_query_token = query_token

        if qp_key.strip():
            parsed_key, _ = parse_key_input(qp_key)
            st.session_state["nav_mode"] = RECEIVE_TAB
            st.session_state["receive_input_box"] = format_key(parsed_key) if parsed_key else qp_key.strip()
            if parsed_key:
                st.session_state["active_receive_key"] = parsed_key
                st.session_state["pending_deep_link_key"] = parsed_key
                st.session_state["receive_lookup_error"] = None
            else:
                st.session_state["active_receive_key"] = None
                st.session_state["pending_deep_link_key"] = None
                st.session_state["receive_lookup_error"] = (
                    "Enter a valid 6-digit key (for example `482 910`) or paste a share link."
                )
        elif qp_pair.strip():
            parsed_pair, _ = parse_key_input(qp_pair)
            st.session_state["nav_mode"] = SEND_TAB
            if parsed_pair:
                st.session_state["paired_target_key"] = parsed_pair
                st.session_state["pair_link_error"] = None
            else:
                st.session_state["paired_target_key"] = ""
                st.session_state["pair_link_error"] = (
                    "The pairing link is invalid — expected a 6-digit receiver key."
                )
        elif qp_mode.lower() == "receive":
            st.session_state["nav_mode"] = RECEIVE_TAB
        elif qp_mode.lower() == "send":
            st.session_state["nav_mode"] = SEND_TAB

    st.session_state.setdefault("nav_mode", SEND_TAB)


@st.dialog("Privacy & Security Notice")
def show_privacy_dialog(local_mode: bool) -> None:
    if local_mode:
        st.markdown(
            """
            **Local Network Mode**
            - **Storage:** Files and notes are stored temporarily on this device inside `.transfers/`.
            - **Retention:** Items are automatically removed when their timer expires (5–60 min), when you click **Stop Sharing**, or immediately after download in **1-time mode**.
            - **Transport & Encryption:** Over local HTTP Wi-Fi, traffic is unencrypted on your LAN and files are stored unencrypted on disk. Add an **optional password** before sending sensitive content.
            - **Brute-force protection:** Invalid key lookups and password guesses are rate-limited server-side.
            """
        )
    else:
        st.markdown(
            """
            **Cloud-Hosted Mode**
            - **Storage:** Uploaded files and notes are stored temporarily on the hosting server's ephemeral disk — **not** purely on your local device.
            - **Retention:** Transfers auto-delete after their expiry timer (5–60 min), on **Stop Sharing**, or immediately after download in **1-time mode**.
            - **Encryption:** Network transit uses **HTTPS**. Files on server disk are **not** end-to-end encrypted; avoid uploading confidential or regulated data without adding a strong **optional password** (or run Local Share on your own machine).
            - **Keys & Links:** Share URLs embed the 6-digit key, so treat share links like passwords. Direct Send uses a private receiver session token plus server-side rate limiting against guessing.
            - **Receiver Safety:** Files are not scanned for malware and sender identity is not verified. Only download from people you trust.
            """
        )


@st.dialog("How Local Share Works")
def show_help_dialog(local_mode: bool) -> None:
    st.markdown(
        """
        **1. Send with a 6-Digit Key or QR**
        - Choose files (or type a note), pick an expiry time, and optionally add a password or 1-time delete.
        - Share the generated **6-digit key**, **QR code**, or **link** with your receiver.

        **2. Two-Way Receive (QR / Key Exchange)**
        - Open **Receive** on the destination device to show a live **Receive Key** and **QR code**.
        - Scan the QR or enter that key on the sender's **Send** screen to deliver files directly onto the receiver's screen.
        """
    )
    if local_mode:
        st.caption("Tip: Keep both devices on the same Wi-Fi network when running locally.")
    else:
        st.caption("Tip: Both devices just need internet access to open the HTTPS link.")


def render_header(base_url: str, local_mode: bool) -> None:
    col_title, col_net = st.columns([3.2, 1.3], vertical_alignment="center")
    with col_title:
        subtitle = (
            "Fast local file & note sharing over Wi-Fi via 6-digit key or QR code"
            if local_mode
            else "Fast temporary file & note sharing via 6-digit key or QR code"
        )
        st.markdown(
            f'<p class="ls-brand-title">Local Share</p><p class="ls-brand-sub">{subtitle}</p>',
            unsafe_allow_html=True,
        )
    with col_net:
        with st.popover("📱 Connect Device", width="stretch"):
            st.markdown("**Open on another device**")
            if local_mode:
                st.caption("Connect both devices to the same Wi-Fi network and scan or open:")
            else:
                st.caption("Scan this QR code or open the HTTPS address below on any device:")

            qr_bytes = generate_qr_png_bytes(f"{base_url}/")
            st.image(qr_bytes, width=200, alt=f"QR code to open {base_url}")
            st.markdown(f'<div class="ls-url-box">{html.escape(base_url)}</div>', unsafe_allow_html=True)
            render_copy_button(base_url, "📋 Copy Address", key="copy_connect_addr")

            if local_mode:
                local_ips = get_cached_local_ips()
                if len(local_ips) > 1:
                    selected_ip = st.selectbox(
                        "Network interface IP",
                        options=local_ips,
                        index=0,
                        help="Switch if you have multiple network adapters (e.g. Wi-Fi vs VPN).",
                    )
                    if st.button("Use selected IP", width="stretch", key="use_selected_ip_btn"):
                        st.session_state["override_lan_ip"] = selected_ip
                        st.session_state["custom_host_error"] = None
                        st.rerun()

                with st.form("custom_host_form", border=False):
                    custom_host_raw = st.text_input(
                        "Custom IP or Host (optional)",
                        value=st.session_state.get("override_lan_ip", ""),
                        placeholder="e.g. 192.168.1.42 or share.local",
                    )
                    c_apply, c_reset = st.columns(2)
                    with c_apply:
                        apply_host = st.form_submit_button("Apply Host", width="stretch")
                    with c_reset:
                        reset_host = st.form_submit_button("Reset", width="stretch")

                    if reset_host:
                        st.session_state["override_lan_ip"] = ""
                        st.session_state["custom_host_error"] = None
                        st.rerun()
                    elif apply_host:
                        normalized, err = validate_custom_host(custom_host_raw)
                        if err:
                            st.session_state["custom_host_error"] = err
                        else:
                            st.session_state["override_lan_ip"] = normalized or ""
                            st.session_state["custom_host_error"] = None
                            st.rerun()

                if st.session_state.get("custom_host_error"):
                    st.error(st.session_state["custom_host_error"])

    if not local_mode:
        st.markdown(
            '<div class="ls-notice">'
            "☁️ <strong>Cloud-hosted mode:</strong> Files &amp; notes are temporarily stored on this server until expiry "
            "(HTTPS in transit; not E2E encrypted at rest). Add an optional password for sensitive shares."
            "</div>",
            unsafe_allow_html=True,
        )
    elif st.session_state.get("override_lan_ip"):
        ov = html.escape(st.session_state["override_lan_ip"])
        b_col1, b_col2 = st.columns([3.8, 1.0], vertical_alignment="center")
        with b_col1:
            st.warning(f"QR codes and share links are currently using custom host `{ov}`.")
        with b_col2:
            if st.button("Reset", key="reset_override_banner", width="stretch"):
                st.session_state["override_lan_ip"] = ""
                st.session_state["custom_host_error"] = None
                st.rerun()


def render_note_card(note_text: str, key_suffix: str, title: str = "Attached Note") -> None:
    """Render an attached note with wrapping text and a Copy button with visible feedback."""
    st.markdown(f"**{title}**")
    st.markdown(f'<div class="ls-note-box">{html.escape(note_text)}</div>', unsafe_allow_html=True)
    render_copy_button(note_text, "📋 Copy Note", key=f"copy_note_{key_suffix}")


def render_password_unlock(store: TransferStore, key: str, context_prefix: str) -> bool:
    """Prompt for transfer password if locked; return True once unlocked in session."""
    unlocked: set[str] = st.session_state["unlocked_keys"]
    if key in unlocked:
        return True

    st.info("🔒 This transfer is protected by a password.")
    with st.form(f"unlock_form_{context_prefix}_{key}", border=False):
        c_pwd, c_sub = st.columns([3.0, 1.2], vertical_alignment="bottom")
        with c_pwd:
            entered = st.text_input(
                "Transfer password",
                type="password",
                placeholder="Enter password to unlock",
                label_visibility="collapsed",
                key=f"pwd_input_{context_prefix}_{key}",
            )
        with c_sub:
            submitted = st.form_submit_button("Unlock", type="primary", width="stretch")

    if submitted:
        try:
            if store.verify_transfer_password(key, entered):
                unlocked.add(key)
                st.session_state["unlocked_keys"] = unlocked
                st.rerun()
        except (AuthError, RateLimitError, KeyError) as exc:
            st.error(str(exc))

    return False


def render_transfer_downloads(
    store: TransferStore,
    record: TransferRecord,
    context_prefix: str,
    receiver_token: str | None = None,
) -> None:
    """Render ready-to-download files and optional text note for an unlocked transfer."""
    pills_html = [
        '<span class="ls-pill ls-pill-green">✓ Ready</span>',
        f'<span class="ls-pill">⏱ Expires in {format_countdown(record.remaining_seconds)}</span>',
    ]
    if record.files:
        pills_html.append(
            f'<span class="ls-pill">{len(record.files)} file{"s" if len(record.files) != 1 else ""} · '
            f"{format_size(record.total_size)}</span>"
        )
    if record.has_password:
        pills_html.append('<span class="ls-pill ls-pill-amber">🔒 Unlocked</span>')
    if record.one_time:
        pills_html.append('<span class="ls-pill ls-pill-blue">1-time download</span>')
    st.markdown(f'<div class="ls-pill-row">{"".join(pills_html)}</div>', unsafe_allow_html=True)

    if record.files:
        st.caption("⚠️ Only download files from senders you trust — files are not scanned for malware.")

    if record.note:
        render_note_card(record.note, key_suffix=f"{context_prefix}_{record.key}")

    if record.one_time and record.files:
        st.caption("🔥 1-time mode: files are deleted from the server once downloaded.")

    if len(record.files) > 1:
        zip_name = f"local-share-{record.key}.zip"

        def _load_zip(k: str = record.key, tok: str | None = receiver_token) -> bytes:
            return store.get_zip_bytes(k, record_download=True, receiver_token=tok)

        st.download_button(
            label=f"⬇  Download All as ZIP ({format_size(record.total_size)})",
            data=_load_zip,
            file_name=zip_name,
            mime="application/zip",
            type="primary",
            on_click="ignore",
            width="stretch",
            key=f"{context_prefix}_zip_{record.key}",
        )
        st.caption("Or download individual files:")

    for idx, finfo in enumerate(record.files):
        icon = get_file_icon(finfo.name)
        is_single = len(record.files) == 1
        safe_name = html.escape(finfo.name)

        def _load_single(
            k: str = record.key,
            fname: str = finfo.name,
            tok: str | None = receiver_token,
        ) -> bytes:
            return store.get_file_bytes(k, fname, record_download=True, receiver_token=tok)

        if is_single:
            st.markdown(
                f'<div class="ls-file-row">'
                f'<span class="ls-file-name">{icon} {safe_name}</span>'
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
                on_click="ignore",
                width="stretch",
                key=f"{context_prefix}_dl_{record.key}_{idx}",
            )
        else:
            c_info, c_btn = st.columns([3.2, 1.3], vertical_alignment="center")
            with c_info:
                st.markdown(
                    f'<div class="ls-file-row" style="margin-bottom:0;">'
                    f'<span class="ls-file-name">{icon} {safe_name}</span>'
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
                    on_click="ignore",
                    width="stretch",
                    key=f"{context_prefix}_dl_{record.key}_{idx}",
                )


def _record_first_view(store: TransferStore, record: TransferRecord) -> None:
    """Record a receiver view once per session without resetting expiry."""
    viewed: set[str] = st.session_state["viewed_keys"]
    if record.key not in viewed:
        viewed.add(record.key)
        st.session_state["viewed_keys"] = viewed
        store.mark_viewed(record.key)


@st.fragment(run_every=2)
def render_active_outgoing_card(base_url: str) -> None:
    """Live-updating card displaying key/QR, status (waiting/viewed/downloaded), and countdown."""
    store = get_store()
    active_key = st.session_state.get("active_sent_key")
    if not active_key:
        return

    record = store.get_transfer(active_key)
    if record is None:
        with st.container(border=True):
            if store.was_recently_consumed(active_key):
                st.success(f"Transfer **{format_key(active_key)}** was received and auto-deleted (1-time mode).")
            else:
                st.info(f"Transfer **{format_key(active_key)}** has expired or was cancelled.")
            if st.button("Start New Transfer", type="primary", key="clear_expired_sent"):
                st.session_state["active_sent_key"] = None
                st.rerun()
        return

    # Status pill accurately differentiates Waiting / Viewed / Downloaded
    if record.downloads > 0:
        status_badge = f'<span class="ls-pill ls-pill-green">✓ Downloaded {record.downloads}×</span>'
    elif record.views > 0 and not record.files:
        status_badge = f'<span class="ls-pill ls-pill-green">✓ Viewed by receiver ({record.views}×)</span>'
    elif record.views > 0:
        status_badge = f'<span class="ls-pill ls-pill-blue">👁 Opened ({record.views}×) · Not yet downloaded</span>'
    else:
        status_badge = '<span class="ls-pill ls-pill-blue">Waiting for receiver…</span>'

    timer_badge = f'<span class="ls-pill">⏱ {format_countdown(record.remaining_seconds)}</span>'
    summary_badge = (
        f'<span class="ls-pill">{len(record.files)} file{"s" if len(record.files) != 1 else ""} · '
        f"{format_size(record.total_size)}</span>"
        if record.files
        else '<span class="ls-pill">Text note</span>'
    )
    extra_badges = ""
    if record.has_password:
        extra_badges += '<span class="ls-pill ls-pill-amber">🔒 Password</span>'
    if record.one_time:
        extra_badges += '<span class="ls-pill">🔥 1-time</span>'

    # Private paired delivery card (Direct Send) — does NOT expose a public share URL/QR
    if record.direction == "pair":
        with st.container(border=True):
            st.markdown(f"#### ✅ Sent Directly to Receiver `{format_key(record.key)}`")
            st.caption(
                "Delivered privately to the paired Receive screen (cannot be opened via public key lookup)."
            )
            st.markdown(
                f'<div class="ls-pill-row">{status_badge}{timer_badge}{summary_badge}{extra_badges}</div>',
                unsafe_allow_html=True,
            )
            if record.note:
                with st.expander("Your attached note", expanded=not bool(record.files)):
                    st.markdown(f'<div class="ls-note-box">{html.escape(record.note)}</div>', unsafe_allow_html=True)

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
        return

    receive_url = build_share_url(base_url, key=record.key)
    qr_png = generate_qr_png_bytes(receive_url)

    with st.container(border=True):
        col_key, col_qr = st.columns([1.35, 1.0], gap="medium", vertical_alignment="center")

        with col_key:
            st.markdown('<div class="ls-key-label">6-Digit Share Key</div>', unsafe_allow_html=True)
            st.markdown(f'<div class="ls-key-box">{format_key(record.key)}</div>', unsafe_allow_html=True)
            render_copy_button(record.key, "📋 Copy 6-Digit Key", key=f"copy_share_key_{record.key}")

            st.markdown(
                f'<div class="ls-pill-row">{status_badge}{timer_badge}{summary_badge}{extra_badges}</div>',
                unsafe_allow_html=True,
            )

            if record.note:
                with st.expander("Attached note sent", expanded=not bool(record.files)):
                    st.markdown(
                        f'<div class="ls-note-box">{html.escape(record.note)}</div>',
                        unsafe_allow_html=True,
                    )

            st.caption("Share link (contains the key):")
            st.markdown(f'<div class="ls-url-box">{html.escape(receive_url)}</div>', unsafe_allow_html=True)
            render_copy_button(receive_url, "📋 Copy Share Link", key=f"copy_share_link_{record.key}")
            if not record.has_password:
                st.caption("Tip: anyone with this link or key can open the transfer until it expires.")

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
                '<div style="text-align:center;"><div class="ls-key-label">Scan QR to Receive</div></div>',
                unsafe_allow_html=True,
            )
            _, qr_center, _ = st.columns([0.1, 1.8, 0.1])
            with qr_center:
                st.image(
                    qr_png,
                    width="stretch",
                    alt=f"QR code for transfer key {format_key(record.key)}",
                )
            with st.popover("🔍 Enlarge QR", width="stretch"):
                st.image(
                    qr_png,
                    width=300,
                    alt=f"Enlarged QR code for transfer key {format_key(record.key)}",
                )
            st.markdown(
                '<p class="ls-muted" style="text-align:center; margin-top:0.2rem;">'
                "Point your phone camera at the QR code to open & download."
                "</p>",
                unsafe_allow_html=True,
            )


def render_send_section(base_url: str, local_mode: bool) -> None:
    store = get_store()
    paired_key = st.session_state.get("paired_target_key", "").strip()

    if st.session_state.get("pair_link_error"):
        st.error(st.session_state["pair_link_error"])

    if st.session_state.get("active_sent_key"):
        render_active_outgoing_card(base_url)

    with st.container(border=True):
        if paired_key:
            target_rec = store.get_transfer(paired_key)
            if target_rec is not None and target_rec.direction == "pair" and target_rec.status == "waiting":
                pcol1, pcol2 = st.columns([3.4, 1.1], vertical_alignment="center")
                with pcol1:
                    st.info(
                        f"🔗 **Paired with Receiver `{format_key(paired_key)}`** — "
                        "add files or a note below to send straight to that screen."
                    )
                with pcol2:
                    if st.button("Unpair", width="stretch"):
                        st.session_state["paired_target_key"] = ""
                        st.session_state["pair_link_error"] = None
                        st.session_state["uploader_nonce"] += 1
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
        )
        size_note = (
            "Drag & drop one or multiple files (up to 1 GB per file), or send a text note below."
            if local_mode
            else "Drag & drop files (max 1 GB app limit; cloud proxy limits may be lower), or send a text note below."
        )
        st.caption(size_note)

        col_exp, col_pair_in = st.columns([1.1, 1.9], vertical_alignment="bottom")
        with col_exp:
            expiry_label = st.selectbox(
                "Expires after",
                options=list(EXPIRY_OPTIONS.keys()),
                index=1,  # Default: 10 minutes
            )
        with col_pair_in:
            manual_receiver_key = st.text_input(
                "Receiver's 6-digit key (optional key exchange)",
                value=format_key(paired_key) if paired_key else "",
                placeholder="Blank = new key, or enter e.g. 739 201",
                key=f"manual_pair_{st.session_state.uploader_nonce}",
            )

        effective_target_raw = manual_receiver_key.strip() or paired_key
        parsed_target: str | None = None
        target_key_valid = True
        if effective_target_raw:
            parsed_target, kind = parse_key_input(effective_target_raw)
            # Reject pasted ?key= share links in the receiver-pairing field
            if not parsed_target or ("key=" in effective_target_raw and kind == "key"):
                target_key_valid = False
                st.error(
                    "Enter a valid 6-digit receiver key (for example `739 201`), or leave blank to generate a new key."
                )

        col_opt, col_pwd = st.columns([1.1, 1.9], vertical_alignment="center")
        with col_opt:
            one_time = st.checkbox(
                "Delete after download",
                value=False,
                help="Automatically delete files or note from the server once received.",
            )
        with col_pwd:
            share_password = st.text_input(
                "Optional password",
                type="password",
                max_chars=128,
                placeholder="Optional password to lock this transfer",
                label_visibility="collapsed",
                key=f"pwd_{st.session_state.uploader_nonce}",
            )

        note_text = st.text_area(
            "Optional note or text snippet",
            max_chars=MAX_NOTE_LENGTH,
            height=84,
            placeholder=f"Add an optional note, URL, or multiline snippet (up to {MAX_NOTE_LENGTH:,} chars)…",
            key=f"note_{st.session_state.uploader_nonce}",
        )

        has_content = bool(uploaded_files) or bool(note_text.strip())
        can_submit = has_content and target_key_valid

        if effective_target_raw:
            btn_label = (
                f"Send Directly to {format_key(parsed_target)}"
                if target_key_valid and parsed_target
                else "Send Directly"
            )
        else:
            btn_label = "Send & Generate 6-Digit Key"

        if not has_content:
            st.caption("Select at least one file or enter a note above to enable sending.")

        if st.button(btn_label, type="primary", width="stretch", disabled=not can_submit):
            payloads = [
                FilePayload(name=uf.name, data=uf, mime=uf.type or None)
                for uf in (uploaded_files or [])
            ]
            ttl = EXPIRY_OPTIONS[expiry_label]

            if effective_target_raw:
                try:
                    record = store.fulfill_receive_session(
                        key=parsed_target or "",
                        payloads=payloads,
                        ttl_seconds=ttl,
                        one_time=one_time,
                        note=note_text,
                        password=share_password,
                        client_id=get_client_id(),
                    )
                except RateLimitError as exc:
                    st.error(str(exc))
                    return
                except (KeyError, ValueError) as exc:
                    msg = (
                        f"Receiver key `{format_key(parsed_target or '')}` was not found or expired. "
                        "Check the key on the receiving screen and try again."
                        if isinstance(exc, KeyError)
                        else str(exc)
                    )
                    st.error(msg)
                    return

                st.session_state["paired_target_key"] = ""
                st.session_state["pair_link_error"] = None
                st.session_state["uploader_nonce"] += 1
                st.session_state["active_sent_key"] = record.key
                if record.key not in st.session_state["my_sent_keys"]:
                    st.session_state["my_sent_keys"].insert(0, record.key)
                st.query_params.clear()
                st.session_state["pending_toast"] = f"Sent to receiver {format_key(record.key)}!"
                st.rerun()
            else:
                try:
                    record = store.create_transfer(
                        payloads=payloads,
                        ttl_seconds=ttl,
                        one_time=one_time,
                        note=note_text,
                        password=share_password,
                    )
                except ValueError as exc:
                    st.error(str(exc))
                    return
                st.session_state["pair_link_error"] = None
                st.session_state["active_sent_key"] = record.key
                st.session_state["my_sent_keys"].insert(0, record.key)
                st.session_state["uploader_nonce"] += 1
                st.rerun()

    other_keys = [
        k
        for k in st.session_state.get("my_sent_keys", [])
        if k != st.session_state.get("active_sent_key") and store.get_transfer(k) is not None
    ]
    if other_keys:
        expander_label = (
            f"Your other active transfers ({len(other_keys)})"
            if st.session_state.get("active_sent_key")
            else f"Your active transfers ({len(other_keys)})"
        )
        with st.expander(expander_label):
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
                    kind_tag = "Direct" if rec.direction == "pair" else "Share"
                    st.markdown(
                        f"**`{format_key(rec.key)}`** ({kind_tag}) — {label_summary} · "
                        f"`{format_countdown(rec.remaining_seconds)}` left"
                    )
                with c2:
                    view_btn_label = "View Status" if rec.direction == "pair" else "View QR & Key"
                    if st.button(view_btn_label, key=f"focus_{rec.key}", width="stretch"):
                        st.session_state["active_sent_key"] = rec.key
                        st.rerun()
                with c3:
                    if st.button("Delete", key=f"del_hist_{rec.key}", width="stretch"):
                        store.delete_transfer(rec.key)
                        st.session_state["my_sent_keys"].remove(rec.key)
                        st.rerun()


def _create_receive_session_in_state(ttl_seconds: int) -> TransferRecord:
    store = get_store()
    rec = store.create_receive_session(ttl_seconds=ttl_seconds)
    st.session_state["receive_pair_key"] = rec.key
    tokens: dict[str, str] = st.session_state.get("receive_tokens", {})
    tokens[rec.key] = rec.receiver_token
    st.session_state["receive_tokens"] = tokens
    return rec


def _start_fresh_receive_session(delete_old_key: str | None = None) -> None:
    """Callback to switch the Receive QR card to a fresh waiting session."""
    store = get_store()
    if delete_old_key:
        store.delete_transfer(delete_old_key)
    ttl_label = st.session_state.get("receive_ttl_label", "10 minutes")
    ttl_seconds = EXPIRY_OPTIONS.get(ttl_label, 600)
    _create_receive_session_in_state(ttl_seconds)


@st.fragment(run_every=1.5)
def _render_waiting_receive_fragment(base_url: str, pair_key: str) -> None:
    """Poll while waiting for a sender to upload into this receive session."""
    store = get_store()
    record = store.get_transfer(pair_key)
    if record is None or record.status == "ready":
        st.rerun()
        return

    pair_url = build_share_url(base_url, pair=record.key)
    qr_png = generate_qr_png_bytes(pair_url)

    with st.container(border=True):
        col_info, col_qr = st.columns([1.35, 1.0], gap="medium", vertical_alignment="center")
        with col_info:
            st.markdown("#### 📱 Receive via QR or Key Exchange")
            st.caption(
                "Scan this QR code on the sending device — or enter this 6-digit Receive Key "
                "in the sender's **Send** tab — to push files directly here."
            )
            st.markdown('<div class="ls-key-label">Your Receive Key</div>', unsafe_allow_html=True)
            st.markdown(f'<div class="ls-key-box-sm">{format_key(record.key)}</div>', unsafe_allow_html=True)
            render_copy_button(record.key, "📋 Copy Receive Key", key=f"copy_pair_key_{record.key}")

            st.markdown(
                f'<div class="ls-pill-row">'
                f'<span class="ls-pill ls-pill-blue">Waiting for sender…</span>'
                f'<span class="ls-pill">⏱ {format_countdown(record.remaining_seconds)}</span>'
                f"</div>",
                unsafe_allow_html=True,
            )

            c_ttl, c_ref = st.columns([1.2, 1.4], vertical_alignment="bottom")
            with c_ttl:
                st.selectbox(
                    "New key valid for",
                    options=list(EXPIRY_OPTIONS.keys()),
                    key="receive_ttl_label",
                )
            with c_ref:
                st.button(
                    "Refresh QR / New Key",
                    key=f"refresh_pair_{record.key}",
                    on_click=_start_fresh_receive_session,
                    kwargs={"delete_old_key": record.key},
                    width="stretch",
                )
            st.caption(
                "Note: refreshing cancels the current key if already shared. Sender's expiry applies once files arrive."
            )

        with col_qr:
            _, qr_mid, _ = st.columns([0.1, 1.8, 0.1])
            with qr_mid:
                st.image(
                    qr_png,
                    width="stretch",
                    alt=f"QR code to send files to Receive Key {format_key(record.key)}",
                )
            with st.popover("🔍 Enlarge QR", width="stretch"):
                st.image(
                    qr_png,
                    width=300,
                    alt=f"Enlarged QR code for Receive Key {format_key(record.key)}",
                )
            st.markdown(
                '<p class="ls-muted" style="text-align:center; margin-top:0.2rem;">'
                "Scan on phone to send files straight to this screen"
                "</p>",
                unsafe_allow_html=True,
            )


def render_qr_receive_pairing_card(base_url: str) -> None:
    """QR + 6-digit Receive Key section: scan from another device to push files directly here."""
    store = get_store()
    pair_key = st.session_state.get("receive_pair_key")
    tokens: dict[str, str] = st.session_state.get("receive_tokens", {})
    pair_token = tokens.get(pair_key) if pair_key else None
    record = store.get_transfer(pair_key) if pair_key else None

    if record is None:
        if pair_key and store.was_recently_consumed(pair_key, receiver_token=pair_token):
            with st.container(border=True):
                st.success("Download complete! One-time transfer was automatically cleared.")
                st.button(
                    "Generate New Receive QR",
                    type="primary",
                    key="reset_after_consume",
                    on_click=_start_fresh_receive_session,
                )
            return

        ttl_seconds = EXPIRY_OPTIONS.get(st.session_state.get("receive_ttl_label", "10 minutes"), 600)
        record = _create_receive_session_in_state(ttl_seconds)
        pair_token = record.receiver_token

    if record.status == "ready":
        # Clear any stale lookup errors above when an incoming direct transfer arrives
        st.session_state["receive_lookup_error"] = None
        if st.session_state.get("active_receive_key"):
            active_rec = store.get_transfer(st.session_state["active_receive_key"])
            if active_rec is None:
                st.session_state["active_receive_key"] = None

        with st.container(border=True):
            head_l, head_r = st.columns([3.0, 1.3], vertical_alignment="center")
            with head_l:
                st.markdown(f"#### ⬇️ Incoming Transfer (`{format_key(record.key)}`)")
            with head_r:
                st.button(
                    "Receive Another",
                    width="stretch",
                    key=f"recv_next_{record.key}",
                    on_click=_start_fresh_receive_session,
                )

            if record.has_password and not render_password_unlock(store, record.key, context_prefix="pair_recv"):
                return

            _record_first_view(store, record)

            if record.one_time and not record.files:
                cached_note = st.session_state["revealed_notes"].setdefault(record.key, record.note)
                store.consume_note_if_one_time(record.key)
                st.success("🔥 1-time note revealed and deleted from server.")
                render_note_card(cached_note, key_suffix=f"pair_note_{record.key}")
                return

            render_transfer_downloads(
                store,
                record,
                context_prefix="pair_recv",
                receiver_token=pair_token,
            )
        return

    _render_waiting_receive_fragment(base_url, record.key)


def render_receive_section(base_url: str) -> None:
    store = get_store()
    tokens: dict[str, str] = st.session_state.get("receive_tokens", {})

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

        pending_key = st.session_state.pop("pending_deep_link_key", None)
        trigger_key: str | None = None

        if submitted:
            parsed_key, kind = parse_key_input(raw_input)
            if not parsed_key:
                st.session_state["receive_lookup_error"] = (
                    "Enter a valid 6-digit key (for example `482 910`) or paste a share link."
                )
                # Keep previously displayed valid transfer intact if user only mistyped
                prev_key = st.session_state.get("active_receive_key")
                if prev_key and store.get_transfer(prev_key) is None:
                    st.session_state["active_receive_key"] = None
            elif kind == "pair":
                st.session_state["receive_lookup_error"] = None
                st.session_state["paired_target_key"] = parsed_key
                st.session_state["nav_mode"] = SEND_TAB
                st.rerun()
            else:
                trigger_key = parsed_key
        elif pending_key:
            trigger_key = pending_key

        if trigger_key:
            try:
                found = store.lookup_transfer(
                    trigger_key,
                    client_id=get_client_id(),
                    receiver_token=tokens.get(trigger_key),
                )
            except RateLimitError as exc:
                st.session_state["receive_lookup_error"] = str(exc)
                st.session_state["active_receive_key"] = None
            except AccessDeniedError as exc:
                st.session_state["receive_lookup_error"] = str(exc)
                st.session_state["active_receive_key"] = None
            else:
                if found is None:
                    if store.was_recently_consumed(trigger_key, receiver_token=tokens.get(trigger_key)):
                        st.session_state["receive_lookup_error"] = None
                        st.session_state["active_receive_key"] = trigger_key
                    else:
                        st.session_state["receive_lookup_error"] = (
                            f"No active transfer found for key **{format_key(trigger_key)}** — "
                            "it may have expired or been deleted."
                        )
                        st.session_state["active_receive_key"] = None
                else:
                    st.session_state["receive_lookup_error"] = None
                    st.session_state["active_receive_key"] = trigger_key

        if st.session_state.get("receive_lookup_error"):
            st.error(st.session_state["receive_lookup_error"])

        lookup_key = st.session_state.get("active_receive_key")
        if lookup_key:
            rec_token = tokens.get(lookup_key)
            record = store.get_transfer(lookup_key)

            # Enforce private paired access across reruns
            if (
                record is not None
                and record.direction == "pair"
                and record.status == "ready"
                and record.receiver_token
                and rec_token != record.receiver_token
            ):
                st.error(
                    "This transfer was delivered privately to a paired Receive screen and cannot be opened via public key lookup."
                )
                st.session_state["active_receive_key"] = None
            elif record is None:
                if lookup_key in st.session_state.get("revealed_notes", {}):
                    st.divider()
                    st.success("🔥 1-time note revealed and deleted from server.")
                    render_note_card(
                        st.session_state["revealed_notes"][lookup_key],
                        key_suffix=f"revealed_{lookup_key}",
                    )
                elif store.was_recently_consumed(lookup_key, receiver_token=rec_token):
                    st.success(
                        f"Download complete! One-time transfer **{format_key(lookup_key)}** has been cleared."
                    )
                else:
                    st.error(
                        f"No active transfer found for key **{format_key(lookup_key)}** — "
                        "it may have expired or been deleted."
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
                if not record.has_password or render_password_unlock(store, record.key, context_prefix="key_recv"):
                    _record_first_view(store, record)
                    if record.one_time and not record.files:
                        cached_note = st.session_state["revealed_notes"].setdefault(record.key, record.note)
                        store.consume_note_if_one_time(record.key)
                        st.success("🔥 1-time note revealed and deleted from server.")
                        render_note_card(cached_note, key_suffix=f"one_time_note_{record.key}")
                    else:
                        render_transfer_downloads(
                            store,
                            record,
                            context_prefix="key_recv",
                            receiver_token=rec_token,
                        )

    render_qr_receive_pairing_card(base_url)


def render_footer(local_mode: bool) -> None:
    st.write("")
    f_info, f_priv, f_help = st.columns([2.6, 1.3, 1.1], vertical_alignment="center")
    with f_info:
        mode_text = "🏠 Local Wi-Fi Mode" if local_mode else "☁️ Cloud Server Mode"
        st.caption(f"Local Share · {mode_text} · Transfers auto-expire")
    with f_priv:
        if st.button("Privacy & Security", width="stretch", key="open_privacy_dialog"):
            show_privacy_dialog(local_mode)
    with f_help:
        if st.button("How it works", width="stretch", key="open_help_dialog"):
            show_help_dialog(local_mode)


def main() -> None:
    st.set_page_config(
        page_title="Local Share",
        page_icon="⚡",
        layout="centered",
        initial_sidebar_state="collapsed",
        menu_items=None,
    )
    inject_styles()
    init_session_state()

    pending_toast = st.session_state.pop("pending_toast", None)
    if pending_toast:
        st.toast(pending_toast, icon="✅")

    base_url, local_mode, _ = get_origin_context()
    render_header(base_url, local_mode)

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
        render_send_section(base_url, local_mode)

    render_footer(local_mode)


if __name__ == "__main__":
    main()
