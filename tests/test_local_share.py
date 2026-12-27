"""Automated tests for Local Share transfer engine, QR/key parsing, network utils, and Streamlit UI."""

from __future__ import annotations

import io
import time
import zipfile
from pathlib import Path

import pytest
from PIL import Image
from streamlit.testing.v1 import AppTest

from app import RECEIVE_TAB, SEND_TAB
from core.network import build_share_url, is_local_origin, resolve_base_url, validate_custom_host
from core.qr import format_key, generate_qr_png_bytes, parse_key_input
from core.store import (
    MAX_FAILED_LOOKUPS_PER_CLIENT,
    MAX_PASSWORD_FAILS_BEFORE_BURN,
    MAX_PASSWORD_FAILS_BEFORE_COOLDOWN,
    AccessDeniedError,
    AuthError,
    FilePayload,
    RateLimitError,
    TransferStore,
    deduplicate_filenames,
    format_countdown,
    format_size,
    sanitize_filename,
)


def test_filename_sanitization_and_dedup() -> None:
    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert sanitize_filename("..\\..\\secret:file?.txt") == "secret_file_.txt"
    assert sanitize_filename("   ") == "shared_file"

    names = deduplicate_filenames(["photo.jpg", "photo.jpg", "../photo.jpg", "notes.txt"])
    assert names == ["photo.jpg", "photo (1).jpg", "photo (2).jpg", "notes.txt"]


def test_key_parsing_and_formatting() -> None:
    assert format_key("482910") == "482 910"
    assert parse_key_input("482910") == ("482910", "key")
    assert parse_key_input(" 482 910 ") == ("482910", "key")
    assert parse_key_input("482-910") == ("482910", "key")
    assert parse_key_input("http://192.168.1.25:8501/?key=049182") == ("049182", "key")
    assert parse_key_input("https://local-share.streamlit.app/?pair=739201") == ("739201", "pair")
    assert parse_key_input("https://local-share.streamlit.app/#key=112233") == ("112233", "key")
    assert parse_key_input("https://local-share.streamlit.app/?key=abc") == (None, None)
    assert parse_key_input("12345") == (None, None)
    assert parse_key_input("abcdef") == (None, None)


def test_qr_code_generation() -> None:
    png_bytes = generate_qr_png_bytes("https://local-share.streamlit.app/?key=482910")
    assert png_bytes.startswith(b"\x89PNG")
    img = Image.open(io.BytesIO(png_bytes))
    assert img.size[0] > 100 and img.size[1] > 100


def test_network_url_resolution_and_host_validation() -> None:
    # Public HTTPS Streamlit Cloud origin: must keep https and omit :8501
    cloud_url = resolve_base_url(
        browser_url="https://local-share.streamlit.app",
        host_header="local-share.streamlit.app",
        default_port=8501,
        override_ip="192.168.1.42",
    )
    assert cloud_url == "https://local-share.streamlit.app"

    cloud_via_headers = resolve_base_url(
        host_header="local-share.streamlit.app",
        forwarded_proto="https",
        default_port=8501,
        override_ip="not a host!! <script>",
    )
    assert cloud_via_headers == "https://local-share.streamlit.app"

    # Local LAN / localhost resolution & override
    url = resolve_base_url(host_header="192.168.1.55:8502", default_port=8501)
    assert url == "http://192.168.1.55:8502"

    overridden = resolve_base_url(host_header="localhost:8505", override_ip="10.0.0.12")
    assert overridden == "http://10.0.0.12:8505"

    # Invalid custom hosts are rejected and never injected
    ignored_bad = resolve_base_url(host_header="localhost:8505", override_ip="not a host!! <script>")
    assert "<script>" not in ignored_bad
    assert "not a host" not in ignored_bad

    assert validate_custom_host("not a host!! <script>")[1] is not None
    assert validate_custom_host("javascript:alert(1)")[1] is not None
    assert validate_custom_host("192.168.1.1/admin?x=1")[1] is not None
    assert validate_custom_host("999.999.1.1")[1] is not None
    assert validate_custom_host("0.0.0.0")[1] is not None
    assert validate_custom_host("192.168.1.42") == ("192.168.1.42", None)
    assert validate_custom_host("share.local:8502") == ("share.local:8502", None)
    assert validate_custom_host("http://192.168.1.42:8501") == ("http://192.168.1.42:8501", None)

    assert is_local_origin("http://localhost:8501") is True
    assert is_local_origin("http://192.168.1.5:8501") is True
    assert is_local_origin("https://local-share.streamlit.app") is False

    share_link = build_share_url("https://local-share.streamlit.app", key="482910")
    assert share_link == "https://local-share.streamlit.app/?key=482910"


def test_store_create_download_and_zip(tmp_path: Path) -> None:
    store = TransferStore(tmp_path / "transfers")
    rec = store.create_transfer(
        payloads=[
            FilePayload(name="hello.txt", data=b"Hello LAN!"),
            FilePayload(name="hello.txt", data=io.BytesIO(b"Second file")),
        ],
        ttl_seconds=300,
        note="Quick test batch",
    )

    assert len(rec.key) == 6 and rec.key.isdigit()
    assert rec.status == "ready"
    assert len(rec.files) == 2
    assert [f.name for f in rec.files] == ["hello.txt", "hello (1).txt"]

    original_expiry = rec.expires_at
    store.mark_viewed(rec.key)
    b1 = store.get_file_bytes(rec.key, "hello.txt")
    assert b1 == b"Hello LAN!"
    after_dl = store.get_transfer(rec.key)
    assert after_dl is not None
    assert after_dl.views == 1
    assert after_dl.downloads == 1
    assert after_dl.expires_at == original_expiry  # Expiry is never extended by views/downloads

    zip_bytes = store.get_zip_bytes(rec.key)
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        assert sorted(zf.namelist()) == ["hello (1).txt", "hello.txt"]
        assert zf.read("hello (1).txt") == b"Second file"

    after_zip = store.get_transfer(rec.key)
    assert after_zip is not None
    assert after_zip.downloads == 2
    assert after_zip.expires_at == original_expiry


def test_store_one_time_burn_and_expiry(tmp_path: Path) -> None:
    store = TransferStore(tmp_path / "transfers")
    rec = store.create_transfer(
        payloads=[FilePayload(name="secret.txt", data=b"top-secret")],
        ttl_seconds=300,
        one_time=True,
    )
    data = store.get_file_bytes(rec.key, "secret.txt")
    assert data == b"top-secret"
    assert store.get_transfer(rec.key) is None
    assert store.was_recently_consumed(rec.key) is True

    # Note-only 1-time transfer also burns when revealed
    note_rec = store.create_transfer(payloads=[], ttl_seconds=300, one_time=True, note="one-time secret")
    assert store.consume_note_if_one_time(note_rec.key) is True
    assert store.get_transfer(note_rec.key) is None
    assert store.was_recently_consumed(note_rec.key) is True

    # Expiry check
    rec2 = store.create_transfer(
        payloads=[FilePayload(name="temp.bin", data=b"1234")],
        ttl_seconds=30,
    )
    rec2.expires_at = time.time() - 1
    store._write_record(rec2)
    assert store.get_transfer(rec2.key) is None


def test_store_password_and_rate_limiting(tmp_path: Path) -> None:
    store = TransferStore(tmp_path / "transfers")
    rec = store.create_transfer(
        payloads=[],
        note="Protected message",
        password="correct-horse-battery",
    )
    assert rec.has_password is True
    assert "correct-horse-battery" not in (tmp_path / "transfers" / rec.key / "metadata.json").read_text()

    # Wrong attempts trigger cooldown, then delete transfer
    for _ in range(MAX_PASSWORD_FAILS_BEFORE_COOLDOWN - 1):
        with pytest.raises(AuthError):
            store.verify_transfer_password(rec.key, "wrong")

    with pytest.raises(RateLimitError):
        store.verify_transfer_password(rec.key, "wrong")

    # Simulate cooldown elapsed, exhaust remaining attempts until burn
    locked_rec = store.get_transfer(rec.key)
    assert locked_rec is not None
    locked_rec.password_locked_until = time.time() - 1
    store._write_record(locked_rec)

    remaining_before_burn = MAX_PASSWORD_FAILS_BEFORE_BURN - MAX_PASSWORD_FAILS_BEFORE_COOLDOWN
    for i in range(remaining_before_burn):
        if i == remaining_before_burn - 1:
            with pytest.raises(AuthError) as exc_info:
                store.verify_transfer_password(rec.key, "still-wrong")
            assert exc_info.value.remaining_attempts == 0
        else:
            with pytest.raises(AuthError):
                store.verify_transfer_password(rec.key, "still-wrong")

    assert store.get_transfer(rec.key) is None

    # Lookup rate limiting per client
    for _ in range(MAX_FAILED_LOOKUPS_PER_CLIENT):
        assert store.lookup_transfer("999999", client_id="ip:1.2.3.4") is None
    with pytest.raises(RateLimitError):
        store.lookup_transfer("999998", client_id="ip:1.2.3.4")


def test_two_way_receive_session_pairing_and_privacy(tmp_path: Path) -> None:
    store = TransferStore(tmp_path / "transfers")
    # Regular send key cannot be hijacked via fulfill_receive_session
    normal = store.create_transfer(payloads=[], note="Cannot overwrite me")
    with pytest.raises(KeyError):
        store.fulfill_receive_session(normal.key, payloads=[], note="Hijack")
    assert store.get_transfer(normal.key).note == "Cannot overwrite me"

    waiting = store.create_receive_session(ttl_seconds=300)
    assert waiting.status == "waiting"
    assert waiting.receiver_token

    fulfilled = store.fulfill_receive_session(
        key=waiting.key,
        payloads=[FilePayload(name="phone_photo.jpg", data=b"\xff\xd8\xff\xe0fakejpeg")],
        note="Sent from phone",
    )
    assert fulfilled.key == waiting.key
    assert fulfilled.status == "ready"
    assert len(fulfilled.files) == 1

    # Public lookup without receiver_token is denied
    with pytest.raises(AccessDeniedError):
        store.lookup_transfer(waiting.key, client_id="ip:other")

    # Paired receiver lookup with matching receiver_token succeeds
    allowed = store.lookup_transfer(waiting.key, client_id="ip:recv", receiver_token=waiting.receiver_token)
    assert allowed is not None
    assert store.get_file_bytes(
        waiting.key,
        "phone_photo.jpg",
        receiver_token=waiting.receiver_token,
    ).startswith(b"\xff\xd8")


def test_format_helpers() -> None:
    assert format_size(512) == "512 B"
    assert format_size(2048) == "2.00 KB"
    assert format_countdown(595) == "09:55"


def test_streamlit_ui_flows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import streamlit as st

    ui_storage = tmp_path / "ui_transfers"
    monkeypatch.setenv("LOCAL_SHARE_STORAGE_DIR", str(ui_storage))
    st.cache_resource.clear()

    app_path = str(Path(__file__).resolve().parents[1] / "app.py")

    # 1. Initial Send view + inline validation on invalid receiver key
    at = AppTest.from_file(app_path, default_timeout=15).run()
    assert not at.exception
    assert at.segmented_control(key="nav_mode").value == SEND_TAB

    at.text_area(key="note_0").set_value("Hello from test").run()
    at.text_input(key="manual_pair_0").set_value("abc-12").run()
    assert any("valid 6-digit receiver key" in err.value for err in at.error)
    send_btns = [b for b in at.button if "Send Directly" in b.label]
    assert send_btns and send_btns[0].disabled is True

    # Clear invalid receiver key -> send note-only share
    at.text_input(key="manual_pair_0").set_value("").run()
    send_btn = [b for b in at.button if b.label == "Send & Generate 6-Digit Key"][0]
    assert send_btn.disabled is False
    send_btn.click().run()
    assert not at.exception

    store_check = TransferStore(ui_storage)
    created = store_check.list_active_transfers()
    assert len(created) == 1
    share_key = created[0].key
    assert created[0].note == "Hello from test"

    # 2. Switch to Receive tab and verify clean render
    at.segmented_control(key="nav_mode").set_value(RECEIVE_TAB).run()
    assert not at.exception

    # 3. Invalid deep link (?key=abc) lands on Receive with inline validation error & prefill
    at_bad = AppTest.from_file(app_path, default_timeout=15)
    at_bad.query_params["key"] = "abc"
    at_bad.run()
    assert not at_bad.exception
    assert at_bad.segmented_control(key="nav_mode").value == RECEIVE_TAB
    assert at_bad.text_input(key="receive_input_box").value == "abc"
    assert any("valid 6-digit key" in err.value for err in at_bad.error)

    # 4. Valid deep link (?key=<share_key>) opens Receive, reveals note, and marks transfer viewed
    at_good = AppTest.from_file(app_path, default_timeout=15)
    at_good.query_params["key"] = share_key
    at_good.run()
    assert not at_good.exception
    assert at_good.segmented_control(key="nav_mode").value == RECEIVE_TAB
    updated = store_check.get_transfer(share_key)
    assert updated is not None
    assert updated.views == 1

    st.cache_resource.clear()
