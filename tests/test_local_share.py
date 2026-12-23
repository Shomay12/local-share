"""Automated tests for Local Share transfer engine, QR/key parsing, network utils, and Streamlit UI."""

from __future__ import annotations

import io
import time
import zipfile
from pathlib import Path

import pytest
from PIL import Image
from streamlit.testing.v1 import AppTest

from core.network import build_share_url, resolve_base_url
from core.qr import format_key, generate_qr_png_bytes, parse_key_input
from core.store import (
    FilePayload,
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
    assert parse_key_input("http://192.168.1.25:8501/?pair=739201") == ("739201", "pair")
    assert parse_key_input("12345") == (None, None)
    assert parse_key_input("abcdef") == (None, None)


def test_qr_code_generation() -> None:
    png_bytes = generate_qr_png_bytes("http://192.168.1.10:8501/?key=482910")
    assert png_bytes.startswith(b"\x89PNG")
    img = Image.open(io.BytesIO(png_bytes))
    assert img.size[0] > 100 and img.size[1] > 100


def test_network_url_resolution() -> None:
    url = resolve_base_url(host_header="192.168.1.55:8502", default_port=8501)
    assert url == "http://192.168.1.55:8502"

    overridden = resolve_base_url(host_header="localhost:8505", override_ip="10.0.0.12")
    assert overridden == "http://10.0.0.12:8505"

    share_link = build_share_url("http://192.168.1.55:8501", key="482910")
    assert share_link == "http://192.168.1.55:8501/?key=482910"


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

    b1 = store.get_file_bytes(rec.key, "hello.txt")
    assert b1 == b"Hello LAN!"
    assert store.get_transfer(rec.key).downloads == 1

    zip_bytes = store.get_zip_bytes(rec.key)
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        assert sorted(zf.namelist()) == ["hello (1).txt", "hello.txt"]
        assert zf.read("hello (1).txt") == b"Second file"

    assert store.get_transfer(rec.key).downloads == 2


def test_store_one_time_burn_and_expiry(tmp_path: Path) -> None:
    store = TransferStore(tmp_path / "transfers")
    rec = store.create_transfer(
        payloads=[FilePayload(name="secret.txt", data=b"top-secret")],
        ttl_seconds=300,
        one_time=True,
    )
    data = store.get_file_bytes(rec.key, "secret.txt")
    assert data == b"top-secret"
    # Should be burned immediately after single-file download
    assert store.get_transfer(rec.key) is None

    # Expiry check
    rec2 = store.create_transfer(
        payloads=[FilePayload(name="temp.bin", data=b"1234")],
        ttl_seconds=30,
    )
    rec2.expires_at = time.time() - 1
    store._write_record(rec2)
    assert store.get_transfer(rec2.key) is None


def test_two_way_receive_session_pairing(tmp_path: Path) -> None:
    store = TransferStore(tmp_path / "transfers")
    waiting = store.create_receive_session(ttl_seconds=300)
    assert waiting.status == "waiting"
    assert waiting.files == []

    fulfilled = store.fulfill_receive_session(
        key=waiting.key,
        payloads=[FilePayload(name="phone_photo.jpg", data=b"\xff\xd8\xff\xe0fakejpeg")],
        note="Sent from phone",
    )
    assert fulfilled.key == waiting.key
    assert fulfilled.status == "ready"
    assert len(fulfilled.files) == 1
    assert store.get_file_bytes(waiting.key, "phone_photo.jpg").startswith(b"\xff\xd8")


def test_format_helpers() -> None:
    assert format_size(512) == "512 B"
    assert format_size(2048) == "2.00 KB"
    assert format_countdown(595) == "09:55"


def test_streamlit_ui_renders_cleanly() -> None:
    app_path = str(Path(__file__).resolve().parents[1] / "app.py")
    at = AppTest.from_file(app_path, default_timeout=15)
    at.run()
    assert not at.exception

    # Switch segmented control to Receive tab and verify clean render
    at.segmented_control(key="nav_mode").set_value("📥  Receive").run()
    assert not at.exception
