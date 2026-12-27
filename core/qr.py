"""QR code generation and flexible 6-digit key / URL parsing."""

from __future__ import annotations

import io
import re
from functools import lru_cache
from urllib.parse import parse_qs, urlparse

import qrcode


@lru_cache(maxsize=256)
def generate_qr_png_bytes(
    data: str,
    box_size: int = 9,
    border: int = 2,
    fill_color: str = "#0F172A",
    back_color: str = "#FFFFFF",
) -> bytes:
    """Render a crisp, high-contrast QR code PNG in memory."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=box_size,
        border=border,
    )
    qr.add_data(data)
    qr.make(fit=True)
    img = qr.make_image(fill_color=fill_color, back_color=back_color)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def format_key(key: str) -> str:
    """Format a 6-digit key as '482 910' for easy human reading."""
    digits = re.sub(r"\D", "", key or "")
    if len(digits) == 6:
        return f"{digits[:3]} {digits[3:]}"
    return key


def parse_key_input(raw: str) -> tuple[str | None, str | None]:
    """Extract a 6-digit key and optional mode ('key' or 'pair') from user input or a pasted URL.

    Accepts:
      - '482910'
      - '482 910' or '482-910'
      - 'http://192.168.1.5:8501/?key=482910'
      - 'https://local-share.streamlit.app/?pair=739201'
    Returns (6_digit_key, kind) where kind is 'key', 'pair', or None.
    """
    if not raw:
        return None, None

    text = raw.strip()

    # Check if input looks like a URL, query string, or fragment containing key= or pair=
    if "://" in text or "key=" in text or "pair=" in text:
        parsed = urlparse(text if "://" in text else f"http://local/{text.lstrip('?/#')}")
        for raw_qs in (parsed.query, parsed.fragment):
            if not raw_qs:
                continue
            qs = parse_qs(raw_qs.lstrip("?"))
            for param in ("key", "pair"):
                values = qs.get(param)
                if values:
                    digits = re.sub(r"\D", "", values[0])
                    if len(digits) == 6:
                        return digits, param
        return None, None

    digits_only = re.sub(r"[\s\-]", "", text)
    if re.fullmatch(r"\d{6}", digits_only):
        return digits_only, "key"

    return None, None
