# Local Share

A clean, fast, **Send Anywhere**-inspired local file sharing web application built with **Python** and **Streamlit**. Share single or multiple files across laptops, phones, and tablets on the same Wi-Fi / LAN using a **6-digit key** or **QR code** — with zero cloud upload and zero accounts.

## Features

- **Instant 6-Digit Key Sharing (Send → Receive)**: Drop one or multiple files to immediately generate a 6-digit key (e.g. `482 910`) and a scannable QR code.
- **Two-Way QR & Key Exchange (Receive → Send)**: Open the **Receive** tab to display a live **Receive QR Code** and **6-digit Receive Key** — scan it from your phone (or enter the Receive Key on the sending device) to push files straight onto the receiver's screen automatically.
- **Multi-File ZIP & Single-File Downloads**: Download individual files or grab an entire multi-file batch as a single `.zip` archive in one click.
- **Auto-Expiry & Optional One-Time Burn**: Transfers expire automatically (default 10 minutes) and optionally self-delete immediately after download.
- **Smart Local Wi-Fi Discovery**: Automatically detects your LAN IP (`http://<LAN_IP>:8501`) for QR codes so mobile cameras open transfers directly without setup.

## Quick Start

```bash
# Activate virtual environment
source .venv/bin/activate

# Launch Local Share on your local network
streamlit run app.py
```

Then open `http://localhost:8501` on your computer, or scan the **Connect Device** / transfer QR code from any phone or computer on the same Wi-Fi.
