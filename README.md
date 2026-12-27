# Local Share

A clean, fast, **Send Anywhere**-inspired file sharing web application built with **Python** and **Streamlit**. Share single or multiple files (or text notes) across laptops, phones, and tablets using a **6-digit key** or **QR code**.

## Features

- **Instant 6-Digit Key Sharing (Send → Receive)**: Drop one or multiple files (or a note) to immediately generate a 6-digit key (e.g. `482 910`) and a scannable QR code with one-click copy buttons.
- **Two-Way QR & Key Exchange (Receive → Send)**: Open the **Receive** tab to display a live **Receive QR Code** and **6-digit Receive Key** — scan it from your phone (or enter the Receive Key on the sending device) to deliver files privately to the paired receiver screen.
- **Multi-File ZIP & Single-File Downloads**: Download individual files or grab an entire multi-file batch as a single `.zip` archive in one click.
- **Auto-Expiry & Optional One-Time Burn**: Transfers expire automatically (5–60 minutes, default 10 minutes) and optionally self-delete immediately after download/view.
- **Optional Password & Rate-Limiting**: Add an optional password to lock transfers, backed by salted `scrypt` hashing, server-side lookup rate-limiting, and wrong-password lockout.
- **Smart Origin Detection**: Automatically detects local Wi-Fi LAN URLs (`http://<LAN_IP>:8501`) when run locally, and respects HTTPS origins cleanly when hosted behind a reverse proxy or on Streamlit Community Cloud.

## Privacy & Security

- **Local Mode**: Files stay on your local machine in `.transfers/` until they expire, are stopped, or are downloaded in 1-time mode.
- **Cloud-Hosted Mode**: Files and notes are stored temporarily on the hosting server's ephemeral disk (HTTPS in transit, not end-to-end encrypted at rest). Add an optional password before sharing sensitive items.

## Quick Start

```bash
# Activate virtual environment
source .venv/bin/activate

# Launch Local Share on your local network
streamlit run app.py
```

Then open `http://localhost:8501` on your computer, or scan the **Connect Device** / transfer QR code from any phone or computer on the same Wi-Fi.
