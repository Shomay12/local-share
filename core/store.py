"""Thread-safe, disk-backed file transfer and QR/key pairing store."""

from __future__ import annotations

import json
import mimetypes
import os
import re
import secrets
import shutil
import threading
import time
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import BinaryIO

KEY_PATTERN = re.compile(r"^\d{6}$")
UNSAFE_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


@dataclass
class SharedFileInfo:
    name: str
    size: int
    mime: str


@dataclass
class TransferRecord:
    key: str
    status: str  # "ready" | "waiting"
    created_at: float
    expires_at: float
    files: list[SharedFileInfo] = field(default_factory=list)
    note: str = ""
    one_time: bool = False
    downloads: int = 0
    downloaded_files: list[str] = field(default_factory=list)
    direction: str = "send"  # "send" (sender initiated) | "pair" (receiver QR/key initiated)

    @property
    def total_size(self) -> int:
        return sum(f.size for f in self.files)

    @property
    def remaining_seconds(self) -> int:
        return max(0, int(self.expires_at - time.time()))

    @property
    def is_expired(self) -> bool:
        return time.time() >= self.expires_at

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "status": self.status,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "files": [asdict(f) for f in self.files],
            "note": self.note,
            "one_time": self.one_time,
            "downloads": self.downloads,
            "downloaded_files": list(self.downloaded_files),
            "direction": self.direction,
        }

    @classmethod
    def from_dict(cls, data: dict) -> TransferRecord:
        files = [SharedFileInfo(**f) for f in data.get("files", [])]
        return cls(
            key=str(data["key"]),
            status=str(data.get("status", "ready")),
            created_at=float(data["created_at"]),
            expires_at=float(data["expires_at"]),
            files=files,
            note=str(data.get("note", "")),
            one_time=bool(data.get("one_time", False)),
            downloads=int(data.get("downloads", 0)),
            downloaded_files=list(data.get("downloaded_files", [])),
            direction=str(data.get("direction", "send")),
        )


def sanitize_filename(filename: str) -> str:
    """Produce a safe single-component filename with no path traversal."""
    base = os.path.basename((filename or "").replace("\\", "/")).strip()
    cleaned = UNSAFE_CHARS.sub("_", base).strip(". ")
    if not cleaned:
        return "shared_file"
    return cleaned[:200]


def deduplicate_filenames(names: list[str]) -> list[str]:
    """Ensure every filename in a batch is unique (e.g. photo.jpg, photo (1).jpg)."""
    seen: set[str] = set()
    result: list[str] = []
    for raw in names:
        clean = sanitize_filename(raw)
        if clean not in seen:
            seen.add(clean)
            result.append(clean)
            continue
        stem, ext = os.path.splitext(clean)
        counter = 1
        while True:
            candidate = f"{stem} ({counter}){ext}"
            if candidate not in seen:
                seen.add(candidate)
                result.append(candidate)
                break
            counter += 1
    return result


def format_size(num_bytes: int) -> str:
    """Human-friendly file size formatter."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    units = ["KB", "MB", "GB", "TB"]
    value = float(num_bytes)
    for unit in units:
        value /= 1024.0
        if value < 1024.0 or unit == units[-1]:
            return f"{value:.1f} {unit}" if value >= 10 else f"{value:.2f} {unit}"
    return f"{num_bytes} B"


def format_countdown(seconds: int) -> str:
    """Format remaining seconds as MM:SS."""
    seconds = max(0, int(seconds))
    mins, secs = divmod(seconds, 60)
    if mins >= 60:
        hrs, mins = divmod(mins, 60)
        return f"{hrs}:{mins:02d}:{secs:02d}"
    return f"{mins:02d}:{secs:02d}"


@dataclass
class FilePayload:
    """Input wrapper for uploaded file streams or raw bytes."""

    name: str
    data: bytes | BinaryIO
    mime: str | None = None


class TransferStore:
    """Thread-safe disk-backed store for 6-digit key transfers and QR receive sessions."""

    def __init__(self, base_dir: str | Path) -> None:
        self.base_dir = Path(base_dir).resolve()
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()

    def _validate_key(self, key: str) -> str:
        clean = (key or "").strip().replace(" ", "").replace("-", "")
        if not KEY_PATTERN.match(clean):
            raise ValueError("Invalid 6-digit key.")
        return clean

    def _transfer_dir(self, key: str) -> Path:
        valid_key = self._validate_key(key)
        target = (self.base_dir / valid_key).resolve()
        if target.parent != self.base_dir:
            raise ValueError("Invalid transfer directory path.")
        return target

    def _meta_path(self, key: str) -> Path:
        return self._transfer_dir(key) / "metadata.json"

    def _files_dir(self, key: str) -> Path:
        return self._transfer_dir(key) / "files"

    def _write_record(self, record: TransferRecord) -> None:
        tdir = self._transfer_dir(record.key)
        tdir.mkdir(parents=True, exist_ok=True)
        meta_path = tdir / "metadata.json"
        tmp_path = tdir / "metadata.json.tmp"
        tmp_path.write_text(json.dumps(record.to_dict(), indent=2), encoding="utf-8")
        os.replace(tmp_path, meta_path)

    def _read_record_unlocked(self, key: str) -> TransferRecord | None:
        try:
            meta_path = self._meta_path(key)
        except ValueError:
            return None
        if not meta_path.exists():
            return None
        try:
            raw = json.loads(meta_path.read_text(encoding="utf-8"))
            record = TransferRecord.from_dict(raw)
        except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError):
            return None
        if record.is_expired:
            shutil.rmtree(meta_path.parent, ignore_errors=True)
            return None
        return record

    def cleanup_expired(self) -> int:
        """Delete expired transfer directories and return how many were removed."""
        removed = 0
        now = time.time()
        with self._lock:
            if not self.base_dir.exists():
                return 0
            for entry in list(self.base_dir.iterdir()):
                if not entry.is_dir() or not KEY_PATTERN.match(entry.name):
                    continue
                meta_file = entry / "metadata.json"
                if not meta_file.exists():
                    # Remove stale incomplete folders older than 60s
                    try:
                        if now - entry.stat().st_mtime > 60:
                            shutil.rmtree(entry, ignore_errors=True)
                            removed += 1
                    except OSError:
                        pass
                    continue
                record = self._read_record_unlocked(entry.name)
                if record is None:
                    removed += 1
        return removed

    def _generate_unique_key(self) -> str:
        for _ in range(500):
            candidate = f"{secrets.randbelow(1_000_000):06d}"
            if not (self.base_dir / candidate).exists():
                return candidate
        raise RuntimeError("Unable to allocate a unique 6-digit transfer key.")

    def _save_payloads(self, key: str, payloads: list[FilePayload]) -> list[SharedFileInfo]:
        files_dir = self._files_dir(key)
        if files_dir.exists():
            shutil.rmtree(files_dir, ignore_errors=True)
        files_dir.mkdir(parents=True, exist_ok=True)

        unique_names = deduplicate_filenames([p.name for p in payloads])
        saved: list[SharedFileInfo] = []

        for payload, safe_name in zip(payloads, unique_names):
            dest = files_dir / safe_name
            size = 0
            if isinstance(payload.data, (bytes, bytearray, memoryview)):
                raw_bytes = bytes(payload.data)
                dest.write_bytes(raw_bytes)
                size = len(raw_bytes)
            else:
                stream = payload.data
                if hasattr(stream, "seek"):
                    stream.seek(0)
                with dest.open("wb") as out:
                    while True:
                        chunk = stream.read(1024 * 1024)
                        if not chunk:
                            break
                        out.write(chunk)
                        size += len(chunk)

            guessed_mime, _ = mimetypes.guess_type(safe_name)
            mime = payload.mime or guessed_mime or "application/octet-stream"
            saved.append(SharedFileInfo(name=safe_name, size=size, mime=mime))

        return saved

    def create_transfer(
        self,
        payloads: list[FilePayload],
        ttl_seconds: int = 600,
        one_time: bool = False,
        note: str = "",
    ) -> TransferRecord:
        """Create a ready-to-download transfer with a fresh 6-digit key."""
        if not payloads and not note.strip():
            raise ValueError("Provide at least one file or note to share.")

        with self._lock:
            self.cleanup_expired()
            key = self._generate_unique_key()
            now = time.time()
            saved_files = self._save_payloads(key, payloads) if payloads else []
            record = TransferRecord(
                key=key,
                status="ready",
                created_at=now,
                expires_at=now + max(30, ttl_seconds),
                files=saved_files,
                note=note.strip(),
                one_time=one_time,
                downloads=0,
                direction="send",
            )
            self._write_record(record)
            return record

    def create_receive_session(self, ttl_seconds: int = 600) -> TransferRecord:
        """Create a waiting 6-digit receive key/QR session that another device can send into."""
        with self._lock:
            self.cleanup_expired()
            key = self._generate_unique_key()
            now = time.time()
            record = TransferRecord(
                key=key,
                status="waiting",
                created_at=now,
                expires_at=now + max(60, ttl_seconds),
                files=[],
                direction="pair",
            )
            self._write_record(record)
            return record

    def fulfill_receive_session(
        self,
        key: str,
        payloads: list[FilePayload],
        ttl_seconds: int = 600,
        one_time: bool = False,
        note: str = "",
    ) -> TransferRecord:
        """Attach files to an active waiting receive session so the receiver gets them instantly."""
        if not payloads and not note.strip():
            raise ValueError("Provide at least one file or note to send.")

        with self._lock:
            valid_key = self._validate_key(key)
            existing = self._read_record_unlocked(valid_key)
            if existing is None:
                raise KeyError("Receive session expired or does not exist.")

            now = time.time()
            # Reset cached zip if re-sending into same session
            bundle_zip = self._transfer_dir(valid_key) / "bundle.zip"
            if bundle_zip.exists():
                bundle_zip.unlink(missing_ok=True)

            saved_files = self._save_payloads(valid_key, payloads) if payloads else []
            updated = TransferRecord(
                key=valid_key,
                status="ready",
                created_at=now,
                expires_at=now + max(60, ttl_seconds),
                files=saved_files,
                note=note.strip(),
                one_time=one_time,
                downloads=0,
                downloaded_files=[],
                direction="pair",
            )
            self._write_record(updated)
            return updated

    def get_transfer(self, key: str) -> TransferRecord | None:
        """Fetch an active transfer or waiting receive session by 6-digit key."""
        with self._lock:
            return self._read_record_unlocked(key)

    def list_active_transfers(self) -> list[TransferRecord]:
        """List all non-expired ready transfers (newest first)."""
        with self._lock:
            self.cleanup_expired()
            records: list[TransferRecord] = []
            for entry in self.base_dir.iterdir():
                if entry.is_dir() and KEY_PATTERN.match(entry.name):
                    rec = self._read_record_unlocked(entry.name)
                    if rec and rec.status == "ready":
                        records.append(rec)
            records.sort(key=lambda r: r.created_at, reverse=True)
            return records

    def delete_transfer(self, key: str) -> bool:
        """Immediately cancel and delete a transfer from disk."""
        with self._lock:
            try:
                tdir = self._transfer_dir(key)
            except ValueError:
                return False
            if not tdir.exists():
                return False
            shutil.rmtree(tdir, ignore_errors=True)
            return True

    def get_file_bytes(self, key: str, filename: str, record_download: bool = True) -> bytes:
        """Read a specific file's bytes and update download tracking / one-time policy."""
        with self._lock:
            record = self._read_record_unlocked(key)
            if record is None or record.status != "ready":
                raise KeyError("Transfer is no longer available.")

            matching = next((f for f in record.files if f.name == filename), None)
            if matching is None:
                raise FileNotFoundError(f"File '{filename}' not found in transfer.")

            file_path = (self._files_dir(record.key) / matching.name).resolve()
            if file_path.parent != self._files_dir(record.key).resolve() or not file_path.exists():
                raise FileNotFoundError("File missing on disk.")

            data = file_path.read_bytes()

            if record_download:
                record.downloads += 1
                if matching.name not in record.downloaded_files:
                    record.downloaded_files.append(matching.name)

                # Burn immediately if one_time and all files in the batch have been downloaded
                all_downloaded = len(record.downloaded_files) >= len(record.files)
                if record.one_time and all_downloaded:
                    shutil.rmtree(self._transfer_dir(record.key), ignore_errors=True)
                else:
                    self._write_record(record)

            return data

    def get_zip_bytes(self, key: str, record_download: bool = True) -> bytes:
        """Build (or read cached) ZIP archive of all files in the transfer."""
        with self._lock:
            record = self._read_record_unlocked(key)
            if record is None or record.status != "ready":
                raise KeyError("Transfer is no longer available.")
            if not record.files:
                raise FileNotFoundError("No files in this transfer.")

            tdir = self._transfer_dir(record.key)
            zip_path = tdir / "bundle.zip"
            files_dir = self._files_dir(record.key)

            if not zip_path.exists():
                tmp_zip = tdir / "bundle.zip.tmp"
                with zipfile.ZipFile(tmp_zip, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=1) as zf:
                    for finfo in record.files:
                        src = files_dir / finfo.name
                        if src.exists():
                            zf.write(src, arcname=finfo.name)
                os.replace(tmp_zip, zip_path)

            data = zip_path.read_bytes()

            if record_download:
                record.downloads += 1
                record.downloaded_files = [f.name for f in record.files]
                if record.one_time:
                    shutil.rmtree(tdir, ignore_errors=True)
                else:
                    self._write_record(record)

            return data
