"""Thread-safe, disk-backed file transfer and QR/key pairing store."""

from __future__ import annotations

import hashlib
import hmac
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

MAX_NOTE_LENGTH = 2000
RATE_LIMIT_WINDOW_SECONDS = 60
MAX_FAILED_LOOKUPS_PER_CLIENT = 10
MAX_GLOBAL_FAILED_LOOKUPS = 60
MAX_PASSWORD_FAILS_BEFORE_COOLDOWN = 5
MAX_PASSWORD_FAILS_BEFORE_BURN = 10
PASSWORD_COOLDOWN_SECONDS = 60


class RateLimitError(RuntimeError):
    """Raised when lookup or password attempts exceed allowed rate limits."""

    def __init__(self, message: str, retry_after: int = 60) -> None:
        super().__init__(message)
        self.retry_after = max(1, int(retry_after))


class AuthError(PermissionError):
    """Raised when a transfer password is missing or incorrect."""

    def __init__(self, message: str, remaining_attempts: int | None = None) -> None:
        super().__init__(message)
        self.remaining_attempts = remaining_attempts


class AccessDeniedError(PermissionError):
    """Raised when attempting to access a private paired session without ownership."""


def _hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    encoded = password.encode("utf-8")
    if hasattr(hashlib, "scrypt"):
        digest = hashlib.scrypt(encoded, salt=salt, n=16384, r=8, p=1, dklen=32)
    else:
        digest = hashlib.pbkdf2_hmac("sha256", encoded, salt, 200_000, dklen=32)
    return salt.hex(), digest.hex()


def _verify_password(password: str, salt_hex: str, expected_hash_hex: str) -> bool:
    if not salt_hex or not expected_hash_hex:
        return False
    _, candidate_hex = _hash_password(password, salt_hex=salt_hex)
    return hmac.compare_digest(candidate_hex, expected_hash_hex)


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
    views: int = 0
    downloaded_files: list[str] = field(default_factory=list)
    direction: str = "send"  # "send" (sender initiated) | "pair" (receiver QR/key initiated)
    password_salt: str = ""
    password_hash: str = ""
    failed_password_attempts: int = 0
    password_locked_until: float = 0.0
    receiver_token: str = ""

    @property
    def total_size(self) -> int:
        return sum(f.size for f in self.files)

    @property
    def remaining_seconds(self) -> int:
        return max(0, int(self.expires_at - time.time()))

    @property
    def is_expired(self) -> bool:
        return time.time() >= self.expires_at

    @property
    def has_password(self) -> bool:
        return bool(self.password_hash)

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
            "views": self.views,
            "downloaded_files": list(self.downloaded_files),
            "direction": self.direction,
            "password_salt": self.password_salt,
            "password_hash": self.password_hash,
            "failed_password_attempts": self.failed_password_attempts,
            "password_locked_until": self.password_locked_until,
            "receiver_token": self.receiver_token,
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
            views=int(data.get("views", 0)),
            downloaded_files=list(data.get("downloaded_files", [])),
            direction=str(data.get("direction", "send")),
            password_salt=str(data.get("password_salt", "")),
            password_hash=str(data.get("password_hash", "")),
            failed_password_attempts=int(data.get("failed_password_attempts", 0)),
            password_locked_until=float(data.get("password_locked_until", 0.0)),
            receiver_token=str(data.get("receiver_token", "")),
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
        # key -> (timestamp, direction, receiver_token)
        self._consumed_keys: dict[str, tuple[float, str, str]] = {}
        self._failed_lookups: dict[str, list[float]] = {}
        self._global_failed_lookups: list[float] = []

    def _mark_consumed_unlocked(self, record: TransferRecord) -> None:
        now = time.time()
        self._consumed_keys = {k: v for k, v in self._consumed_keys.items() if now - v[0] < 3600}
        self._consumed_keys[record.key] = (now, record.direction, record.receiver_token)

    def was_recently_consumed(self, key: str, receiver_token: str | None = None) -> bool:
        """Return True if a one-time transfer key was recently downloaded and auto-deleted."""
        try:
            valid_key = self._validate_key(key)
        except ValueError:
            return False
        now = time.time()
        with self._lock:
            self._consumed_keys = {k: v for k, v in self._consumed_keys.items() if now - v[0] < 3600}
            entry = self._consumed_keys.get(valid_key)
            if not entry:
                return False
            _, direction, tok = entry
            if direction == "pair" and tok and receiver_token != tok:
                return False
            return True

    def _prune_rate_limits_unlocked(self, now: float) -> None:
        cutoff = now - RATE_LIMIT_WINDOW_SECONDS
        self._global_failed_lookups = [ts for ts in self._global_failed_lookups if ts > cutoff]
        for cid in list(self._failed_lookups.keys()):
            kept = [ts for ts in self._failed_lookups[cid] if ts > cutoff]
            if kept:
                self._failed_lookups[cid] = kept
            else:
                del self._failed_lookups[cid]

    def _check_lookup_rate_limit_unlocked(self, client_id: str, now: float) -> None:
        self._prune_rate_limits_unlocked(now)
        client_failures = self._failed_lookups.get(client_id or "default", [])
        if len(client_failures) >= MAX_FAILED_LOOKUPS_PER_CLIENT:
            retry_after = max(1, int(RATE_LIMIT_WINDOW_SECONDS - (now - client_failures[0])))
            raise RateLimitError(
                f"Too many invalid key attempts. Please wait {retry_after}s before trying again.",
                retry_after=retry_after,
            )
        if len(self._global_failed_lookups) >= MAX_GLOBAL_FAILED_LOOKUPS:
            retry_after = max(1, int(RATE_LIMIT_WINDOW_SECONDS - (now - self._global_failed_lookups[0])))
            raise RateLimitError(
                f"Key lookup rate limit reached. Please wait {retry_after}s and try again.",
                retry_after=retry_after,
            )

    def _record_failed_lookup_unlocked(self, client_id: str, now: float) -> None:
        cid = client_id or "default"
        self._failed_lookups.setdefault(cid, []).append(now)
        self._global_failed_lookups.append(now)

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
        password: str = "",
    ) -> TransferRecord:
        """Create a ready-to-download transfer with a fresh 6-digit key."""
        clean_note = (note or "").strip()
        if not payloads and not clean_note:
            raise ValueError("Provide at least one file or note to share.")
        if len(clean_note) > MAX_NOTE_LENGTH:
            raise ValueError(f"Note cannot exceed {MAX_NOTE_LENGTH} characters.")

        clean_pwd = (password or "").strip()
        salt_hex, hash_hex = _hash_password(clean_pwd) if clean_pwd else ("", "")

        with self._lock:
            self.cleanup_expired()
            key = self._generate_unique_key()
            self._consumed_keys.pop(key, None)
            now = time.time()
            saved_files = self._save_payloads(key, payloads) if payloads else []
            record = TransferRecord(
                key=key,
                status="ready",
                created_at=now,
                expires_at=now + max(30, ttl_seconds),
                files=saved_files,
                note=clean_note,
                one_time=one_time,
                downloads=0,
                views=0,
                direction="send",
                password_salt=salt_hex,
                password_hash=hash_hex,
            )
            self._write_record(record)
            return record

    def create_receive_session(self, ttl_seconds: int = 600) -> TransferRecord:
        """Create a waiting 6-digit receive key/QR session that another device can send into."""
        with self._lock:
            self.cleanup_expired()
            key = self._generate_unique_key()
            self._consumed_keys.pop(key, None)
            now = time.time()
            record = TransferRecord(
                key=key,
                status="waiting",
                created_at=now,
                expires_at=now + max(60, ttl_seconds),
                files=[],
                direction="pair",
                receiver_token=secrets.token_urlsafe(16),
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
        password: str = "",
        client_id: str = "default",
    ) -> TransferRecord:
        """Attach files to an active waiting receive session so the receiver gets them instantly."""
        clean_note = (note or "").strip()
        if not payloads and not clean_note:
            raise ValueError("Provide at least one file or note to send.")
        if len(clean_note) > MAX_NOTE_LENGTH:
            raise ValueError(f"Note cannot exceed {MAX_NOTE_LENGTH} characters.")

        clean_pwd = (password or "").strip()
        salt_hex, hash_hex = _hash_password(clean_pwd) if clean_pwd else ("", "")

        with self._lock:
            now = time.time()
            self._check_lookup_rate_limit_unlocked(client_id, now)
            valid_key = self._validate_key(key)
            existing = self._read_record_unlocked(valid_key)
            if existing is None or existing.direction != "pair":
                self._record_failed_lookup_unlocked(client_id, now)
                raise KeyError("Receive session expired or does not exist.")
            if existing.status != "waiting":
                raise ValueError("This Receive session already received files. Ask the receiver for a fresh Receive Key.")
            self._consumed_keys.pop(valid_key, None)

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
                note=clean_note,
                one_time=one_time,
                downloads=0,
                views=0,
                downloaded_files=[],
                direction="pair",
                password_salt=salt_hex,
                password_hash=hash_hex,
                receiver_token=existing.receiver_token,
            )
            self._write_record(updated)
            return updated

    def get_transfer(self, key: str) -> TransferRecord | None:
        """Fetch an active transfer or waiting receive session by 6-digit key (internal/sender use)."""
        with self._lock:
            return self._read_record_unlocked(key)

    def lookup_transfer(
        self,
        key: str,
        client_id: str = "default",
        receiver_token: str | None = None,
    ) -> TransferRecord | None:
        """Rate-limited transfer lookup enforcing paired-session privacy."""
        with self._lock:
            now = time.time()
            self._check_lookup_rate_limit_unlocked(client_id, now)
            try:
                valid_key = self._validate_key(key)
            except ValueError:
                self._record_failed_lookup_unlocked(client_id, now)
                return None

            record = self._read_record_unlocked(valid_key)
            if record is None:
                self._record_failed_lookup_unlocked(client_id, now)
                return None

            if record.direction == "pair" and record.status == "ready" and record.receiver_token:
                if receiver_token != record.receiver_token:
                    self._record_failed_lookup_unlocked(client_id, now)
                    raise AccessDeniedError(
                        "This transfer was delivered privately to a paired Receive screen and cannot be opened via public key lookup."
                    )

            return record

    def verify_transfer_password(self, key: str, password: str) -> bool:
        """Verify an optional password for a transfer with attempt lockout and burn protection."""
        with self._lock:
            record = self._read_record_unlocked(key)
            if record is None:
                raise KeyError("Transfer expired or does not exist.")
            if not record.has_password:
                return True

            now = time.time()
            if record.password_locked_until > now:
                retry_after = max(1, int(record.password_locked_until - now))
                raise RateLimitError(
                    f"Too many wrong password attempts. Try again in {retry_after}s.",
                    retry_after=retry_after,
                )

            if _verify_password(password or "", record.password_salt, record.password_hash):
                if record.failed_password_attempts or record.password_locked_until:
                    record.failed_password_attempts = 0
                    record.password_locked_until = 0.0
                    self._write_record(record)
                return True

            record.failed_password_attempts += 1
            if record.failed_password_attempts >= MAX_PASSWORD_FAILS_BEFORE_BURN:
                shutil.rmtree(self._transfer_dir(record.key), ignore_errors=True)
                raise AuthError(
                    "Too many incorrect password attempts. This transfer has been deleted for security.",
                    remaining_attempts=0,
                )

            if record.failed_password_attempts % MAX_PASSWORD_FAILS_BEFORE_COOLDOWN == 0:
                record.password_locked_until = now + PASSWORD_COOLDOWN_SECONDS
                self._write_record(record)
                raise RateLimitError(
                    f"Too many wrong password attempts. Locked for {PASSWORD_COOLDOWN_SECONDS}s.",
                    retry_after=PASSWORD_COOLDOWN_SECONDS,
                )

            remaining_until_lock = (
                MAX_PASSWORD_FAILS_BEFORE_COOLDOWN
                - (record.failed_password_attempts % MAX_PASSWORD_FAILS_BEFORE_COOLDOWN)
            )
            self._write_record(record)
            raise AuthError(
                f"Incorrect password ({remaining_until_lock} attempt{'s' if remaining_until_lock != 1 else ''} left before temporary lock).",
                remaining_attempts=remaining_until_lock,
            )

    def mark_viewed(self, key: str) -> TransferRecord | None:
        """Increment receiver view counter without altering transfer expiry."""
        with self._lock:
            record = self._read_record_unlocked(key)
            if record is None or record.status != "ready":
                return record
            record.views += 1
            self._write_record(record)
            return record

    def consume_note_if_one_time(self, key: str) -> bool:
        """Delete a note-only one-time transfer immediately after first reveal."""
        with self._lock:
            record = self._read_record_unlocked(key)
            if record is None or record.status != "ready":
                return False
            if record.one_time and not record.files:
                shutil.rmtree(self._transfer_dir(record.key), ignore_errors=True)
                self._mark_consumed_unlocked(record)
                return True
            return False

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

    def get_file_bytes(
        self,
        key: str,
        filename: str,
        record_download: bool = True,
        receiver_token: str | None = None,
    ) -> bytes:
        """Read a specific file's bytes and update download tracking / one-time policy."""
        with self._lock:
            record = self._read_record_unlocked(key)
            if record is None or record.status != "ready":
                raise KeyError("Transfer is no longer available.")
            if (
                receiver_token is not None
                and record.direction == "pair"
                and record.receiver_token
                and receiver_token != record.receiver_token
            ):
                raise AccessDeniedError("Private paired transfer cannot be downloaded without receiver token.")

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

                all_downloaded = len(record.downloaded_files) >= len(record.files)
                if record.one_time and all_downloaded:
                    shutil.rmtree(self._transfer_dir(record.key), ignore_errors=True)
                    self._mark_consumed_unlocked(record)
                else:
                    self._write_record(record)

            return data

    def get_zip_bytes(
        self,
        key: str,
        record_download: bool = True,
        receiver_token: str | None = None,
    ) -> bytes:
        """Build (or read cached) ZIP archive of all files in the transfer."""
        with self._lock:
            record = self._read_record_unlocked(key)
            if record is None or record.status != "ready":
                raise KeyError("Transfer is no longer available.")
            if (
                receiver_token is not None
                and record.direction == "pair"
                and record.receiver_token
                and receiver_token != record.receiver_token
            ):
                raise AccessDeniedError("Private paired transfer cannot be downloaded without receiver token.")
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
                    self._mark_consumed_unlocked(record)
                else:
                    self._write_record(record)

            return data
