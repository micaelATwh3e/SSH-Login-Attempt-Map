from __future__ import annotations

import hmac
import ipaddress
import os
import pathlib
import re
import secrets
import sqlite3
import subprocess
import threading
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import requests
from dotenv import load_dotenv
from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash

BASE_DIR = pathlib.Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET_KEY", secrets.token_hex(32))

DB_FILE = BASE_DIR / "history.db"
JOURNALCTL_SSH_SOURCE = "__JOURNALCTL_SSH__"
IP_API_ENDPOINT = "http://ip-api.com/json/{ip}?fields=status,message,query,lat,lon,country,city,isp"
IPWHOIS_ENDPOINT = "https://ipwho.is/{ip}"
IPAPI_CO_ENDPOINT = "https://ipapi.co/{ip}/json/"
IPSB_ENDPOINT = "https://api.ip.sb/geoip/{ip}"
IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
JOURNAL_TS_PATTERN = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)")
WATCH_INTERVAL_SECONDS = 3600
INIT_RETRY_ATTEMPTS = 30
INIT_RETRY_SLEEP_SECONDS = 0.2
GEOLOOKUPS_PER_CYCLE = 2
RETRY_BASE_SECONDS = 15
RETRY_MAX_SECONDS = 900
MAX_RETRIES = 25
UNRESOLVED_REQUEUE_BATCH = 200
PROVIDER_RETRY_BACKOFF_SECONDS = 90
PROVIDER_RATE_LIMIT_BACKOFF_SECONDS = 300
AUTH_USERNAME = os.environ.get("APP_USERNAME", "admin")
AUTH_PASSWORD = os.environ.get("APP_PASSWORD", "")
AUTH_PASSWORD_HASH = os.environ.get("APP_PASSWORD_HASH", "")

watcher_started = False
watcher_lock = threading.Lock()
storage_initialized = False
storage_lock = threading.Lock()
provider_cooldowns: dict[str, float] = {}
provider_cooldown_lock = threading.Lock()


def parse_bool_env(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def parse_int_env(name: str, default: int) -> int:
    value = os.environ.get(name)
    if value is None:
        return default
    try:
        return int(value)
    except ValueError:
        return default


WATCH_INTERVAL_SECONDS = max(1, parse_int_env("APP_WATCH_INTERVAL_SECONDS", WATCH_INTERVAL_SECONDS))
UI_REFRESH_MS = max(1000, parse_int_env("APP_UI_REFRESH_MS", 3600000))


app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=parse_bool_env("APP_SESSION_SECURE", False),
)


def extract_ipv4s(text: str) -> list[str]:
    matches = IPV4_PATTERN.findall(text)
    valid_ips: list[str] = []
    for match in matches:
        try:
            ipaddress.IPv4Address(match)
        except ipaddress.AddressValueError:
            continue
        valid_ips.append(match)
    return valid_ips


def classify_ssh_auth_status(line: str) -> str | None:
    text = line.lower()
    accepted_signals = (
        "accepted password",
        "accepted publickey",
        "accepted keyboard-interactive",
        "session opened for user",
    )
    refused_signals = (
        "failed password",
        "failed publickey",
        "authentication failure",
        "invalid user",
        "maximum authentication attempts exceeded",
        "too many authentication failures",
    )

    if any(signal in text for signal in accepted_signals):
        return "accepted"
    if any(signal in text for signal in refused_signals):
        return "refused"
    return None


def is_global_ipv4(ip: str) -> bool:
    try:
        return ipaddress.IPv4Address(ip).is_global
    except ipaddress.AddressValueError:
        return False


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def provider_is_ready(name: str) -> bool:
    with provider_cooldown_lock:
        return time.time() >= provider_cooldowns.get(name, 0)


def set_provider_cooldown(name: str, seconds: int) -> None:
    with provider_cooldown_lock:
        provider_cooldowns[name] = max(provider_cooldowns.get(name, 0), time.time() + max(1, seconds))


def get_db_connection() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_FILE, timeout=30)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout = 30000")
    return connection


def source_label() -> str:
    return "SSH Attempts (journalctl)"


def auth_enabled() -> bool:
    return bool(AUTH_PASSWORD or AUTH_PASSWORD_HASH)


def verify_password(value: str) -> bool:
    if AUTH_PASSWORD_HASH:
        return check_password_hash(AUTH_PASSWORD_HASH, value)
    return hmac.compare_digest(value, AUTH_PASSWORD)


def login_required() -> bool:
    return auth_enabled() and not bool(session.get("authenticated"))


def parse_days_range(raw_value: str | None) -> int | None:
    if raw_value is None:
        return 7

    value = raw_value.strip().lower()
    if value in {"", "all", "0"}:
        return None

    try:
        parsed = int(value)
    except ValueError:
        return 7

    if parsed < 1:
        return None
    return min(parsed, 3650)


def parse_auth_filter(raw_value: str | None) -> str:
    if raw_value is None:
        return "all"
    value = raw_value.strip().lower()
    if value in {"accepted", "refused", "all"}:
        return value
    return "all"


def get_available_day_span() -> int:
    with get_db_connection() as connection:
        row = connection.execute(
            """
            SELECT MIN(first_seen) AS min_seen, MAX(last_seen) AS max_seen
            FROM source_ip_history
            WHERE source_path = ?
            """,
            (JOURNALCTL_SSH_SOURCE,),
        ).fetchone()

    min_seen = row["min_seen"] if row is not None else None
    max_seen = row["max_seen"] if row is not None else None
    if not min_seen or not max_seen:
        return 1

    try:
        start_dt = datetime.fromisoformat(str(min_seen))
        end_dt = datetime.fromisoformat(str(max_seen))
    except ValueError:
        return 1

    delta_days = (end_dt - start_dt).days + 1
    if delta_days < 1:
        return 1
    return min(delta_days, 3650)


def parse_journal_timestamp(line: str) -> datetime | None:
    match = JOURNAL_TS_PATTERN.match(line.strip())
    if match is None:
        return None

    value = match.group(1)
    if value.endswith("Z"):
        value = f"{value[:-1]}+00:00"
    if re.search(r"[+-]\d{4}$", value):
        value = f"{value[:-2]}:{value[-2:]}"

    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None

    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed


def dt_to_iso(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def max_iso(left: str, right: str) -> str:
    try:
        left_dt = datetime.fromisoformat(left)
        right_dt = datetime.fromisoformat(right)
    except ValueError:
        return max(left, right)
    return dt_to_iso(max(left_dt, right_dt))


def min_iso(left: str, right: str) -> str:
    try:
        left_dt = datetime.fromisoformat(left)
        right_dt = datetime.fromisoformat(right)
    except ValueError:
        return min(left, right)
    return dt_to_iso(min(left_dt, right_dt))


def upsert_ip_hits(connection: sqlite3.Connection, source_path: str, hits_by_ip: dict[str, dict[str, Any]]) -> int:
    for ip, counters in hits_by_ip.items():
        hit_count = int(counters.get("total", 0))
        accepted_count = int(counters.get("accepted", 0))
        refused_count = int(counters.get("refused", 0))
        other_count = int(counters.get("other", 0))
        first_seen = str(counters.get("first_seen"))
        last_seen = str(counters.get("last_seen"))

        row = connection.execute(
            "SELECT hits, first_seen, last_seen FROM source_ip_history WHERE source_path = ? AND ip = ?",
            (source_path, ip),
        ).fetchone()
        if row is not None:
            merged_first_seen = min_iso(str(row["first_seen"]), first_seen)
            merged_last_seen = max_iso(str(row["last_seen"]), last_seen)
            connection.execute(
                """
                UPDATE source_ip_history
                SET hits = hits + ?,
                    accepted_hits = accepted_hits + ?,
                    refused_hits = refused_hits + ?,
                    other_hits = other_hits + ?,
                    first_seen = ?,
                    last_seen = ?
                WHERE source_path = ? AND ip = ?
                """,
                (hit_count, accepted_count, refused_count, other_count, merged_first_seen, merged_last_seen, source_path, ip),
            )
            continue

        if not is_global_ipv4(ip):
            connection.execute(
                """
                INSERT INTO source_ip_history (source_path, ip, first_seen, last_seen, hits, accepted_hits, refused_hits, other_hits, lat, lon, country, city, isp, provider, retry_count, retry_after, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?, ?, ?, NULL, ?)
                """,
                (
                    source_path,
                    ip,
                    first_seen,
                    last_seen,
                    hit_count,
                    accepted_count,
                    refused_count,
                    other_count,
                    "Unknown",
                    "Unknown",
                    "Unknown",
                    "Non-routable",
                    0,
                    "unresolved",
                ),
            )
            continue

        connection.execute(
            """
            INSERT INTO source_ip_history (source_path, ip, first_seen, last_seen, hits, accepted_hits, refused_hits, other_hits, lat, lon, country, city, isp, provider, retry_count, retry_after, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                source_path,
                ip,
                first_seen,
                last_seen,
                hit_count,
                accepted_count,
                refused_count,
                other_count,
                "Unknown",
                "Unknown",
                "Unknown",
                "Pending",
                0,
                last_seen,
                "pending",
            ),
        )

    return sum(counters.get("total", 0) for counters in hits_by_ip.values())


def init_storage() -> None:
    global storage_initialized
    with storage_lock:
        if storage_initialized:
            return
        for attempt in range(INIT_RETRY_ATTEMPTS):
            try:
                with get_db_connection() as connection:
                    connection.execute("PRAGMA journal_mode=WAL")
                    connection.execute(
                        """
                        CREATE TABLE IF NOT EXISTS source_ip_history (
                            source_path TEXT NOT NULL,
                            ip TEXT NOT NULL,
                            first_seen TEXT NOT NULL,
                            last_seen TEXT NOT NULL,
                            hits INTEGER NOT NULL DEFAULT 0,
                            accepted_hits INTEGER NOT NULL DEFAULT 0,
                            refused_hits INTEGER NOT NULL DEFAULT 0,
                            other_hits INTEGER NOT NULL DEFAULT 0,
                            lat REAL,
                            lon REAL,
                            country TEXT,
                            city TEXT,
                            isp TEXT,
                            provider TEXT,
                            retry_count INTEGER NOT NULL DEFAULT 0,
                            retry_after TEXT,
                            status TEXT NOT NULL,
                            PRIMARY KEY (source_path, ip)
                        )
                        """
                    )
                    connection.execute(
                        """
                        CREATE TABLE IF NOT EXISTS source_ingest_state (
                            source_path TEXT PRIMARY KEY,
                            file_offset INTEGER NOT NULL DEFAULT 0,
                            file_inode INTEGER NOT NULL DEFAULT 0,
                            line_buffer TEXT NOT NULL DEFAULT '',
                            updated_at TEXT NOT NULL
                        )
                        """
                    )
                    connection.execute(
                        "CREATE INDEX IF NOT EXISTS idx_source_ip_status ON source_ip_history(source_path, status)"
                    )
                    connection.execute(
                        "CREATE INDEX IF NOT EXISTS idx_source_retry ON source_ip_history(source_path, retry_after)"
                    )

                    columns = {
                        str(row["name"])
                        for row in connection.execute("PRAGMA table_info(source_ip_history)").fetchall()
                    }
                    if "accepted_hits" not in columns:
                        connection.execute("ALTER TABLE source_ip_history ADD COLUMN accepted_hits INTEGER NOT NULL DEFAULT 0")
                    if "refused_hits" not in columns:
                        connection.execute("ALTER TABLE source_ip_history ADD COLUMN refused_hits INTEGER NOT NULL DEFAULT 0")
                    if "other_hits" not in columns:
                        connection.execute("ALTER TABLE source_ip_history ADD COLUMN other_hits INTEGER NOT NULL DEFAULT 0")

                    old_table = connection.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name='ip_history'"
                    ).fetchone()
                    if old_table is not None:
                        connection.execute(
                            """
                            INSERT OR IGNORE INTO source_ip_history (
                                source_path, ip, first_seen, last_seen, hits, accepted_hits, refused_hits, other_hits, lat, lon, country, city, isp, provider, retry_count, retry_after, status
                            )
                            SELECT ?, ip, first_seen, last_seen, hits, 0, 0, 0, lat, lon, country, city, isp,
                                   COALESCE(provider, 'Unknown'), COALESCE(retry_count, 0), retry_after, status
                            FROM ip_history
                            """,
                            (JOURNALCTL_SSH_SOURCE,),
                        )

                    connection.commit()
                storage_initialized = True
                return
            except sqlite3.OperationalError as error:
                if "locked" not in str(error).lower() or attempt == INIT_RETRY_ATTEMPTS - 1:
                    raise
                time.sleep(INIT_RETRY_SLEEP_SECONDS)


def process_journalctl_ssh_once() -> int:
    source_path = JOURNALCTL_SSH_SOURCE
    with get_db_connection() as connection:
        state_row = connection.execute(
            "SELECT updated_at FROM source_ingest_state WHERE source_path = ?",
            (source_path,),
        ).fetchone()
        history_row = connection.execute(
            "SELECT COUNT(*) AS total FROM source_ip_history WHERE source_path = ?",
            (source_path,),
        ).fetchone()
        history_is_empty = int(history_row["total"] or 0) == 0

        command = [
            "journalctl",
            "-q",
            "--no-pager",
            "--output=short-iso",
            "SYSLOG_FACILITY=10",
            "SYSLOG_FACILITY=4",
        ]

        if state_row is not None and not history_is_empty:
            previous = str(state_row["updated_at"])
            try:
                since_dt = datetime.fromisoformat(previous) - timedelta(seconds=2)
                command.extend(["--since", since_dt.isoformat()])
            except ValueError:
                pass

        try:
            completed = subprocess.run(command, capture_output=True, text=True, check=False)
        except OSError:
            return 0

        if completed.returncode != 0:
            return 0

        hits_by_ip: dict[str, dict[str, Any]] = {}
        for raw_line in completed.stdout.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            line_dt = parse_journal_timestamp(line) or datetime.now(timezone.utc)
            line_iso = dt_to_iso(line_dt)
            status = classify_ssh_auth_status(line)
            for ip in extract_ipv4s(line):
                counters = hits_by_ip.setdefault(
                    ip,
                    {
                        "total": 0,
                        "accepted": 0,
                        "refused": 0,
                        "other": 0,
                        "first_seen": line_iso,
                        "last_seen": line_iso,
                    },
                )
                counters["total"] += 1
                if status == "accepted":
                    counters["accepted"] += 1
                else:
                    counters["refused"] += 1
                counters["first_seen"] = min_iso(str(counters["first_seen"]), line_iso)
                counters["last_seen"] = max_iso(str(counters["last_seen"]), line_iso)

        now = utcnow_iso()
        processed_hits = upsert_ip_hits(connection, source_path, hits_by_ip)
        connection.execute(
            """
            INSERT INTO source_ingest_state (source_path, file_offset, file_inode, line_buffer, updated_at)
            VALUES (?, 0, 0, '', ?)
            ON CONFLICT(source_path) DO UPDATE SET
              updated_at = excluded.updated_at
            """,
            (source_path, now),
        )
        connection.commit()

    return processed_hits


def resolve_pending_ips_once(limit: int = GEOLOOKUPS_PER_CYCLE) -> int:
    with get_db_connection() as connection:
        now = utcnow_iso()

        non_global_rows = connection.execute(
            """
            SELECT source_path, ip
            FROM source_ip_history
            WHERE status = 'pending'
            LIMIT ?
            """,
            (max(200, limit * 20),),
        ).fetchall()

        for row in non_global_rows:
            ip = str(row["ip"])
            if is_global_ipv4(ip):
                continue
            connection.execute(
                """
                UPDATE source_ip_history
                SET status = 'unresolved', provider = 'Non-routable', retry_after = NULL
                WHERE source_path = ? AND ip = ?
                """,
                (str(row["source_path"]), ip),
            )

        pending_rows = connection.execute(
            """
            SELECT source_path, ip, retry_count FROM source_ip_history
            WHERE status = 'pending'
              AND (retry_after IS NULL OR retry_after <= ?)
            ORDER BY COALESCE(retry_after, first_seen) ASC, first_seen ASC
            LIMIT ?
            """,
            (now, limit),
        ).fetchall()

        if not pending_rows:
            connection.commit()
            return 0

        resolved_count = 0
        for row in pending_rows:
            source_path = str(row["source_path"])
            ip = str(row["ip"])
            retry_count = int(row["retry_count"] or 0)
            marker = geolocate_ip(ip)
            if marker["lookup"] == "retry":
                next_retry_count = retry_count + 1
                if next_retry_count >= MAX_RETRIES:
                    connection.execute(
                        """
                        UPDATE source_ip_history
                        SET status = ?, country = ?, city = ?, isp = ?, provider = ?, retry_count = ?, retry_after = NULL
                        WHERE source_path = ? AND ip = ?
                        """,
                        (
                            "unresolved",
                            "Unknown",
                            "Unknown",
                            "Unknown",
                            "Unknown",
                            next_retry_count,
                            source_path,
                            ip,
                        ),
                    )
                    continue

                wait_seconds = min(RETRY_MAX_SECONDS, RETRY_BASE_SECONDS * (2 ** min(next_retry_count, 6)))
                retry_after = (datetime.now(timezone.utc) + timedelta(seconds=wait_seconds)).isoformat()
                connection.execute(
                    """
                    UPDATE source_ip_history
                    SET retry_count = ?, retry_after = ?
                    WHERE source_path = ? AND ip = ?
                    """,
                    (next_retry_count, retry_after, source_path, ip),
                )
                continue

            if marker["lookup"] == "unresolved":
                connection.execute(
                    """
                    UPDATE source_ip_history
                    SET status = ?, country = ?, city = ?, isp = ?, provider = ?, retry_count = ?, retry_after = NULL
                    WHERE source_path = ? AND ip = ?
                    """,
                    (
                        "unresolved",
                        "Unknown",
                        "Unknown",
                        "Unknown",
                        "Unknown",
                        retry_count + 1,
                        source_path,
                        ip,
                    ),
                )
                continue

            connection.execute(
                """
                UPDATE source_ip_history
                SET lat = ?, lon = ?, country = ?, city = ?, isp = ?, provider = ?, status = ?, retry_count = 0, retry_after = NULL
                WHERE source_path = ? AND ip = ?
                """,
                (
                    marker["lat"],
                    marker["lon"],
                    marker["country"],
                    marker["city"],
                    marker["isp"],
                    marker["provider"],
                    "mapped",
                    source_path,
                    ip,
                ),
            )
            resolved_count += 1

        connection.commit()
    return resolved_count


def requeue_legacy_unresolved_once(limit: int = UNRESOLVED_REQUEUE_BATCH) -> int:
    with get_db_connection() as connection:
        rows = connection.execute(
            """
            SELECT source_path, ip
            FROM source_ip_history
            WHERE status = 'unresolved'
              AND COALESCE(retry_count, 0) = 0
              AND COALESCE(provider, 'Unknown') NOT IN ('Non-routable')
            ORDER BY first_seen ASC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

        if not rows:
            return 0

        now = utcnow_iso()
        for row in rows:
            connection.execute(
                """
                UPDATE source_ip_history
                SET status = 'pending', provider = 'Pending', retry_after = ?
                WHERE source_path = ? AND ip = ?
                """,
                (now, str(row["source_path"]), str(row["ip"])),
            )

        connection.commit()
    return len(rows)


def watcher_loop() -> None:
    while True:
        try:
            process_journalctl_ssh_once()
            resolved_now = resolve_pending_ips_once()
            if resolved_now == 0:
                requeue_legacy_unresolved_once()
        except Exception:
            pass
        time.sleep(WATCH_INTERVAL_SECONDS)


def start_watcher() -> None:
    global watcher_started
    with watcher_lock:
        if watcher_started:
            return
        thread = threading.Thread(target=watcher_loop, name="log-watcher", daemon=True)
        thread.start()
        watcher_started = True


def fetch_marker_payload(days: int | None = None, auth_filter: str = "all") -> dict[str, Any]:
    source_path = JOURNALCTL_SSH_SOURCE
    with get_db_connection() as connection:
        where_days = ""
        where_auth = ""
        params: tuple[Any, ...]
        if days is None:
            params = (source_path,)
        else:
            cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
            where_days = " AND first_seen >= ?"
            params = (source_path, cutoff)

        if auth_filter == "accepted":
            where_auth = " AND accepted_hits > 0"
        elif auth_filter == "refused":
            where_auth = " AND refused_hits > 0"

        rows = connection.execute(
            f"""
            SELECT source_path, ip, lat, lon, country, city, isp, provider, hits, accepted_hits, refused_hits, other_hits
            FROM source_ip_history
            WHERE source_path = ? AND status = 'mapped' AND lat IS NOT NULL AND lon IS NOT NULL{where_days}{where_auth}
            """,
            params,
        ).fetchall()

        markers: list[dict[str, Any]] = []
        area_counts: defaultdict[tuple[float, float], int] = defaultdict(int)

        for row in rows:
            area_key = (round(float(row["lat"]), 1), round(float(row["lon"]), 1))
            area_counts[area_key] += 1
            markers.append(
                {
                    "ip": row["ip"],
                    "lat": row["lat"],
                    "lon": row["lon"],
                    "country": row["country"] or "Unknown",
                    "city": row["city"] or "Unknown",
                    "isp": row["isp"] or "Unknown",
                    "provider": row["provider"] or "Unknown",
                    "hits": int(row["hits"]),
                    "accepted_hits": int(row["accepted_hits"] or 0),
                    "refused_hits": int(row["refused_hits"] or 0),
                    "other_hits": int(row["other_hits"] or 0),
                    "area_key": area_key,
                }
            )

        for marker in markers:
            area_key_tuple = tuple(marker["area_key"])
            marker["area_count"] = area_counts[area_key_tuple]
            marker.pop("area_key", None)

        stats_row = connection.execute(
            f"""
            SELECT
                COUNT(*) AS unique_ips,
                COALESCE(SUM(hits), 0) AS total_hits,
                SUM(CASE WHEN status = 'mapped' THEN 1 ELSE 0 END) AS mapped_ips
            FROM source_ip_history
            WHERE source_path = ?{where_days}{where_auth}
            """,
            params,
        ).fetchone()

    stats = {
        "unique_ips": int(stats_row["unique_ips"] or 0),
        "mapped_ips": int(stats_row["mapped_ips"] or 0),
        "total_hits": int(stats_row["total_hits"] or 0),
    }
    return {
        "markers": markers,
        "stats": stats,
        "updated_at": utcnow_iso(),
        "days": days,
        "auth_filter": auth_filter,
        "max_days": get_available_day_span(),
    }


def lookup_with_ip_api(ip: str, timeout: float = 6.0) -> dict[str, Any]:
    try:
        response = requests.get(IP_API_ENDPOINT.format(ip=ip), timeout=timeout)
        payload = response.json()
    except requests.RequestException:
        return {"lookup": "retry", "backoff_seconds": PROVIDER_RETRY_BACKOFF_SECONDS}

    if response.status_code == 429:
        return {"lookup": "retry", "backoff_seconds": PROVIDER_RATE_LIMIT_BACKOFF_SECONDS}

    if payload.get("status") != "success":
        message = str(payload.get("message") or "").lower()
        if "limit" in message or "too many" in message:
            return {"lookup": "retry", "backoff_seconds": PROVIDER_RATE_LIMIT_BACKOFF_SECONDS}
        return {"lookup": "unresolved"}

    lat = payload.get("lat")
    lon = payload.get("lon")
    if lat is None or lon is None:
        return {"lookup": "unresolved"}

    return {
        "lookup": "mapped",
        "provider": "ip-api",
        "ip": payload.get("query", ip),
        "lat": lat,
        "lon": lon,
        "country": payload.get("country", "Unknown"),
        "city": payload.get("city", "Unknown"),
        "isp": payload.get("isp", "Unknown"),
    }


def lookup_with_ipwhois(ip: str, timeout: float = 6.0) -> dict[str, Any]:
    try:
        response = requests.get(IPWHOIS_ENDPOINT.format(ip=ip), timeout=timeout)
        payload = response.json()
    except requests.RequestException:
        return {"lookup": "retry", "backoff_seconds": PROVIDER_RETRY_BACKOFF_SECONDS}

    if response.status_code in {429, 500, 502, 503, 504}:
        if response.status_code == 429:
            return {"lookup": "retry", "backoff_seconds": PROVIDER_RATE_LIMIT_BACKOFF_SECONDS}
        return {"lookup": "retry", "backoff_seconds": PROVIDER_RETRY_BACKOFF_SECONDS}

    if payload.get("success") is False:
        message = str(payload.get("message") or "").lower()
        if "limit" in message or "too many" in message or "rate" in message:
            return {"lookup": "retry", "backoff_seconds": PROVIDER_RATE_LIMIT_BACKOFF_SECONDS}
        return {"lookup": "unresolved"}

    lat = payload.get("latitude")
    lon = payload.get("longitude")
    if lat is None or lon is None:
        return {"lookup": "unresolved"}

    connection_data = payload.get("connection") or {}
    return {
        "lookup": "mapped",
        "provider": "ipwho.is",
        "ip": payload.get("ip", ip),
        "lat": lat,
        "lon": lon,
        "country": payload.get("country", "Unknown"),
        "city": payload.get("city", "Unknown"),
        "isp": connection_data.get("isp", "Unknown"),
    }


def lookup_with_ipapi_co(ip: str, timeout: float = 6.0) -> dict[str, Any]:
    try:
        response = requests.get(IPAPI_CO_ENDPOINT.format(ip=ip), timeout=timeout)
        payload = response.json()
    except requests.RequestException:
        return {"lookup": "retry", "backoff_seconds": PROVIDER_RETRY_BACKOFF_SECONDS}

    if response.status_code == 429:
        return {"lookup": "retry", "backoff_seconds": PROVIDER_RATE_LIMIT_BACKOFF_SECONDS}
    if response.status_code in {500, 502, 503, 504}:
        return {"lookup": "retry", "backoff_seconds": PROVIDER_RETRY_BACKOFF_SECONDS}

    if payload.get("error"):
        reason = str(payload.get("reason") or payload.get("message") or "").lower()
        if "rate" in reason or "limit" in reason or "too many" in reason:
            return {"lookup": "retry", "backoff_seconds": PROVIDER_RATE_LIMIT_BACKOFF_SECONDS}
        return {"lookup": "unresolved"}

    lat = payload.get("latitude")
    lon = payload.get("longitude")
    if lat is None or lon is None:
        return {"lookup": "unresolved"}

    return {
        "lookup": "mapped",
        "provider": "ipapi.co",
        "ip": payload.get("ip", ip),
        "lat": lat,
        "lon": lon,
        "country": payload.get("country_name") or payload.get("country") or "Unknown",
        "city": payload.get("city", "Unknown"),
        "isp": payload.get("org") or payload.get("asn") or "Unknown",
    }


def lookup_with_ipsb(ip: str, timeout: float = 6.0) -> dict[str, Any]:
    try:
        response = requests.get(IPSB_ENDPOINT.format(ip=ip), timeout=timeout)
        payload = response.json()
    except requests.RequestException:
        return {"lookup": "retry", "backoff_seconds": PROVIDER_RETRY_BACKOFF_SECONDS}

    if response.status_code == 429:
        return {"lookup": "retry", "backoff_seconds": PROVIDER_RATE_LIMIT_BACKOFF_SECONDS}
    if response.status_code in {500, 502, 503, 504}:
        return {"lookup": "retry", "backoff_seconds": PROVIDER_RETRY_BACKOFF_SECONDS}

    if str(payload.get("code") or "").lower() in {"error", "failed"}:
        message = str(payload.get("message") or "").lower()
        if "rate" in message or "limit" in message or "too many" in message:
            return {"lookup": "retry", "backoff_seconds": PROVIDER_RATE_LIMIT_BACKOFF_SECONDS}
        return {"lookup": "unresolved"}

    lat = payload.get("latitude")
    lon = payload.get("longitude")
    if lat is None or lon is None:
        return {"lookup": "unresolved"}

    return {
        "lookup": "mapped",
        "provider": "ip.sb",
        "ip": payload.get("ip", ip),
        "lat": lat,
        "lon": lon,
        "country": payload.get("country", "Unknown"),
        "city": payload.get("city", "Unknown"),
        "isp": payload.get("isp") or payload.get("organization") or "Unknown",
    }


def geolocate_ip(ip: str, timeout: float = 6.0) -> dict[str, Any]:
    providers = (
        ("ip-api", lookup_with_ip_api),
        ("ipwho.is", lookup_with_ipwhois),
        ("ipapi.co", lookup_with_ipapi_co),
        ("ip.sb", lookup_with_ipsb),
    )
    saw_retry = False

    for provider_name, provider in providers:
        if not provider_is_ready(provider_name):
            saw_retry = True
            continue

        result = provider(ip, timeout=timeout)
        if result["lookup"] == "mapped":
            return result
        if result["lookup"] == "retry":
            set_provider_cooldown(provider_name, int(result.get("backoff_seconds") or PROVIDER_RETRY_BACKOFF_SECONDS))
            saw_retry = True

    if saw_retry:
        return {"lookup": "retry"}
    return {"lookup": "unresolved"}


@app.before_request
def ensure_watcher_running() -> None:
    if request.endpoint in {"login", "logout", "static"}:
        return

    if login_required():
        if request.path.startswith("/api/"):
            return jsonify({"error": "authentication_required"}), 401
        return redirect(url_for("login", next=request.full_path if request.query_string else request.path))

    init_storage()
    start_watcher()


@app.route("/login", methods=["GET", "POST"])
def login() -> str | Any:
    if not auth_enabled():
        return "APP_PASSWORD or APP_PASSWORD_HASH must be set", 503

    if session.get("authenticated"):
        return redirect(url_for("index"))

    error = ""
    next_path = request.args.get("next") or url_for("index")
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""

        if hmac.compare_digest(username, AUTH_USERNAME) and verify_password(password):
            session["authenticated"] = True
            session["username"] = AUTH_USERNAME
            return redirect(request.form.get("next") or url_for("index"))

        error = "Invalid username or password"

    return render_template("login.html", error=error, next_path=next_path, username=AUTH_USERNAME)


@app.route("/logout")
def logout() -> Any:
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
def index() -> str:
    max_days = get_available_day_span()
    selected_days = parse_days_range(request.args.get("days"))
    if selected_days is not None:
        selected_days = min(selected_days, max_days)
    selected_auth_filter = parse_auth_filter(request.args.get("auth"))
    payload = fetch_marker_payload(selected_days, selected_auth_filter)
    return render_template(
        "index.html",
        markers=payload["markers"],
        stats=payload["stats"],
        updated_at=payload["updated_at"],
        active_source=source_label(),
        selected_days=selected_days,
        max_days=max_days,
        selected_auth_filter=selected_auth_filter,
        ui_refresh_ms=UI_REFRESH_MS,
    )


@app.route("/api/markers")
def markers_api() -> Any:
    max_days = get_available_day_span()
    selected_days = parse_days_range(request.args.get("days"))
    if selected_days is not None:
        selected_days = min(selected_days, max_days)
    selected_auth_filter = parse_auth_filter(request.args.get("auth"))
    return jsonify(fetch_marker_payload(selected_days, selected_auth_filter))


def is_reloader_active_process(debug_mode: bool, use_reloader: bool) -> bool:
    if not (debug_mode and use_reloader):
        return True
    return os.environ.get("WERKZEUG_RUN_MAIN") == "true"


if __name__ == "__main__":
    debug_mode = parse_bool_env("APP_DEBUG", False)
    use_reloader = debug_mode and parse_bool_env("APP_USE_RELOADER", False)
    host = os.environ.get("APP_HOST", "0.0.0.0")
    port = parse_int_env("APP_PORT", 12100)
    threaded = parse_bool_env("APP_THREADED", False)

    if is_reloader_active_process(debug_mode, use_reloader):
        init_storage()
        process_journalctl_ssh_once()
        requeue_legacy_unresolved_once()
        start_watcher()
    app.run(debug=debug_mode, use_reloader=use_reloader, threaded=threaded, port=port, host=host)
