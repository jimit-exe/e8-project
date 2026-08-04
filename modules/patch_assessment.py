"""
Patch Assessment module — Essential Eight: Patch Applications (ML1-3)
Live mode: enumerates installed software and queries NVD API for CVEs.
Demo mode: loads data/mock/patches.json.
"""
from __future__ import annotations
import json
import hashlib
import logging
import os
import platform
import subprocess
import time
from datetime import datetime, timezone, timedelta

import requests

from config import DEMO_MODE, NVD_API_KEY, CACHE_DIR, IS_WINDOWS, IS_LINUX, IS_MACOS, OS_INFO

logger = logging.getLogger(__name__)

MOCK_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "mock", "patches.json")
NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_TTL = timedelta(hours=24)

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "NONE": 4}

# NVD public rate limits: ~5 requests / rolling 30s without an API key
# (one every ~6s) and ~50 / 30s with a key (~0.6s apart). The previous 1.0s
# delay was far too aggressive for the keyless case and earned HTTP 429
# ("too many requests"), so pace to the documented limits.
_REQUEST_DELAY = 0.6 if NVD_API_KEY else 6.0
_MAX_RETRIES = 3          # retries on a 429 before giving up on a keyword
_MAX_BACKOFF = 30.0       # cap any single back-off wait (seconds)
_last_request_time = 0.0


# ---------------------------------------------------------------------------
# NVD cache helpers
# ---------------------------------------------------------------------------

def _cache_key(query: str) -> str:
    return hashlib.sha256(query.encode()).hexdigest()


def _read_cache(query: str):
    key = _cache_key(query)
    path = os.path.join(CACHE_DIR, f"nvd_{key}.json")
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r") as f:
            data = json.load(f)
        cached_at = datetime.fromisoformat(data["_cached_at"])
        if datetime.now(timezone.utc) - cached_at > CACHE_TTL:
            return None
        return data["payload"]
    except Exception:
        return None


def _write_cache(query: str, payload):
    key = _cache_key(query)
    path = os.path.join(CACHE_DIR, f"nvd_{key}.json")
    try:
        with open(path, "w") as f:
            json.dump({
                "_cached_at": datetime.now(timezone.utc).isoformat(),
                "query": query,
                "payload": payload,
            }, f)
    except Exception as exc:
        logger.warning("Failed to write NVD cache: %s", exc)


# ---------------------------------------------------------------------------
# NVD API
# ---------------------------------------------------------------------------

def _rate_limit():
    global _last_request_time
    elapsed = time.time() - _last_request_time
    if elapsed < _REQUEST_DELAY:
        time.sleep(_REQUEST_DELAY - elapsed)
    _last_request_time = time.time()


def _retry_after_seconds(resp, attempt: int) -> float:
    """How long to wait after a 429 — honour Retry-After, else exponential back-off."""
    header = resp.headers.get("Retry-After")
    if header:
        try:
            return min(float(header), _MAX_BACKOFF)
        except ValueError:
            pass
    return min(_REQUEST_DELAY * (2 ** attempt), _MAX_BACKOFF)


def _query_nvd(keyword: str) -> list[dict]:
    """Search NVD for CVEs matching a software keyword. Returns list of CVE dicts.

    Respects NVD rate limits and retries with back-off on HTTP 429 rather than
    hammering the API (which is what produced the "too many requests" errors).
    """
    cached = _read_cache(keyword)
    if cached is not None:
        logger.info("NVD cache hit for '%s'", keyword)
        return cached

    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}

    vulns = None
    for attempt in range(_MAX_RETRIES):
        _rate_limit()
        try:
            resp = requests.get(
                NVD_BASE,
                params={"keywordSearch": keyword, "resultsPerPage": 20},
                headers=headers,
                timeout=30,
            )
        except requests.RequestException as exc:
            wait = min(_REQUEST_DELAY * (2 ** attempt), _MAX_BACKOFF)
            logger.warning("NVD request error for '%s' (attempt %d/%d): %s — retrying in %.0fs",
                           keyword, attempt + 1, _MAX_RETRIES, exc, wait)
            time.sleep(wait)
            continue

        if resp.status_code == 429:
            wait = _retry_after_seconds(resp, attempt)
            logger.warning("NVD rate-limited (429) for '%s' (attempt %d/%d) — backing off %.0fs",
                           keyword, attempt + 1, _MAX_RETRIES, wait)
            time.sleep(wait)
            continue

        try:
            resp.raise_for_status()
            vulns = resp.json().get("vulnerabilities", [])
            break
        except Exception as exc:  # noqa: BLE001
            logger.error("NVD API query failed for '%s': %s", keyword, exc)
            return []

    if vulns is None:
        logger.error("NVD still rate-limited for '%s' after %d attempts; skipping",
                     keyword, _MAX_RETRIES)
        return []

    cves = []
    for item in vulns:
        cve_data = item.get("cve", {})
        cve_id = cve_data.get("id", "")
        descriptions = cve_data.get("descriptions", [])
        description = next(
            (d["value"] for d in descriptions if d.get("lang") == "en"),
            descriptions[0]["value"] if descriptions else "",
        )

        # Extract CVSS v3.1 preferentially
        metrics = cve_data.get("metrics", {})
        cvss_data = {}
        for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metric_list = metrics.get(metric_key, [])
            if metric_list:
                cvss_data = metric_list[0].get("cvssData", {})
                break

        severity = cvss_data.get("baseSeverity", "UNKNOWN").upper()
        cvss_score = cvss_data.get("baseScore")

        # Try to extract patched version from CPE match data
        patched_version = None
        configs = cve_data.get("configurations", [])
        for config in configs:
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    ve = match.get("versionEndExcluding")
                    if ve:
                        patched_version = ve
                        break

        # Published date for ML scoring
        published = cve_data.get("published", "")

        cves.append({
            "cve_id": cve_id,
            "description": description[:300],
            "cvss_score": cvss_score,
            "severity": severity,
            "patched_version": patched_version,
            "published_date": published,
        })

    _write_cache(keyword, cves)
    logger.info("NVD returned %d CVEs for '%s'", len(cves), keyword)
    return cves


# ---------------------------------------------------------------------------
# Installed software enumeration
# ---------------------------------------------------------------------------

def _get_installed_windows() -> list[tuple]:
    """Read installed software from Windows registry. Returns [(name, version), ...]."""
    software = []
    try:
        import winreg
        uninstall_paths = [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ]
        for root in (winreg.HKEY_LOCAL_MACHINE,):
            for path in uninstall_paths:
                try:
                    key = winreg.OpenKey(root, path)
                except OSError:
                    continue
                for i in range(winreg.QueryInfoKey(key)[0]):
                    try:
                        subkey_name = winreg.EnumKey(key, i)
                        subkey = winreg.OpenKey(key, subkey_name)
                        try:
                            name = winreg.QueryValueEx(subkey, "DisplayName")[0]
                            version = winreg.QueryValueEx(subkey, "DisplayVersion")[0]
                            if name and version:
                                software.append((name.strip(), version.strip()))
                        except OSError:
                            pass
                        finally:
                            winreg.CloseKey(subkey)
                    except OSError:
                        pass
                winreg.CloseKey(key)
    except Exception as exc:
        logger.error("Windows registry scan failed: %s", exc)
    return software


def _get_installed_linux() -> list[tuple]:
    """Read installed packages on Linux via dpkg or rpm."""
    software = []

    # Try dpkg first (Debian/Ubuntu)
    try:
        result = subprocess.run(
            ["dpkg", "-l"],
            capture_output=True, text=True, shell=False, timeout=30,
        )
        if result.returncode == 0:
            for line in result.stdout.splitlines():
                if line.startswith("ii"):
                    parts = line.split()
                    if len(parts) >= 3:
                        software.append((parts[1], parts[2]))
            if software:
                return software
    except FileNotFoundError:
        pass
    except Exception as exc:
        logger.warning("dpkg enumeration failed: %s", exc)

    # Try rpm (RHEL/CentOS/Fedora)
    try:
        result = subprocess.run(
            ["rpm", "-qa", "--queryformat", "%{NAME} %{VERSION}-%{RELEASE}\n"],
            capture_output=True, text=True, shell=False, timeout=30,
        )
        if result.returncode == 0:
            for line in result.stdout.strip().splitlines():
                parts = line.split(" ", 1)
                if len(parts) == 2:
                    software.append((parts[0], parts[1]))
    except FileNotFoundError:
        pass
    except Exception as exc:
        logger.warning("rpm enumeration failed: %s", exc)

    return software


def _get_installed_macos() -> list[tuple]:
    """Enumerate installed apps on macOS from .app bundles, plus Homebrew formulae."""
    import glob
    import plistlib

    software: list[tuple] = []
    seen: set[str] = set()

    app_dirs = ["/Applications", "/System/Applications",
                os.path.expanduser("~/Applications")]
    for app_dir in app_dirs:
        for app_path in glob.glob(os.path.join(app_dir, "*.app")):
            plist_path = os.path.join(app_path, "Contents", "Info.plist")
            if not os.path.exists(plist_path):
                continue
            try:
                with open(plist_path, "rb") as f:
                    plist = plistlib.load(f)
            except Exception:
                continue
            name = (plist.get("CFBundleName")
                    or os.path.splitext(os.path.basename(app_path))[0])
            version = (plist.get("CFBundleShortVersionString")
                       or plist.get("CFBundleVersion"))
            if name and version and name not in seen:
                seen.add(name)
                software.append((str(name).strip(), str(version).strip()))

    # Homebrew formulae (best-effort — brew may not be installed)
    try:
        result = subprocess.run(
            ["brew", "list", "--versions", "--formula"],
            capture_output=True, text=True, shell=False, timeout=30,
        )
        if result.returncode == 0:
            for line in result.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0] not in seen:
                    seen.add(parts[0])
                    software.append((parts[0], parts[1]))
    except FileNotFoundError:
        pass
    except Exception as exc:
        logger.warning("brew enumeration failed: %s", exc)

    return software


def _version_matches_cpe(installed_version: str, cve: dict) -> bool:
    """Simple heuristic: check if the installed version might be affected."""
    patched = cve.get("patched_version")
    if not patched:
        return True  # Can't determine — assume affected
    try:
        from packaging.version import Version
        return Version(installed_version) < Version(patched)
    except Exception:
        # Fallback: string comparison
        return installed_version != patched


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def run(progress_cb=None) -> dict:
    """Run the patch assessment.

    ``progress_cb`` is an optional ``callable(done, total, message)`` used by the
    background job runner to report live progress while NVD is being queried.
    """
    scan_time = datetime.now(timezone.utc).isoformat()
    mode_used = "demo"

    if not DEMO_MODE:
        try:
            packages = _run_live(progress_cb)
            mode_used = "live"
        except Exception as exc:
            logger.warning("Live patch scan failed, falling back to demo: %s", exc)
            packages = _load_demo()
    else:
        packages = _load_demo()

    total = len(packages)
    vuln_packages = [p for p in packages if p["status"] == "vulnerable"]
    up_to_date = total - len(vuln_packages)

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "NONE": 0}
    for p in vuln_packages:
        for cve in p.get("cves", []):
            sev = cve.get("severity", "NONE").upper()
            if sev in severity_counts:
                severity_counts[sev] += 1

    score = round((up_to_date / total) * 100) if total else 0

    return {
        "module": "patch_assessment",
        "title": "Patch Applications",
        "score": score,
        "total": total,
        "patched": up_to_date,
        "unpatched": len(vuln_packages),
        "severity_counts": severity_counts,
        "packages": sorted(
            packages,
            key=lambda p: SEVERITY_ORDER.get(
                p["cves"][0]["severity"] if p["cves"] else "NONE", 99
            ),
        ),
        "scan_time": scan_time,
        "os_info": OS_INFO,
        "demo": mode_used == "demo",
    }


def _run_live(progress_cb=None) -> list[dict]:
    """Perform a live scan: enumerate software, query NVD.

    Reports progress via ``progress_cb(done, total, message)`` if provided.
    """
    if IS_WINDOWS:
        installed = _get_installed_windows()
    elif IS_LINUX:
        installed = _get_installed_linux()
    elif IS_MACOS:
        installed = _get_installed_macos()
    else:
        raise RuntimeError(f"Unsupported platform: {platform.system()}")

    if not installed:
        raise RuntimeError("No installed software detected")

    logger.info("Found %d installed packages, querying NVD...", len(installed))

    # Limit to first 50 to stay within reasonable API usage
    subset = installed[:50]
    total = len(subset)
    packages = []
    for i, (name, version) in enumerate(subset):
        if progress_cb:
            progress_cb(i, total, name)
        cves = _query_nvd(name)
        matching_cves = [c for c in cves if _version_matches_cpe(version, c)]

        pkg = {
            "name": name,
            "installed_version": version,
            "version": version,
            "cves": matching_cves,
            "cve_ids": [c["cve_id"] for c in matching_cves],
            "status": "vulnerable" if matching_cves else "up_to_date",
            "patched": len(matching_cves) == 0,
            "severity": (
                matching_cves[0]["severity"] if matching_cves else "NONE"
            ),
        }
        packages.append(pkg)

    if progress_cb:
        progress_cb(total, total, "done")

    return packages


def _load_demo() -> list[dict]:
    """Load mock data and normalise to the live output structure."""
    with open(MOCK_PATH) as f:
        data = json.load(f)

    packages = []
    for p in data["packages"]:
        cves = []
        for cve_id in p.get("cve_ids", []):
            cves.append({
                "cve_id": cve_id,
                "description": f"Known vulnerability in {p['name']}",
                "cvss_score": {"CRITICAL": 9.8, "HIGH": 7.5, "MEDIUM": 5.3, "LOW": 3.1, "NONE": 0}.get(
                    p.get("severity", "NONE"), 5.0
                ),
                "severity": p.get("severity", "NONE"),
                "patched_version": None,
                "published_date": "2023-03-01T00:00:00Z",
            })
        packages.append({
            "name": p["name"],
            "installed_version": p["version"],
            "version": p["version"],
            "cves": cves,
            "cve_ids": p.get("cve_ids", []),
            "status": "vulnerable" if not p["patched"] else "up_to_date",
            "patched": p["patched"],
            "severity": p.get("severity", "NONE"),
        })
    return packages
