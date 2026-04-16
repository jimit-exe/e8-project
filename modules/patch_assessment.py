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

from config import DEMO_MODE, NVD_API_KEY, CACHE_DIR, IS_WINDOWS, IS_LINUX, OS_INFO

logger = logging.getLogger(__name__)

MOCK_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "mock", "patches.json")
NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_TTL = timedelta(hours=24)

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "NONE": 4}

# Rate limiting: 5 req / 30s without key, 50 req / 30s with key
_REQUEST_DELAY = 1.0 if not NVD_API_KEY else 0.6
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


def _query_nvd(keyword: str) -> list[dict]:
    """Search NVD for CVEs matching a software keyword. Returns list of CVE dicts."""
    cached = _read_cache(keyword)
    if cached is not None:
        logger.info("NVD cache hit for '%s'", keyword)
        return cached

    headers = {}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY

    _rate_limit()

    try:
        resp = requests.get(
            NVD_BASE,
            params={"keywordSearch": keyword, "resultsPerPage": 20},
            headers=headers,
            timeout=30,
        )
        resp.raise_for_status()
        vulns = resp.json().get("vulnerabilities", [])
    except Exception as exc:
        logger.error("NVD API query failed for '%s': %s", keyword, exc)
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

def run() -> dict:
    scan_time = datetime.now(timezone.utc).isoformat()
    mode_used = "demo"

    if not DEMO_MODE:
        try:
            packages = _run_live()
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


def _run_live() -> list[dict]:
    """Perform a live scan: enumerate software, query NVD."""
    if IS_WINDOWS:
        installed = _get_installed_windows()
    elif IS_LINUX:
        installed = _get_installed_linux()
    else:
        raise RuntimeError(f"Unsupported platform: {platform.system()}")

    if not installed:
        raise RuntimeError("No installed software detected")

    logger.info("Found %d installed packages, querying NVD...", len(installed))

    # Limit to first 50 to stay within reasonable API usage
    packages = []
    for name, version in installed[:50]:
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
