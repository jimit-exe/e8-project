"""
Lightweight in-process background job manager.

Slow work — chiefly the live NVD CVE lookups behind Patch Applications — is run
on a daemon thread so the HTTP request returns immediately and the browser stays
responsive. Each job tracks coarse progress the frontend can poll.

Jobs live in memory only, which is fine for the single-process dev/demo server
this app targets. On restart, in-flight jobs are lost; the frontend simply
starts a fresh scan.
"""
from __future__ import annotations

import logging
import threading
import uuid
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

_jobs: dict[str, dict] = {}
_lock = threading.Lock()
_MAX_JOBS = 100  # keep memory bounded; oldest finished jobs are evicted first


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def create_job(kind: str) -> str:
    """Register a new job and return its id."""
    job_id = uuid.uuid4().hex
    with _lock:
        _jobs[job_id] = {
            "id": job_id,
            "kind": kind,
            "status": "queued",  # queued | running | done | error
            "progress": {"done": 0, "total": 0, "phase": "", "message": ""},
            "result": None,
            "error": None,
            "created_at": _now(),
            "finished_at": None,
        }
        _evict_old()
    return job_id


def _evict_old() -> None:
    """Drop the oldest finished jobs once we exceed the cap. Caller holds _lock."""
    if len(_jobs) <= _MAX_JOBS:
        return
    finished = [j for j in _jobs.values() if j["status"] in ("done", "error")]
    finished.sort(key=lambda j: j["finished_at"] or "")
    for job in finished[: len(_jobs) - _MAX_JOBS]:
        _jobs.pop(job["id"], None)


def get_job(job_id: str) -> dict | None:
    with _lock:
        job = _jobs.get(job_id)
        return dict(job) if job else None


def _update_progress(job_id: str, **fields) -> None:
    with _lock:
        job = _jobs.get(job_id)
        if not job:
            return
        job["progress"].update(fields)
        if job["status"] == "queued":
            job["status"] = "running"


def run(job_id: str, target, *args, **kwargs) -> None:
    """
    Run ``target(progress, *args, **kwargs)`` on a daemon thread, where
    ``progress`` is a keyword-only callable the target uses to report progress,
    e.g. ``progress(done=3, total=50, message="Checking Firefox")``.

    The target's return value is stored as the job result.
    """
    def progress(**fields):
        _update_progress(job_id, **fields)

    def _worker():
        with _lock:
            if job_id in _jobs:
                _jobs[job_id]["status"] = "running"
        try:
            result = target(progress, *args, **kwargs)
            with _lock:
                job = _jobs.get(job_id)
                if job:
                    job["result"] = result
                    job["status"] = "done"
                    job["finished_at"] = _now()
        except Exception as exc:  # noqa: BLE001
            logger.exception("Background job %s (%s) failed", job_id, kind_of(job_id))
            with _lock:
                job = _jobs.get(job_id)
                if job:
                    job["error"] = str(exc)
                    job["status"] = "error"
                    job["finished_at"] = _now()

    threading.Thread(target=_worker, daemon=True, name=f"job-{job_id[:8]}").start()


def kind_of(job_id: str) -> str:
    job = _jobs.get(job_id)
    return job["kind"] if job else "?"
