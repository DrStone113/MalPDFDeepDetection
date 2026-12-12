from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import threading
from typing import TYPE_CHECKING, Any
import uuid

from malpdf.cdr.engine import CDRAuditLog

if TYPE_CHECKING:
    from malpdf.scanner.engine import ScanResult


@dataclass
class ScanJob:
    scan_id: str
    file_name: str
    raw_bytes: bytes
    file_size_bytes: int
    sha256: str
    created_at: str
    status: str = "PENDING"
    batch_id: str | None = None
    scan_result: ScanResult | None = None
    sanitized_bytes: bytes | None = None
    cdr_audit: CDRAuditLog | None = None
    post_scan_verification: dict[str, Any] | None = None
    error_message: str | None = None
    disarm_seq: int = 0

    def to_summary(self) -> dict[str, Any]:
        sr = self.scan_result
        summary: dict[str, Any] = {
            "scan_id": self.scan_id,
            "file_name": self.file_name,
            "file_size_bytes": self.file_size_bytes,
            "sha256": self.sha256,
            "created_at": self.created_at,
            "status": self.status,
            "batch_id": self.batch_id,
            "verdict": sr.verdict if sr else "PENDING",
            "malware_probability": sr.malware_probability if sr else None,
            "has_scan_result": sr is not None,
            "has_sanitized": self.sanitized_bytes is not None,
            "error_message": self.error_message,
        }
        if sr is not None:
            top_tax = sr.threat_taxonomy if isinstance(sr.threat_taxonomy, dict) else {}
            dos = sr.forensic_dossier if isinstance(sr.forensic_dossier, dict) else {}
            dos_tax = dos.get("threat_taxonomy") if isinstance(dos.get("threat_taxonomy"), dict) else {}
            raw_heads = top_tax.get("ml_label_predictions")
            if raw_heads is None:
                raw_heads = dos_tax.get("ml_label_predictions")
            raw_detected = top_tax.get("detected_count")
            if raw_detected is None:
                raw_detected = dos_tax.get("detected_count")
            proj_tax: dict[str, Any] = {}
            if raw_heads is not None:
                proj_tax["ml_label_predictions"] = [
                    {"evidence_status": h.get("evidence_status")} if isinstance(h, dict) else h for h in raw_heads
                ]
            if raw_detected is not None:
                proj_tax["detected_count"] = raw_detected
            summary["prediction_available"] = sr.prediction_available
            summary["is_ood"] = sr.is_ood
            summary["threat_taxonomy"] = proj_tax
            summary["forensic_dossier"] = {
                "encryption_analysis": {
                    "password_locked": bool((dos.get("encryption_analysis") or {}).get("password_locked"))
                },
                "js_semantics": {
                    "is_verified_benign_js": bool((dos.get("js_semantics") or {}).get("is_verified_benign_js"))
                },
                "threat_scripts": [
                    {"is_verified_benign": bool(s.get("is_verified_benign"))}
                    for s in (dos.get("threat_scripts") or [])
                    if isinstance(s, dict)
                ],
            }
        return summary

    def to_detail(self) -> dict[str, Any]:
        data = self.to_summary()
        data["scan_result"] = self.scan_result.to_dict() if self.scan_result else None
        data["cdr_audit"] = self.cdr_audit.to_dict() if self.cdr_audit else None
        if data["cdr_audit"] is not None and self.post_scan_verification is not None:
            data["cdr_audit"]["post_scan_verification"] = self.post_scan_verification
        return data


_STATUS_LABELS_VI: dict[str, str] = {
    "QUEUED": "Đang chờ kiểm tra",
    "SCANNING": "Đang kiểm tra tệp",
    "SCANNED": "Đã kiểm tra xong",
    "DISARMING": "Đang làm sạch tệp",
    "DISARMED": "Đã làm sạch xong",
    "FAILED": "Xử lý thất bại",
}


class ScanJobStore:
    def __init__(
        self,
        max_jobs: int = 200,
        quarantine_dir: Path | str = "data/quarantine",
        max_total_bytes: int = 512 * 1024 * 1024,
    ) -> None:
        self._max_jobs = max_jobs
        self._max_total_bytes = max_total_bytes
        self._jobs: dict[str, ScanJob] = {}
        self._lock = threading.RLock()
        self._quarantine_dir = Path(quarantine_dir)
        self._audit_logs: deque[dict[str, Any]] = deque(maxlen=500)

    def _enforce_memory_budget(self, reserve_id: str | None = None) -> None:
        def _job_bytes(item: ScanJob) -> int:
            return len(item.raw_bytes) + (len(item.sanitized_bytes) if item.sanitized_bytes else 0)

        total = sum(_job_bytes(j) for j in self._jobs.values())
        if total <= self._max_total_bytes:
            return
        for job_id in list(self._jobs.keys()):
            if total <= self._max_total_bytes or len(self._jobs) <= 1:
                break
            if job_id == reserve_id or self._jobs[job_id].status in {"SCANNING", "DISARMING"}:
                continue
            total -= _job_bytes(self._jobs[job_id])
            del self._jobs[job_id]

    def create_job(
        self,
        raw_bytes: bytes,
        file_name: str,
        batch_id: str | None = None,
        *,
        sha256: str | None = None,
    ) -> ScanJob:
        with self._lock:
            scan_id = f"job-{uuid.uuid4().hex[:12]}"
            digest = (
                sha256 if (isinstance(sha256, str) and len(sha256) == 64) else hashlib.sha256(raw_bytes).hexdigest()
            )
            created_at = datetime.now(timezone.utc).isoformat()
            job = ScanJob(
                scan_id=scan_id,
                file_name=file_name,
                raw_bytes=raw_bytes,
                file_size_bytes=len(raw_bytes),
                sha256=digest,
                created_at=created_at,
                status="PENDING",
                batch_id=batch_id,
            )
            if len(self._jobs) >= self._max_jobs:
                evict_id = next(
                    (jid for jid, item in self._jobs.items() if item.status not in {"SCANNING", "DISARMING"}),
                    None,
                )
                if evict_id is not None:
                    del self._jobs[evict_id]
            self._jobs[scan_id] = job
            self._enforce_memory_budget(reserve_id=scan_id)
            self.record_audit("JOB_CREATED", {"scan_id": scan_id, "file_name": file_name, "sha256": digest})
            return job

    def get_job(self, scan_id: str) -> ScanJob | None:
        with self._lock:
            return self._jobs.get(scan_id)

    def list_jobs(self, batch_id: str | None = None, limit: int = 50) -> list[ScanJob]:
        with self._lock:
            jobs = list(self._jobs.values())
            if batch_id is not None:
                jobs = [j for j in jobs if j.batch_id == batch_id]
            jobs.sort(key=lambda j: j.created_at, reverse=True)
            return jobs[:limit]

    def begin_disarm(self, scan_id: str) -> int:
        with self._lock:
            job = self._jobs.get(scan_id)
            if job is None:
                return 0
            job.disarm_seq += 1
            job.sanitized_bytes = None
            job.status = "DISARMING"
            job.error_message = None
            self.record_audit(
                "STATUS_CHANGED",
                {
                    "scan_id": scan_id,
                    "file_name": job.file_name,
                    "status": "DISARMING",
                    "action": _STATUS_LABELS_VI["DISARMING"],
                    "error": None,
                },
            )
            return job.disarm_seq

    def set_status(self, scan_id: str, status: str, error: str | None = None, *, attempt_id: int | None = None) -> None:
        with self._lock:
            job = self._jobs.get(scan_id)
            if job is not None:
                if attempt_id is not None and job.disarm_seq != attempt_id:
                    return
                if status == "DISARMING":
                    job.disarm_seq += 1
                if status in {"DISARMING", "FAILED"}:
                    job.sanitized_bytes = None
                job.status = status
                job.error_message = error
                self.record_audit(
                    "STATUS_CHANGED",
                    {
                        "scan_id": scan_id,
                        "file_name": job.file_name,
                        "status": status,
                        "action": _STATUS_LABELS_VI.get(status, f"Trạng thái: {status}"),
                        "error": error,
                    },
                )

    def attach_scan_result(self, scan_id: str, scan_result: ScanResult) -> None:
        with self._lock:
            job = self._jobs.get(scan_id)
            if job is not None:
                job.scan_result = scan_result
                job.status = "SCANNED"
                scan_action = (
                    "Vượt ngưỡng cảnh báo"
                    if scan_result.verdict == "MALICIOUS"
                    else ("Dưới ngưỡng cảnh báo" if scan_result.verdict == "BENIGN" else "Chưa có điểm đánh giá")
                )
                self.record_audit(
                    "SCAN_COMPLETED",
                    {
                        "scan_id": scan_id,
                        "verdict": scan_result.verdict,
                        "malware_probability": scan_result.malware_probability,
                        "latency_ms": scan_result.latency_ms,
                        "file_name": job.file_name,
                        "action": scan_action,
                    },
                )
                if scan_result.verdict == "MALICIOUS":
                    self.quarantine_bytes(job.raw_bytes, job.file_name, job.sha256)

    def attach_sanitized(
        self,
        scan_id: str,
        sanitized_bytes: bytes,
        cdr_audit: CDRAuditLog,
        post_scan_verification: dict[str, Any],
        *,
        attempt_id: int | None = None,
    ) -> bool:
        with self._lock:
            job = self._jobs.get(scan_id)
            if job is None:
                return False
            if attempt_id is not None and job.disarm_seq != attempt_id:
                return False
            job.cdr_audit = cdr_audit
            job.post_scan_verification = post_scan_verification
            audit_ok = (
                bool(sanitized_bytes)
                and bool(cdr_audit.is_sanitized)
                and not bool(cdr_audit.quarantine_recommended)
                and int(getattr(cdr_audit, "original_pages", 0)) > 0
                and int(getattr(cdr_audit, "sanitized_pages", 0)) == int(getattr(cdr_audit, "original_pages", 0))
            )
            rescan_ok = (
                post_scan_verification.get("prediction_available") is True
                and post_scan_verification.get("verdict_after") == "BENIGN"
            )
            if not (audit_ok and rescan_ok):
                job.sanitized_bytes = None
                err_code = "cdr_post_scan_verification_failed" if audit_ok else "cdr_output_requires_quarantine"
                self.set_status(scan_id, "FAILED", error=err_code, attempt_id=attempt_id)
                return False
            job.sanitized_bytes = sanitized_bytes
            job.status = "DISARMED"
            job.error_message = None
            self._enforce_memory_budget(reserve_id=scan_id)
            removed_cnt = len(cdr_audit.removed_triggers)
            disarm_action = (
                f"Đã gỡ {removed_cnt} khóa kích hoạt"
                if removed_cnt > 0
                else "Không có khóa cần gỡ; đã xuất lại bản sạch"
            )
            self.record_audit(
                "DISARM_COMPLETED",
                {
                    "scan_id": scan_id,
                    "file_name": job.file_name,
                    "verdict": str(post_scan_verification.get("verdict_after") or "UNAVAILABLE"),
                    "sanitized_pages": cdr_audit.sanitized_pages,
                    "neutralized_scripts": cdr_audit.neutralized_scripts,
                    "latency_ms": cdr_audit.disarm_latency_ms,
                    "action": disarm_action,
                },
            )
            return True

    def delete_job(self, scan_id: str) -> bool:
        with self._lock:
            if scan_id in self._jobs:
                fname = self._jobs[scan_id].file_name
                del self._jobs[scan_id]
                self.record_audit(
                    "JOB_DELETED",
                    {"scan_id": scan_id, "file_name": fname, "action": "Đã xóa khỏi lịch sử"},
                )
                return True
            return False

    def quarantine_bytes(self, raw_bytes: bytes, file_name: str, sha256: str) -> Path:
        self._quarantine_dir.mkdir(parents=True, exist_ok=True)
        safe_name = f"{sha256[:16]}_{Path(file_name).name}"
        target_path = self._quarantine_dir / safe_name
        target_path.write_bytes(raw_bytes)
        self.record_audit(
            "QUARANTINE_ISOLATED",
            {
                "file_name": file_name,
                "verdict": "MALICIOUS",
                "sha256": sha256,
                "path": str(target_path),
                "action": "Đã lưu vào khu cách ly",
            },
        )
        return target_path

    def list_quarantine(self) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        if not self._quarantine_dir.exists():
            return entries
        for p in self._quarantine_dir.glob("*"):
            if p.is_file():
                stat = p.stat()
                parts = p.name.split("_", 1)
                sha_prefix = parts[0] if len(parts) > 1 else ""
                orig_name = parts[1] if len(parts) > 1 else p.name
                entries.append(
                    {
                        "file_name": orig_name,
                        "stored_name": p.name,
                        "sha256_prefix": sha_prefix,
                        "size_bytes": stat.st_size,
                        "quarantined_at": datetime.fromtimestamp(stat.st_ctime, tz=timezone.utc).isoformat(),
                        "path": str(p),
                    }
                )
        entries.sort(key=lambda x: x["quarantined_at"], reverse=True)
        return entries

    def get_quarantine_bytes(self, stored_name: str) -> bytes | None:
        target = (self._quarantine_dir / stored_name).resolve()
        if target.parent != self._quarantine_dir.resolve():
            return None
        if target.is_file():
            return target.read_bytes()
        return None

    def record_audit(self, event_type: str, details: dict[str, Any]) -> None:
        entry = {
            "event_id": uuid.uuid4().hex,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event_type,
            "details": details,
        }
        self._audit_logs.appendleft(entry)

    def get_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._audit_logs)[:limit]
