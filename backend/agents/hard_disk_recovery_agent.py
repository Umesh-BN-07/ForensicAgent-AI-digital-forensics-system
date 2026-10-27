"""Image-based SSD file carving integration for ForensicAgent.

Uses PhotoRec on a forensic disk image, never on a live physical disk.
The destination must be on a different physical drive from the image source.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SUPPORTED_IMAGE_SUFFIXES = {".dd", ".img", ".raw", ".001", ".e01", ".ex01"}


class HardDiskRecoveryAgent:
    def __init__(self, photorec_path: str, recovery_root: str, deleted_agent: Any):
        self.photorec_path = Path(photorec_path).expanduser().resolve()
        self.recovery_root = Path(recovery_root).expanduser().resolve()
        self.deleted_agent = deleted_agent

    @staticmethod
    def sha256(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    @staticmethod
    def _drive_root(path: Path) -> str:
        # Windows paths resolve to a drive root (e.g. C:\\). On non-Windows,
        # this falls back to the filesystem root.
        drive, _ = os.path.splitdrive(str(path))
        return drive.casefold() if drive else str(path.anchor).casefold()

    def recover_image(self, image_path: str, case_id: str | None = None) -> dict:
        image = Path(image_path).expanduser().resolve()
        if not image.is_file():
            raise FileNotFoundError("The forensic image file does not exist.")
        if image.suffix.lower() not in SUPPORTED_IMAGE_SUFFIXES:
            raise ValueError(
                "Provide a forensic disk image (.dd, .img, .raw, .001, .e01, or .ex01), "
                "not a live physical-drive path."
            )
        if not self.photorec_path.is_file():
            raise FileNotFoundError(
                f"PhotoRec executable not found: {self.photorec_path}. "
                "Install TestDisk/PhotoRec and configure its executable path."
            )

        # Avoid writing recovered output to the same drive as the image.
        self.recovery_root.mkdir(parents=True, exist_ok=True)
        if self._drive_root(image) == self._drive_root(self.recovery_root):
            raise ValueError(
                "The forensic image and recovery destination appear to be on the same drive. "
                "Choose an image stored on an external drive and configure recovered_deleted "
                "on a different physical drive before proceeding."
            )

        case_id = case_id or datetime.now().strftime("SSD_%Y%m%d_%H%M%S")
        case_dir = self.recovery_root / f"hard_disk_{case_id}"
        case_dir.mkdir(parents=True, exist_ok=False)
        output_base = case_dir / "photorec_output"
        log_path = case_dir / "photorec.log"

        # PhotoRec's documented scripted-run interface. It scans the image file,
        # not the physical SSD. partition_none lets PhotoRec inspect an image
        # without a conventional partition table; PhotoRec may still need a
        # different partition selection for some image layouts.
        command = [
            str(self.photorec_path),
            "/log",
            "/logname", str(log_path),
            "/d", str(output_base),
            "/cmd", str(image),
            "partition_none,fileopt,everything,enable,search",
        ]

        try:
            completed = subprocess.run(
                command,
                cwd=str(case_dir),
                capture_output=True,
                text=True,
                timeout=24 * 60 * 60,
                check=False,
                shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                "PhotoRec exceeded the 24-hour safety timeout. Check its log and output folder."
            ) from exc

        # PhotoRec may use nonzero exit codes for some partial outcomes; retain
        # its output and report the exit code rather than deleting any recovered data.
        recovered_files = []
        for path in case_dir.rglob("*"):
            if not path.is_file() or path == log_path:
                continue
            if path.suffix.lower() in {".log", ".txt"} and path.name.lower().startswith("photorec"):
                continue

            try:
                source_hash = self.sha256(path)
                analysis = self.deleted_agent.analyze_recovered_file(str(path))
                recovered_files.append({
                    "recovered_path": str(path),
                    "filename": path.name,
                    "size_bytes": path.stat().st_size,
                    "sha256": source_hash,
                    "analysis": analysis,
                    "status": "RECOVERED",
                })
            except Exception as exc:
                recovered_files.append({
                    "recovered_path": str(path),
                    "filename": path.name,
                    "size_bytes": path.stat().st_size if path.exists() else 0,
                    "sha256": None,
                    "analysis": None,
                    "status": "ANALYSIS_FAILED",
                    "error": str(exc),
                })

        return {
            "success": completed.returncode == 0 and bool(recovered_files),
            "case_id": case_id,
            "source_image": str(image),
            "recovery_directory": str(case_dir),
            "photorec_executable": str(self.photorec_path),
            "photorec_return_code": completed.returncode,
            "stdout_tail": (completed.stdout or "")[-4000:],
            "stderr_tail": (completed.stderr or "")[-4000:],
            "log_path": str(log_path),
            "recovered_count": len(recovered_files),
            "files": recovered_files,
            "limitations": [
                "PhotoRec file carving may not preserve original filenames or folders.",
                "A recovered file may be incomplete or corrupted; validate before relying on it.",
                "SSD TRIM may have made deleted data unrecoverable.",
                "This scan operates on a forensic image and does not recover directly from a live disk.",
            ],
        }
