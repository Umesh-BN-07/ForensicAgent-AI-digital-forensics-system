import os
import hashlib
import string
import json
import csv
import shutil
from datetime import datetime, timezone


class DeletedFilesAgent:
    """Scan, recover, and analyze files from the Windows Recycle Bin."""

    def __init__(self, recovery_folder=None):
        if recovery_folder is None:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            recovery_folder = os.path.join(base_dir, "recovered_deleted")

        self.recovery_folder = os.path.abspath(recovery_folder)
        os.makedirs(self.recovery_folder, exist_ok=True)

    # --------------------------------------------------
    # Hash calculation
    # --------------------------------------------------

    def calculate_sha256(self, file_path):
        sha256 = hashlib.sha256()

        try:
            with open(file_path, "rb") as file:
                for chunk in iter(lambda: file.read(1024 * 1024), b""):
                    sha256.update(chunk)
            return sha256.hexdigest()
        except (OSError, ValueError):
            return None

    # --------------------------------------------------
    # Recycle Bin metadata
    # --------------------------------------------------

    def filetime_to_datetime(self, filetime):
        try:
            if not filetime:
                return None

            timestamp = (filetime - 116444736000000000) / 10000000
            return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            return None

    def parse_i_file(self, i_file):
        """Parse Windows Recycle Bin $I metadata versions 1 and 2."""
        try:
            with open(i_file, "rb") as file:
                data = file.read()

            if len(data) < 24:
                return None

            version = int.from_bytes(data[0:8], "little")
            file_size = int.from_bytes(data[8:16], "little")
            deletion_time = int.from_bytes(data[16:24], "little")

            if version == 1:
                path_bytes = data[24:]
            elif version == 2:
                if len(data) < 28:
                    return None

                path_length = int.from_bytes(data[24:28], "little")
                expected_length = path_length * 2

                if len(data) < 28 + expected_length:
                    return None

                path_bytes = data[28:28 + expected_length]
            else:
                return None

            original_path = path_bytes.decode(
                "utf-16le", errors="strict"
            ).split("\x00", 1)[0]

            if not original_path:
                return None

            return {
                "metadata_version": version,
                "original_path": original_path,
                "file_size": file_size,
                "deleted_time": self.filetime_to_datetime(deletion_time),
            }

        except (OSError, UnicodeError, ValueError) as error:
            print(f"Could not parse metadata {i_file}: {error}")
            return None

    # --------------------------------------------------
    # Find Recycle Bin folders
    # --------------------------------------------------

    def get_drives(self):
        return [
            f"{letter}:\\"
            for letter in string.ascii_uppercase
            if os.path.exists(f"{letter}:\\")
        ]

    def find_recycle_bins(self):
        recycle_bins = []

        for drive in self.get_drives():
            recycle_path = os.path.join(drive, "$Recycle.Bin")

            if not os.path.isdir(recycle_path):
                continue

            try:
                for sid in os.listdir(recycle_path):
                    sid_path = os.path.join(recycle_path, sid)
                    if os.path.isdir(sid_path):
                        recycle_bins.append(sid_path)
            except OSError as error:
                print(f"Could not list {recycle_path}: {error}")

        return recycle_bins

    # --------------------------------------------------
    # Check whether a Recycle Bin data file is readable
    # --------------------------------------------------

    def check_data_file(self, data_path):
        """Return a status and whether the source file can be read."""
        if not data_path or not os.path.lexists(data_path):
            return "DATA_MISSING", False

        if os.path.islink(data_path):
            return "UNSUPPORTED_LINK", False

        if not os.path.isfile(data_path):
            if os.path.isdir(data_path):
                return "DIRECTORY_NOT_SUPPORTED", False
            return "NOT_A_REGULAR_FILE", False

        try:
            with open(data_path, "rb") as file:
                file.read(1)
            return "AVAILABLE", True
        except PermissionError:
            return "ACCESS_DENIED", False
        except OSError as error:
            return f"READ_ERROR: {error}", False

    # --------------------------------------------------
    # Scan deleted files
    # --------------------------------------------------

    def scan(self):
        results = []

        for recycle_bin in self.find_recycle_bins():
            try:
                filenames = os.listdir(recycle_bin)
            except OSError as error:
                print(f"Could not list {recycle_bin}: {error}")
                continue

            for filename in filenames:
                if not filename.startswith("$I"):
                    continue

                i_path = os.path.join(recycle_bin, filename)
                metadata = self.parse_i_file(i_path)
                if not metadata:
                    continue

                # The $I file contains metadata. Its matching $R entry
                # contains the deleted file data.
                r_path = os.path.join(recycle_bin, "$R" + filename[2:])
                status, recoverable = self.check_data_file(r_path)

                results.append({
                    "metadata_file": i_path,
                    "data_file": r_path if os.path.lexists(r_path) else None,
                    "original_path": metadata["original_path"],
                    "file_size": metadata["file_size"],
                    "deleted_time": metadata["deleted_time"],
                    "metadata_version": metadata["metadata_version"],
                    "recoverable": recoverable,
                    "recovery_status": status,
                    "recovered_path": None,
                    "sha256": None,
                    "analysis": None,
                })

        return results

    # --------------------------------------------------
    # Recover a file
    # --------------------------------------------------

    def recover_file(self, source_path, original_path):
        """Copy the actual $R data file and verify the recovered copy."""
        if not source_path:
            raise ValueError("Source file path was not provided.")

        status, available = self.check_data_file(source_path)
        if not available:
            raise OSError(f"Cannot recover source file. Status: {status}")

        original_name = os.path.basename(
            str(original_path).replace("\\", "/")
        )
        if not original_name or original_name in (".", ".."):
            original_name = "recovered_file"

        safe_name = "".join(
            char if char.isalnum() or char in "._- " else "_"
            for char in original_name
        ).strip(" .") or "recovered_file"

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        destination = os.path.join(
            self.recovery_folder, f"{timestamp}_{safe_name}"
        )

        source_size = os.path.getsize(source_path)
        shutil.copy2(source_path, destination)

        try:
            if not os.path.isfile(destination):
                raise OSError("Recovery copy was not created.")

            recovered_size = os.path.getsize(destination)
            if recovered_size != source_size:
                raise OSError(
                    f"Size mismatch: source={source_size}, "
                    f"recovered={recovered_size}"
                )

            source_hash = self.calculate_sha256(source_path)
            recovered_hash = self.calculate_sha256(destination)

            if not source_hash or not recovered_hash:
                raise OSError("Could not verify the recovered file hash.")

            if source_hash != recovered_hash:
                raise OSError("SHA-256 verification failed.")

        except Exception:
            # Do not leave a partial or unverified recovery presented as valid.
            try:
                if os.path.exists(destination):
                    os.remove(destination)
            except OSError:
                pass
            raise

        return {
            "recovered_path": destination,
            "sha256": recovered_hash,
            "file_size": recovered_size,
            "recovery_status": "RECOVERED",
        }

    # --------------------------------------------------
    # Detect file type
    # --------------------------------------------------

    def detect_file_type(self, file_path):
        extension = os.path.splitext(file_path)[1].lower()

        mapping = {
            ".log": "LOG",
            ".txt": "TEXT",
            ".md": "TEXT",
            ".csv": "CSV",
            ".json": "JSON",
            ".xml": "XML",
            ".html": "HTML",
            ".htm": "HTML",
            ".eml": "EMAIL",
            ".pdf": "PDF",
            ".docx": "DOCX",
            ".xlsx": "EXCEL",
            ".xlsm": "EXCEL",
            ".xls": "EXCEL",
            ".png": "IMAGE",
            ".jpg": "IMAGE",
            ".jpeg": "IMAGE",
            ".bmp": "IMAGE",
            ".gif": "IMAGE",
            ".tiff": "IMAGE",
            ".webp": "IMAGE",
            ".py": "TEXT",
            ".java": "TEXT",
            ".c": "TEXT",
            ".cpp": "TEXT",
            ".h": "TEXT",
            ".sql": "TEXT",
        }

        return mapping.get(extension, "BINARY")

    # --------------------------------------------------
    # Text and log analysis
    # --------------------------------------------------

    def analyze_text(self, file_path):
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as file:
                content = file.read()
        except OSError as error:
            return {"type": "TEXT", "status": "FAILED", "error": str(error)}

        result = self.analyze_text_content(content)
        result.update({
            "type": "TEXT",
            "status": "ANALYZED",
            "characters": len(content),
            "lines": len(content.splitlines()),
        })
        return result

    def analyze_log(self, file_path):
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as file:
                lines = file.readlines()
        except OSError as error:
            return {"type": "LOG", "status": "FAILED", "error": str(error)}

        failed = success = access = downloads = deletions = 0
        suspicious = []

        for line in lines:
            upper = line.upper()

            if "LOGIN_FAILED" in upper or "LOGIN FAILED" in upper:
                failed += 1
                suspicious.append(line.strip())
            if "LOGIN_SUCCESS" in upper or "LOGIN SUCCESS" in upper:
                success += 1
            if "FILE_ACCESS" in upper or "FILE ACCESS" in upper:
                access += 1
            if "FILE_DOWNLOAD" in upper or "FILE DOWNLOAD" in upper:
                downloads += 1
                suspicious.append(line.strip())
            if "LOG_DELETE" in upper or "LOG DELETE" in upper:
                deletions += 1
                suspicious.append(line.strip())

        score = (40 if failed >= 5 else 20 if failed >= 3 else 0)
        score += 25 if downloads else 0
        score += 35 if deletions else 0
        score += 15 if access else 0
        score = min(score, 100)

        risk = (
            "CRITICAL" if score >= 80 else
            "HIGH" if score >= 50 else
            "MEDIUM" if score >= 25 else
            "LOW"
        )

        return {
            "type": "LOG",
            "status": "ANALYZED",
            "total_lines": len(lines),
            "failed_logins": failed,
            "successful_logins": success,
            "file_access": access,
            "downloads": downloads,
            "log_deletions": deletions,
            "suspicious_lines": suspicious[:20],
            "risk": risk,
            "score": score,
        }

    # --------------------------------------------------
    # CSV analysis
    # --------------------------------------------------

    def analyze_csv(self, file_path):
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore", newline="") as file:
                rows = list(csv.reader(file))
            return {
                "type": "CSV",
                "status": "ANALYZED",
                "rows": len(rows),
                "columns": len(rows[0]) if rows else 0,
                "headers": rows[0][:30] if rows else [],
            }
        except (OSError, csv.Error) as error:
            return {"type": "CSV", "status": "FAILED", "error": str(error)}

    # --------------------------------------------------
    # JSON analysis
    # --------------------------------------------------

    def analyze_json(self, file_path):
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as file:
                data = json.load(file)
            return {
                "type": "JSON",
                "status": "ANALYZED",
                "object_type": type(data).__name__,
                "keys": list(data.keys())[:20] if isinstance(data, dict) else [],
            }
        except (OSError, json.JSONDecodeError) as error:
            return {"type": "JSON", "status": "FAILED", "error": str(error)}

    # --------------------------------------------------
    # PDF analysis
    # --------------------------------------------------

    def analyze_pdf(self, file_path):
        try:
            from pypdf import PdfReader

            reader = PdfReader(file_path)
            text = "\n".join(page.extract_text() or "" for page in reader.pages)

            result = {
                "type": "PDF",
                "status": "ANALYZED",
                "pages": len(reader.pages),
                "characters": len(text),
                "encrypted": reader.is_encrypted,
            }

            if text.strip():
                result.update(self.analyze_text_content(text))
            else:
                result["message"] = (
                    "No extractable text found. Scanned pages may require OCR."
                )
                result["status"] = "METADATA_ONLY"

            return result
        except ImportError:
            return {
                "type": "PDF",
                "status": "METADATA_ONLY",
                "message": "Install pypdf to analyze PDF text.",
            }
        except Exception as error:
            return {"type": "PDF", "status": "FAILED", "error": str(error)}

    # --------------------------------------------------
    # DOCX analysis
    # --------------------------------------------------

    def analyze_docx(self, file_path):
        try:
            from docx import Document

            document = Document(file_path)
            paragraphs = [
                paragraph.text
                for paragraph in document.paragraphs
                if paragraph.text.strip()
            ]
            text = "\n".join(paragraphs)

            result = {
                "type": "DOCX",
                "status": "ANALYZED",
                "paragraphs": len(paragraphs),
                "characters": len(text),
                "tables": len(document.tables),
            }
            result.update(self.analyze_text_content(text))
            return result
        except ImportError:
            return {
                "type": "DOCX",
                "status": "METADATA_ONLY",
                "message": "Install python-docx to analyze DOCX files.",
            }
        except Exception as error:
            return {"type": "DOCX", "status": "FAILED", "error": str(error)}

    # --------------------------------------------------
    # Excel analysis
    # --------------------------------------------------

    def analyze_excel(self, file_path):
        extension = os.path.splitext(file_path)[1].lower()
        if extension == ".xls":
            return {
                "type": "EXCEL",
                "status": "METADATA_ONLY",
                "message": (
                    "Legacy .xls files are not supported by openpyxl. "
                    "Use an appropriate .xls reader to analyze this format."
                ),
            }

        try:
            from openpyxl import load_workbook

            workbook = load_workbook(file_path, read_only=True, data_only=True)
            sheet_results = []
            findings = set()
            total_rows = 0
            keywords = [
                "password", "credential", "confidential", "secret",
                "malware", "ransomware", "unauthorized", "suspicious",
            ]

            try:
                for sheet in workbook.worksheets:
                    row_count = 0
                    column_count = 0

                    for row in sheet.iter_rows(values_only=True):
                        row_count += 1
                        column_count = max(column_count, len(row))
                        for cell in row:
                            if isinstance(cell, str):
                                lower = cell.lower()
                                for keyword in keywords:
                                    if keyword in lower:
                                        findings.add(keyword)

                    total_rows += row_count
                    sheet_results.append({
                        "name": sheet.title,
                        "rows": row_count,
                        "columns": column_count,
                    })
            finally:
                workbook.close()

            score = min(len(findings) * 10, 100)
            risk = (
                "CRITICAL" if score >= 70 else
                "HIGH" if score >= 40 else
                "MEDIUM" if score >= 20 else
                "LOW"
            )

            return {
                "type": "EXCEL",
                "status": "ANALYZED",
                "worksheets": sheet_results,
                "total_rows": total_rows,
                "keywords": sorted(findings),
                "risk": risk,
                "score": score,
            }
        except ImportError:
            return {
                "type": "EXCEL",
                "status": "METADATA_ONLY",
                "message": "Install openpyxl to analyze Excel files.",
            }
        except Exception as error:
            return {"type": "EXCEL", "status": "FAILED", "error": str(error)}

    # --------------------------------------------------
    # Image analysis
    # --------------------------------------------------

    def analyze_image(self, file_path):
        try:
            from PIL import Image

            with Image.open(file_path) as image:
                image.verify()

            with Image.open(file_path) as image:
                return {
                    "type": "IMAGE",
                    "status": "ANALYZED",
                    "format": image.format,
                    "width": image.width,
                    "height": image.height,
                    "mode": image.mode,
                    "metadata_keys": list(image.info.keys())[:20],
                    "integrity": "Image opened and verified by Pillow.",
                    "risk": "N/A",
                    "message": (
                        "Basic image metadata checked. Visual content and "
                        "malicious content were not assessed."
                    ),
                }
        except ImportError:
            return {
                "type": "IMAGE",
                "status": "METADATA_ONLY",
                "message": "Install Pillow to inspect image files.",
            }
        except Exception as error:
            return {"type": "IMAGE", "status": "FAILED", "error": str(error)}

    # --------------------------------------------------
    # Analyze text extracted from a document
    # --------------------------------------------------

    def analyze_text_content(self, content):
        lower = content.lower()
        keywords = [
            "password", "passwd", "credential", "confidential", "secret",
            "malware", "ransomware", "backdoor", "exploit", "unauthorized",
            "attack", "suspicious", "delete", "database", "admin",
        ]
        found = [word for word in keywords if word in lower]
        score = min(len(found) * 10, 100)

        risk = (
            "CRITICAL" if score >= 70 else
            "HIGH" if score >= 40 else
            "MEDIUM" if score >= 20 else
            "LOW"
        )
        return {"keywords": found, "risk": risk, "score": score}

    # --------------------------------------------------
    # Main recovered-file analysis
    # --------------------------------------------------

    def analyze_recovered_file(self, recovered_path):
        file_type = self.detect_file_type(recovered_path)

        if file_type == "LOG":
            analysis = self.analyze_log(recovered_path)
        elif file_type in {"TEXT", "EMAIL", "HTML", "XML"}:
            analysis = self.analyze_text(recovered_path)
        elif file_type == "CSV":
            analysis = self.analyze_csv(recovered_path)
        elif file_type == "JSON":
            analysis = self.analyze_json(recovered_path)
        elif file_type == "PDF":
            analysis = self.analyze_pdf(recovered_path)
        elif file_type == "DOCX":
            analysis = self.analyze_docx(recovered_path)
        elif file_type == "EXCEL":
            analysis = self.analyze_excel(recovered_path)
        elif file_type == "IMAGE":
            analysis = self.analyze_image(recovered_path)
        else:
            try:
                size = os.path.getsize(recovered_path)
            except OSError:
                size = 0

            analysis = {
                "type": "BINARY",
                "status": "METADATA_ONLY",
                "size": size,
                "message": (
                    "File preserved; supported content analysis is not "
                    "implemented for this file type."
                ),
            }

        return {"file_type": file_type, "analysis": analysis}

    # --------------------------------------------------
    # Recover and analyze one file
    # --------------------------------------------------

    def recover_and_analyze(self, source_path, original_path):
        result = {
            "success": False,
            "original_path": original_path,
            "recovered_path": None,
            "sha256": None,
            "recovery_status": "RECOVERY_FAILED",
            "analysis": None,
            "error": None,
        }

        try:
            recovery = self.recover_file(source_path, original_path)
            result.update(recovery)
            result["success"] = True

            try:
                result["analysis"] = self.analyze_recovered_file(
                    recovery["recovered_path"]
                )
                inner = result["analysis"].get("analysis", {})
                if inner.get("status") == "FAILED":
                    result["analysis_error"] = inner.get(
                        "error", "File analysis failed."
                    )
            except Exception as error:
                result["analysis"] = {
                    "file_type": self.detect_file_type(
                        recovery["recovered_path"]
                    ),
                    "analysis": {"status": "FAILED", "error": str(error)},
                }

            return result
        except (OSError, ValueError, shutil.Error) as error:
            result["error"] = str(error)
            return result

    # --------------------------------------------------
    # Investigation summary
    # --------------------------------------------------

    def investigate(self):
        files = self.scan()
        return {
            "success": True,
            "agent": "Deleted Files Recovery Agent",
            "total_deleted_files": len(files),
            "recoverable_files": sum(1 for item in files if item["recoverable"]),
            "unavailable_files": sum(1 for item in files if not item["recoverable"]),
            "files": files,
        }
