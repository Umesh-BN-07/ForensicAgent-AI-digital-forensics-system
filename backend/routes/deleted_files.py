
import os
import uuid
import html
import mimetypes
from pathlib import Path
from datetime import datetime

from flask import Blueprint, jsonify, request, send_file
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from agents.deleted_files_agent import DeletedFilesAgent


deleted_files_bp = Blueprint("deleted_files", __name__)


# ==========================================================
# HELPERS
# ==========================================================

def backend_directory():
    return Path(__file__).resolve().parents[1]


def is_recycle_bin_file(path):
    """Return True only for a regular file inside a Windows Recycle Bin."""
    if not path:
        return False

    try:
        resolved = os.path.realpath(os.fspath(path))
        normalized = os.path.normcase(resolved)
        parts = normalized.replace("/", "\\").split("\\")

        return (
            "$recycle.bin" in parts
            and os.path.isfile(resolved)
        )

    except (OSError, TypeError, ValueError):
        return False


def safe_report_text(value):
    """Escape values before inserting them into ReportLab paragraphs."""
    escaped = html.escape(
        str(value if value is not None else "-"),
        quote=True,
    )
    return escaped.replace("\\", "&#92;")


def analysis_parts(record):
    """Extract the analysis wrapper and its inner details."""
    wrapper = (
        record.get("analysis_result")
        or record.get("analysis")
        or {}
    )

    if not isinstance(wrapper, dict):
        return {}, {}

    details = wrapper.get("analysis")

    if not isinstance(details, dict):
        details = {}

    if not details:
        details = wrapper

    return wrapper, details


def format_analysis_findings(details):
    """Convert nested analysis results into readable PDF text."""
    if not isinstance(details, dict) or not details:
        return "No analysis details returned."

    labels = {
        "status": "Analysis Status",
        "risk": "Risk",
        "score": "Risk Score",
        "risk_score": "Risk Score",
        "pages": "PDF Pages",
        "page_count": "PDF Pages",
        "characters": "Extracted Characters",
        "character_count": "Extracted Characters",
        "lines": "Text Lines",
        "total_lines": "Total Log Lines",
        "paragraphs": "Paragraphs",
        "paragraph_count": "Paragraphs",
        "tables": "Tables",
        "table_count": "Table Count",
        "rows": "Rows",
        "columns": "Columns",
        "headers": "CSV Headers",
        "object_type": "JSON Object Type",
        "keys": "JSON Keys",
        "width": "Image Width",
        "height": "Image Height",
        "format": "Image Format",
        "mode": "Image Mode",
        "keywords": "Keywords Found",
        "suspicious_lines": "Suspicious Lines",
        "failed_logins": "Failed Logins",
        "successful_logins": "Successful Logins",
        "file_access": "File Access Events",
        "downloads": "Downloads",
        "log_deletions": "Log Deletions",
        "worksheets": "Worksheets",
        "total_rows": "Total Worksheet Rows",
        "encrypted": "Encrypted",
        "integrity": "Image Integrity",
        "metadata_keys": "Image Metadata Keys",
        "message": "Message",
        "error": "Analysis Error",
        "size": "Size (bytes)",
    }

    findings = []

    for key, value in details.items():
        if value is None or value == "" or value == [] or value == {}:
            continue

        label = labels.get(
            key,
            key.replace("_", " ").title(),
        )

        if isinstance(value, dict):
            value = "; ".join(
                f"{k}: {v}"
                for k, v in list(value.items())[:8]
            )

        elif isinstance(value, (list, tuple, set)):
            formatted_items = []

            for item in list(value)[:12]:
                if isinstance(item, dict):
                    formatted_items.append(
                        ", ".join(
                            f"{k}: {v}"
                            for k, v in item.items()
                        )
                    )
                else:
                    formatted_items.append(str(item))

            value = "; ".join(formatted_items)

        value = (
            str(value)
            .replace("\r", " ")
            .replace("\n", " ")
            .strip()
        )

        if len(value) > 500:
            value = value[:497] + "..."

        findings.append(f"{label}: {value}")

    return (
        "\n".join(findings)
        if findings
        else "No detailed findings available."
    )


def get_analysis_status(result):
    """Get the analysis status from a recovery result."""
    if not isinstance(result, dict):
        return None

    analysis = result.get("analysis") or {}

    if not isinstance(analysis, dict):
        return None

    details = analysis.get("analysis") or {}

    if not isinstance(details, dict):
        details = {}

    return details.get("status") or analysis.get("status")


def get_record_status(record):
    """Read the recovery status from a report record."""
    return (
        record.get("status")
        or record.get("recovery_status")
        or "-"
    )


def get_record_path(record):
    return (
        record.get("original_path")
        or record.get("filename")
        or record.get("data_file")
        or "-"
    )


def get_record_file_type(wrapper, details):
    return (
        wrapper.get("file_type")
        or details.get("file_type")
        or details.get("type")
        or "-"
    )


# ==========================================================
# PDF REPORT GENERATION
# ==========================================================

def generate_pdf_report(
    report_path,
    title,
    case_id,
    timestamp,
    summary,
    records,
):
    """Generate the investigation summary and detailed findings PDF."""
    report_path = Path(report_path)
    report_path.parent.mkdir(parents=True, exist_ok=True)

    styles = getSampleStyleSheet()

    path_style = ParagraphStyle(
        "PathCell",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=7,
        leading=9,
        wordWrap="CJK",
    )

    small_style = ParagraphStyle(
        "SmallCell",
        parent=styles["BodyText"],
        fontSize=7,
        leading=9,
        wordWrap="CJK",
    )

    document = SimpleDocTemplate(
        str(report_path),
        pagesize=landscape(A4),
        rightMargin=8 * mm,
        leftMargin=8 * mm,
        topMargin=10 * mm,
        bottomMargin=10 * mm,
        title=str(title),
        author="ForensicAgent",
    )

    story = [
        Paragraph(safe_report_text(title), styles["Title"]),
        Spacer(1, 4 * mm),
        Paragraph(
            f"Case ID: {safe_report_text(case_id)}",
            styles["Normal"],
        ),
        Paragraph(
            f"Generated: {safe_report_text(timestamp)}",
            styles["Normal"],
        ),
        Spacer(1, 5 * mm),
        Paragraph("Investigation Summary", styles["Heading2"]),
    ]

    summary_data = [["Metric", "Count"]]

    for key, value in summary.items():
        summary_data.append([
            safe_report_text(
                str(key).replace("_", " ").title()
            ),
            safe_report_text(value),
        ])

    summary_table = Table(
        summary_data,
        colWidths=[65 * mm, 35 * mm],
        repeatRows=1,
    )

    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365D")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))

    story.extend([
        summary_table,
        Spacer(1, 6 * mm),
        Paragraph("File-by-File Results", styles["Heading2"]),
    ])

    # ------------------------------------------------------
    # Main file results table
    # ------------------------------------------------------

    table_data = [[
        "File / Original Path",
        "Size (bytes)",
        "Status",
        "File Type",
        "Risk",
        "SHA-256",
    ]]

    for record in records:
        wrapper, details = analysis_parts(record)

        file_type = get_record_file_type(wrapper, details)
        risk = details.get("risk") or wrapper.get("risk") or "-"

        size = record.get(
            "file_size",
            record.get(
                "size_bytes",
                details.get("size", 0),
            ),
        )

        original_path = get_record_path(record)
        status = get_record_status(record)

        if status in (
            "NOT_RECOVERABLE",
            "DATA_MISSING",
            "NOT_A_REGULAR_FILE",
            "UNAVAILABLE",
        ):
            status = "UNAVAILABLE"

        values = [
            original_path,
            size,
            status,
            file_type,
            risk,
            record.get("sha256") or "-",
        ]

        table_data.append([
            Paragraph(
                safe_report_text(value),
                path_style if index == 0 else small_style,
            )
            for index, value in enumerate(values)
        ])

    results_table = Table(
        table_data,
        colWidths=[
            88 * mm,
            22 * mm,
            25 * mm,
            22 * mm,
            20 * mm,
            66 * mm,
        ],
        repeatRows=1,
        hAlign="LEFT",
    )

    results_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365D")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))

    story.append(results_table)

    # ------------------------------------------------------
    # Detailed analysis findings table
    # ------------------------------------------------------

    story.extend([
        Spacer(1, 6 * mm),
        Paragraph(
            "Detailed Analysis Findings",
            styles["Heading2"],
        ),
    ])

    findings_data = [[
        "File / Original Path",
        "File Type",
        "Analysis Status",
        "Detailed Findings",
    ]]

    unavailable_statuses = {
        "NOT_RECOVERABLE",
        "DATA_MISSING",
        "NOT_A_REGULAR_FILE",
        "UNAVAILABLE",
    }

    for record in records:
        wrapper, details = analysis_parts(record)

        original_path = get_record_path(record)
        file_type = get_record_file_type(wrapper, details)
        recovery_status = get_record_status(record)

        analysis_status = (
            details.get("status")
            or wrapper.get("status")
            or "NOT ANALYZED"
        )

        if recovery_status in unavailable_statuses:
            analysis_status = "UNAVAILABLE"
            findings = record.get("error") or (
                "The file data was unavailable. "
                "Content analysis was not performed."
            )

        elif recovery_status == "FAILED":
            analysis_status = "FAILED"
            findings = record.get("error") or (
                "Recovery or analysis failed."
            )

        elif recovery_status == "SKIPPED":
            analysis_status = "SKIPPED"
            findings = record.get("error") or "File was skipped."

        else:
            findings = format_analysis_findings(details)

        findings_data.append([
            Paragraph(
                safe_report_text(original_path),
                path_style,
            ),
            Paragraph(
                safe_report_text(file_type),
                small_style,
            ),
            Paragraph(
                safe_report_text(analysis_status),
                small_style,
            ),
            Paragraph(
                safe_report_text(findings).replace("\n", "<br/>"),
                small_style,
            ),
        ])

    findings_table = Table(
        findings_data,
        colWidths=[
            65 * mm,
            23 * mm,
            30 * mm,
            125 * mm,
        ],
        repeatRows=1,
        hAlign="LEFT",
    )

    findings_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365D")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))

    story.append(findings_table)

    # ------------------------------------------------------
    # Errors and notes
    # ------------------------------------------------------

    story.extend([
        Spacer(1, 6 * mm),
        Paragraph("Errors and Notes", styles["Heading2"]),
    ])

    errors = [
        record for record in records
        if record.get("error")
    ]

    if errors:
        for record in errors:
            original_path = get_record_path(record)

            story.append(Paragraph(
                safe_report_text(
                    f"{original_path}: {record['error']}"
                ),
                path_style,
            ))
            story.append(Spacer(1, 2 * mm))
    else:
        story.append(Paragraph(
            "No recovery errors were recorded.",
            styles["BodyText"],
        ))

    document.build(story)


# ==========================================================
# 1. SCAN RECYCLE BIN
# POST /api/deleted-files/scan
# ==========================================================

@deleted_files_bp.route("/scan", methods=["POST"])
def scan_deleted_files():
    try:
        agent = DeletedFilesAgent()
        return jsonify(agent.investigate()), 200

    except Exception as error:
        return jsonify({
            "success": False,
            "error": str(error),
        }), 500


# ==========================================================
# 2. RECOVER AND ANALYZE ONE FILE
# POST /api/deleted-files/recover-analyze
# ==========================================================

@deleted_files_bp.route("/recover-analyze", methods=["POST"])
def recover_and_analyze():
    try:
        data = request.get_json(silent=True) or {}

        source_path = data.get("source_path")
        original_path = data.get("original_path")

        if not source_path or not original_path:
            return jsonify({
                "success": False,
                "error": (
                    "source_path and original_path are required"
                ),
            }), 400

        if not is_recycle_bin_file(source_path):
            return jsonify({
                "success": False,
                "error": (
                    "Only regular files inside the Windows "
                    "Recycle Bin can be recovered."
                ),
            }), 403

        agent = DeletedFilesAgent()

        result = agent.recover_and_analyze(
            source_path,
            original_path,
        )

        return jsonify(result), 200

    except FileNotFoundError as error:
        return jsonify({
            "success": False,
            "status": "UNAVAILABLE",
            "error": str(error),
        }), 404

    except PermissionError as error:
        return jsonify({
            "success": False,
            "status": "UNAVAILABLE",
            "error": str(error),
        }), 403

    except Exception as error:
        return jsonify({
            "success": False,
            "error": str(error),
        }), 500


# ==========================================================
# 3. AUTOMATIC INVESTIGATION
# POST /api/deleted-files/auto-investigate
# ==========================================================

@deleted_files_bp.route("/auto-investigate", methods=["POST"])
def auto_investigate():
    case_id = uuid.uuid4().hex[:8].upper()

    timestamp = datetime.now().astimezone().isoformat(
        timespec="seconds"
    )

    try:
        agent = DeletedFilesAgent()
        scanned_files = agent.scan()

        records = []

        recovered_count = 0
        analyzed_count = 0
        failed_count = 0
        unavailable_count = 0

        for item in scanned_files:
            record = {
                **item,
                "status": "UNAVAILABLE",
                "recovered_path": None,
                "sha256": None,
                "analysis_result": None,
                "error": None,
            }

            # Missing or invalid data files are unavailable,
            # not failed recovery attempts.
            if (
                not item.get("recoverable")
                or not item.get("data_file")
            ):
                record["status"] = "UNAVAILABLE"

                recovery_status = item.get("recovery_status")

                if recovery_status == "DATA_MISSING":
                    record["error"] = (
                        "Recycle Bin metadata exists, but the matching "
                        "$R data file is missing. File content cannot "
                        "be recovered from this entry."
                    )

                elif recovery_status == "NOT_A_REGULAR_FILE":
                    record["error"] = (
                        "The matching $R entry is not a regular file."
                    )

                else:
                    record["error"] = (
                        "The source data file is unavailable."
                    )

                unavailable_count += 1
                records.append(record)
                continue

            source_path = item["data_file"]
            original_path = (
                item.get("original_path") or "recovered_file"
            )

            try:
                # Confirm that the source is still accessible
                # and remains inside the Windows Recycle Bin.
                if not is_recycle_bin_file(source_path):
                    record["status"] = "UNAVAILABLE"
                    record["error"] = (
                        "The source file is missing, inaccessible, "
                        "not a regular file, or outside the "
                        "Windows Recycle Bin."
                    )

                    unavailable_count += 1
                    records.append(record)
                    continue

                result = agent.recover_and_analyze(
                    source_path,
                    original_path,
                )

                if (
                    not isinstance(result, dict)
                    or not result.get("success")
                ):
                    message = (
                        result.get("error", "Recovery did not succeed.")
                        if isinstance(result, dict)
                        else "The agent returned an invalid response."
                    )
                    raise RuntimeError(message)

                recovered_path = result.get("recovered_path")

                if (
                    not recovered_path
                    or not os.path.isfile(recovered_path)
                ):
                    raise RuntimeError(
                        "The agent reported success, but the recovered "
                        "file does not exist at the reported destination."
                    )

                record["status"] = "RECOVERED"
                record["recovered_path"] = recovered_path
                record["sha256"] = result.get("sha256")
                record["analysis_result"] = result.get("analysis")

                recovered_count += 1

                analysis_status = get_analysis_status(result)

                if analysis_status in (
                    "ANALYZED",
                    "METADATA_ONLY",
                ):
                    analyzed_count += 1

            except (FileNotFoundError, PermissionError) as error:
                record["status"] = "UNAVAILABLE"
                record["error"] = str(error)
                unavailable_count += 1

            except Exception as error:
                record["status"] = "FAILED"
                record["error"] = str(error)
                failed_count += 1

            records.append(record)

        available_at_scan = sum(
            1
            for item in scanned_files
            if item.get("recoverable")
        )

        summary = {
            "discovered": len(scanned_files),
            "available_at_scan": available_at_scan,
            "recovered": recovered_count,
            "analyzed": analyzed_count,
            "unavailable": unavailable_count,
            "failed": failed_count,
        }

        report_dir = (
            backend_directory()
            / "reports"
            / "deleted_files"
        )
        report_dir.mkdir(parents=True, exist_ok=True)

        report_filename = (
            f"deleted_investigation_{case_id}.pdf"
        )
        report_path = report_dir / report_filename

        generate_pdf_report(
            report_path,
            "ForensicAgent - Deleted Files Investigation",
            case_id,
            timestamp,
            summary,
            records,
        )

        return jsonify({
            "success": True,
            "case_id": case_id,
            "summary": summary,
            "files": records,
            "report": {
                "filename": report_filename,
                "path": str(report_path.resolve()),
            },
        }), 200

    except Exception as error:
        return jsonify({
            "success": False,
            "case_id": case_id,
            "error": str(error),
        }), 500


# ==========================================================
# 4. HARD DISK / SSD IMAGE RECOVERY
# POST /api/deleted-files/hard-disk-recover
# ==========================================================

@deleted_files_bp.route(
    "/hard-disk-recover",
    methods=["POST"],
)
def hard_disk_recover():
    case_id = uuid.uuid4().hex[:8].upper()

    timestamp = datetime.now().astimezone().isoformat(
        timespec="seconds"
    )

    try:
        data = request.get_json(silent=True) or {}
        image_path = data.get("image_path")

        if not image_path:
            return jsonify({
                "success": False,
                "error": "image_path is required",
            }), 400

        image = Path(image_path).expanduser().resolve()

        if not image.is_file():
            return jsonify({
                "success": False,
                "error": (
                    "The forensic image file does not exist."
                ),
            }), 400

        photorec_path = os.environ.get("PHOTOREC_PATH")

        if not photorec_path:
            return jsonify({
                "success": False,
                "error": (
                    "PHOTOREC_PATH is not configured. Set it to the "
                    "full path of photorec_win.exe and restart Flask."
                ),
            }), 500

        photorec = Path(photorec_path).expanduser().resolve()

        if not photorec.is_file():
            return jsonify({
                "success": False,
                "error": (
                    f"PhotoRec executable not found: {photorec}"
                ),
            }), 500

        backend_dir = backend_directory()
        recovery_root = (
            backend_dir / "recovered_deleted"
        ).resolve()

        # Keep recovered output on a different drive from the
        # forensic image when running on Windows.
        if os.name == "nt":
            image_drive = os.path.splitdrive(
                str(image)
            )[0].casefold()

            recovery_drive = os.path.splitdrive(
                str(recovery_root)
            )[0].casefold()

            if (
                image_drive
                and recovery_drive
                and image_drive == recovery_drive
            ):
                return jsonify({
                    "success": False,
                    "error": (
                        "The forensic image and recovery destination "
                        "are on the same drive. Configure the recovery "
                        "destination on a different drive before "
                        "proceeding."
                    ),
                }), 400

        try:
            from agents.hard_disk_recovery_agent import (
                HardDiskRecoveryAgent
            )

        except ImportError as error:
            return jsonify({
                "success": False,
                "error": (
                    "Could not import HardDiskRecoveryAgent. Check "
                    "that backend/agents/hard_disk_recovery_agent.py "
                    "exists and exports that class. "
                    f"Details: {error}"
                ),
            }), 500

        recovery_agent = HardDiskRecoveryAgent(
            photorec_path=str(photorec),
            recovery_root=str(recovery_root),
            deleted_agent=DeletedFilesAgent(
                recovery_folder=str(recovery_root)
            ),
        )

        result = recovery_agent.recover_image(
            image_path=str(image),
            case_id=case_id,
        )

        if not isinstance(result, dict):
            raise RuntimeError(
                "Hard disk recovery agent returned an invalid response."
            )

        records = result.get("files", [])

        if not isinstance(records, list):
            records = []

        recovered_count = result.get(
            "recovered_count",
            len(records),
        )

        analyzed_count = sum(
            1
            for item in records
            if isinstance(item, dict)
            and get_analysis_status(item) in (
                "ANALYZED",
                "METADATA_ONLY",
            )
        )

        failed_count = sum(
            1
            for item in records
            if isinstance(item, dict)
            and item.get("status") == "FAILED"
        )

        unavailable_count = sum(
            1
            for item in records
            if isinstance(item, dict)
            and item.get("status") == "UNAVAILABLE"
        )

        summary = {
            "discovered": len(records),
            "available_at_scan": recovered_count,
            "recovered": recovered_count,
            "analyzed": analyzed_count,
            "unavailable": unavailable_count,
            "failed": failed_count,
        }

        report_dir = (
            backend_dir
            / "reports"
            / "deleted_files"
        )
        report_dir.mkdir(parents=True, exist_ok=True)

        report_filename = f"ssd_recovery_{case_id}.pdf"
        report_path = report_dir / report_filename

        generate_pdf_report(
            report_path,
            "ForensicAgent - SSD Forensic Image Recovery",
            case_id,
            timestamp,
            summary,
            records,
        )

        result["case_id"] = case_id
        result["summary"] = summary
        result["report"] = {
            "filename": report_filename,
            "path": str(report_path.resolve()),
        }

        return jsonify(result), (
            200 if result.get("success") else 207
        )

    except Exception as error:
        return jsonify({
            "success": False,
            "case_id": case_id,
            "error": str(error),
        }), 500


# ==========================================================
# 5. OPEN RECOVERED FILE WITH DEFAULT OS APPLICATION
# POST /api/deleted-files/open-file
# ==========================================================

def _recovered_dir():
    """Return the absolute, normalised path of the recovery folder."""
    return (
        Path(__file__).resolve().parents[1] / "recovered_deleted"
    ).resolve()


def _validate_recovered_path(raw_path):
    """
    Resolve *raw_path* and confirm it sits inside the recovery folder.

    Returns the resolved Path on success, or raises ValueError /
    FileNotFoundError on failure.
    """
    if not raw_path:
        raise ValueError("recovered_path is required.")

    target = Path(raw_path).resolve()
    recovery_dir = _recovered_dir()

    try:
        target.relative_to(recovery_dir)
    except ValueError:
        raise ValueError(
            "The requested path is not inside the recovered-files "
            "directory and cannot be opened."
        )

    if not target.is_file():
        raise FileNotFoundError(
            f"Recovered file not found: {target}"
        )

    return target


@deleted_files_bp.route("/open-file", methods=["POST"])
def open_recovered_file():
    """
    Open a previously recovered file with the system default application.

    Intended for use when the Flask server and the requesting client run
    on the same Windows machine (e.g. an Electron shell, a local browser,
    or a desktop test harness).

    Request body (JSON)
    -------------------
    recovered_path : str
        Absolute path returned by /recover-analyze or /auto-investigate.

    Responses
    ---------
    200  File queued for opening by the OS.
    400  Missing or invalid request body.
    403  Path is outside the allowed recovery directory.
    404  File does not exist at the given path.
    500  Unexpected server error.
    """
    try:
        data = request.get_json(silent=True) or {}
        raw_path = data.get("recovered_path")

        target = _validate_recovered_path(raw_path)

        # os.startfile is Windows-only; fall back gracefully on other
        # platforms so the code stays portable in a mixed-OS lab.
        if os.name == "nt":
            os.startfile(str(target))
        else:
            import subprocess as _sp
            opener = "open" if hasattr(os, "uname") and os.uname().sysname == "Darwin" else "xdg-open"
            _sp.Popen([opener, str(target)])

        return jsonify({
            "success": True,
            "message": "File opened with the default application.",
            "recovered_path": str(target),
            "filename": target.name,
        }), 200

    except ValueError as error:
        return jsonify({"success": False, "error": str(error)}), 400
    except FileNotFoundError as error:
        return jsonify({"success": False, "error": str(error)}), 404
    except PermissionError as error:
        return jsonify({
            "success": False,
            "error": f"Permission denied: {error}",
        }), 403
    except Exception as error:
        return jsonify({"success": False, "error": str(error)}), 500


# ==========================================================
# 6. DOWNLOAD / STREAM RECOVERED FILE
# GET /api/deleted-files/download-file?path=<recovered_path>
# ==========================================================

@deleted_files_bp.route("/download-file", methods=["GET"])
def download_recovered_file():
    """
    Stream a recovered file back to the caller as an attachment.

    Use this endpoint when the client and server are on different
    machines, or when the caller simply wants to download the file
    rather than open it on the server machine.

    Query parameters
    ----------------
    path : str
        Absolute path of the recovered file (as returned by the
        recovery endpoints).

    Responses
    ---------
    200  File streamed as an attachment.
    400  Missing path parameter.
    403  Path is outside the allowed recovery directory.
    404  File does not exist.
    500  Unexpected server error.
    """
    try:
        raw_path = request.args.get("path", "")
        target = _validate_recovered_path(raw_path)

        mime_type, _ = mimetypes.guess_type(str(target))
        mime_type = mime_type or "application/octet-stream"

        return send_file(
            str(target),
            mimetype=mime_type,
            as_attachment=True,
            download_name=target.name,
        )

    except ValueError as error:
        return jsonify({"success": False, "error": str(error)}), 400
    except FileNotFoundError as error:
        return jsonify({"success": False, "error": str(error)}), 404
    except PermissionError as error:
        return jsonify({
            "success": False,
            "error": f"Permission denied: {error}",
        }), 403
    except Exception as error:
        return jsonify({"success": False, "error": str(error)}), 500
