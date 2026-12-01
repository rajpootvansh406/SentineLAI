
import os
import io
import zipfile
import hashlib

from pathlib import Path, PurePosixPath, PureWindowsPath

from fastapi import (
    FastAPI,
    UploadFile,
    File,
    HTTPException
)

from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from dotenv import load_dotenv

from backend.database import get_connection
from backend.agents.orchestrator import ScanOrchestrator


# =========================================================
# CONFIGURATION
# =========================================================

BASE_DIR = Path(__file__).resolve().parent.parent

load_dotenv(BASE_DIR / ".env")

FRONTEND_DIR = BASE_DIR / "frontend"
UPLOAD_DIR = BASE_DIR / "uploads"

UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="SentinelAI")

app.mount(
    "/static",
    StaticFiles(directory=FRONTEND_DIR / "static"),
    name="static"
)


# =========================================================
# SECURITY SCORING
# =========================================================

SEVERITY_WEIGHTS = {
    "CRITICAL": (22, 8),
    "HIGH": (12, 4),
    "MEDIUM": (5, 2),
    "LOW": (1, 0.5),
    "INFO": (0, 0)
}


def calculate_security_score(findings):

    counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0
    }

    for finding in findings:

        severity = str(
            finding.get("severity", "INFO")
        ).upper()

        if severity in counts:
            counts[severity] += 1

    penalty = 0

    for severity, count in counts.items():

        if count == 0:
            continue

        first_penalty, additional_penalty = (
            SEVERITY_WEIGHTS[severity]
        )

        penalty += first_penalty

        penalty += (
            (count - 1) * additional_penalty
        )

    score = max(0, min(100, round(100 - penalty)))

    return score


def get_severity_counts(findings):

    counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0
    }

    for finding in findings:

        severity = str(
            finding.get("severity", "INFO")
        ).upper()

        if severity in counts:
            counts[severity] += 1

    return counts


def generate_fingerprint(finding):

    original = finding.get("fingerprint")

    if not original:

        original = "|".join([
            str(finding.get("file_path", "")),
            str(finding.get("line_number", "")),
            str(finding.get("title", "")).strip().lower()
        ])

    return hashlib.sha256(
        str(original).encode("utf-8")
    ).hexdigest()


# =========================================================
# HOME PAGE
# =========================================================

@app.get("/", response_class=HTMLResponse)
def home():

    html_file = FRONTEND_DIR / "templates" / "index.html"

    with open(html_file, "r", encoding="utf-8") as file:
        return file.read()


# =========================================================
# HEALTH CHECK
# =========================================================

@app.get("/api/health")
def health_check():

    return {
        "status": "healthy",
        "message": "SentinelAI backend is running"
    }


# =========================================================
# DATABASE CHECK
# =========================================================

@app.get("/api/database")
def database_check():

    connection = None

    try:

        connection = get_connection()

        return {
            "status": "connected",
            "message": "MySQL database connected successfully"
        }

    except Exception:

        raise HTTPException(
            status_code=500,
            detail="Database connection failed. Check database configuration."
        )

    finally:

        if connection:
            connection.close()


# =========================================================
# DASHBOARD STATISTICS
# =========================================================

@app.get("/api/dashboard/stats")
def dashboard_stats():

    connection = None
    cursor = None

    try:

        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute(
            "SELECT COUNT(*) FROM scans"
        )

        total_scans = cursor.fetchone()[0]

        cursor.execute(
            "SELECT COUNT(*) FROM projects"
        )

        total_projects = cursor.fetchone()[0]

        cursor.execute(
            "SELECT COUNT(*) FROM vulnerabilities"
        )

        total_vulnerabilities = cursor.fetchone()[0]

        # Latest completed scan

        cursor.execute("""
            SELECT scan_id, security_score
            FROM scans
            WHERE scan_status = 'COMPLETED'
            ORDER BY scan_id DESC
            LIMIT 1
        """)

        latest_scan = cursor.fetchone()

        latest_scan_id = (
            latest_scan[0] if latest_scan else None
        )

        security_score = (
            latest_scan[1]
            if latest_scan and latest_scan[1] is not None
            else None
        )

        # Open vulnerability severity distribution

        cursor.execute("""
            SELECT UPPER(severity), COUNT(*)
            FROM vulnerabilities
            WHERE status = 'OPEN'
            GROUP BY UPPER(severity)
        """)

        severity_results = cursor.fetchall()

        severity_counts = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "INFO": 0
        }

        for severity, count in severity_results:

            if severity in severity_counts:
                severity_counts[severity] = count

        return {
            "total_scans": total_scans,
            "total_projects": total_projects,
            "total_vulnerabilities": total_vulnerabilities,
            "security_score": security_score,
            "latest_scan_id": latest_scan_id,
            "severity_counts": severity_counts
        }

    except Exception as error:

        print("DASHBOARD ERROR:", error)

        raise HTTPException(
            status_code=500,
            detail="Unable to load dashboard statistics"
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# =========================================================
# RECENT SCANS
# =========================================================

@app.get("/api/dashboard/recent-scans")
def recent_scans():

    connection = None
    cursor = None

    try:

        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute("""
            SELECT
                s.scan_id,
                p.project_name,
                s.scan_status,
                s.files_scanned,
                s.total_findings,
                s.security_score,
                s.critical_count,
                s.high_count,
                s.medium_count,
                s.low_count,
                s.created_at
            FROM scans s
            JOIN projects p
                ON s.project_id = p.project_id
            ORDER BY s.scan_id DESC
            LIMIT 5
        """)

        results = cursor.fetchall()

        scans = []

        for row in results:

            scans.append({
                "scan_id": row[0],
                "project_name": row[1],
                "scan_status": row[2],
                "files_scanned": row[3],
                "total_findings": row[4],
                "security_score": row[5],
                "critical_count": row[6],
                "high_count": row[7],
                "medium_count": row[8],
                "low_count": row[9],
                "created_at": str(row[10]) if row[10] else None
            })

        return {
            "recent_scans": scans
        }

    except Exception as error:

        print("RECENT SCANS ERROR:", error)

        raise HTTPException(
            status_code=500,
            detail="Unable to load recent scans"
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# =========================================================
# ZIP VALIDATION
# =========================================================

def validate_zip_file(zip_file):

    MAX_UPLOAD_SIZE = 50 * 1024 * 1024
    MAX_EXTRACTED_SIZE = 100 * 1024 * 1024
    MAX_FILES = 2000

    if len(zip_file) > MAX_UPLOAD_SIZE:

        raise HTTPException(
            status_code=400,
            detail="ZIP file exceeds the 50 MB upload limit"
        )

    try:

        with zipfile.ZipFile(
            io.BytesIO(zip_file),
            "r"
        ) as archive:

            file_list = archive.infolist()

            if len(file_list) > MAX_FILES:

                raise HTTPException(
                    status_code=400,
                    detail="ZIP contains too many files"
                )

            total_size = 0

            for file_info in file_list:

                name = file_info.filename

                posix_path = PurePosixPath(name)
                windows_path = PureWindowsPath(name)

                if (
                    posix_path.is_absolute()
                    or windows_path.is_absolute()
                    or windows_path.drive
                    or ".." in posix_path.parts
                    or ".." in windows_path.parts
                ):

                    raise HTTPException(
                        status_code=400,
                        detail="ZIP contains an unsafe path"
                    )

                unix_mode = file_info.external_attr >> 16

                if (unix_mode & 0o170000) == 0o120000:

                    raise HTTPException(
                        status_code=400,
                        detail="ZIP contains symbolic links"
                    )

                total_size += file_info.file_size

                if total_size > MAX_EXTRACTED_SIZE:

                    raise HTTPException(
                        status_code=400,
                        detail="ZIP extracted size exceeds 100 MB"
                    )

            return True

    except zipfile.BadZipFile:

        raise HTTPException(
            status_code=400,
            detail="Uploaded file is not a valid ZIP archive"
        )


# =========================================================
# SAFE ZIP EXTRACTION
# =========================================================

def extract_zip_safely(zip_file, destination):

    destination = Path(destination).resolve()

    destination.mkdir(
        parents=True,
        exist_ok=True
    )

    with zipfile.ZipFile(
        io.BytesIO(zip_file),
        "r"
    ) as archive:

        for file_info in archive.infolist():

            target_path = (
                destination / file_info.filename
            ).resolve()

            if (
                target_path != destination
                and destination not in target_path.parents
            ):

                raise HTTPException(
                    status_code=400,
                    detail="Unsafe file path detected"
                )

        archive.extractall(destination)


# =========================================================
# FILE HASH
# =========================================================

def calculate_file_hash(file_path):

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:

        for chunk in iter(
            lambda: file.read(4096),
            b""
        ):
            sha256.update(chunk)

    return sha256.hexdigest()


# =========================================================
# UPLOAD AND SCAN PROJECT
# =========================================================

@app.post("/api/upload")
async def upload_project(file: UploadFile = File(...)):

    connection = None
    cursor = None

    project_id = None
    scan_id = None

    try:

        # VALIDATE FILE

        if (
            not file.filename
            or not file.filename.lower().endswith(".zip")
        ):

            raise HTTPException(
                status_code=400,
                detail="Please upload a ZIP file"
            )

        zip_content = await file.read()

        validate_zip_file(zip_content)

        project_name = Path(file.filename).stem

        # DATABASE CONNECTION

        connection = get_connection()
        cursor = connection.cursor()

        # CREATE PROJECT

        cursor.execute("""
            INSERT INTO projects (
                project_name,
                project_description,
                project_type,
                source_type
            )
            VALUES (%s, %s, %s, %s)
        """, (
            project_name,
            "Uploaded project for security analysis",
            "SOURCE_CODE",
            "ZIP_UPLOAD"
        ))

        project_id = cursor.lastrowid

        connection.commit()

        # CREATE SCAN

        cursor.execute("""
            INSERT INTO scans (
                project_id,
                scan_name,
                scan_status,
                started_at
            )
            VALUES (%s, %s, %s, NOW())
        """, (
            project_id,
            f"Scan of {project_name}",
            "RUNNING"
        ))

        scan_id = cursor.lastrowid

        connection.commit()

        # EXTRACT PROJECT

        extracted_folder = (
            UPLOAD_DIR /
            f"project_{project_id}_scan_{scan_id}"
        )

        extract_zip_safely(
            zip_content,
            extracted_folder
        )

        # RUN ORCHESTRATOR

        orchestrator = ScanOrchestrator()

        scan_result = orchestrator.scan_project(
            str(extracted_folder)
        )

        if scan_result.get("status") != "completed":

            raise Exception(
                scan_result.get(
                    "message",
                    "Security scan failed"
                )
            )

        files = scan_result.get("files", [])

        findings = scan_result.get("findings", [])

        files_scanned = scan_result.get(
            "files_scanned",
            len(files)
        )

        # =================================================
        # SAVE SCANNED FILES
        # =================================================

        file_id_map = {}

        for scanned_file in files:

            if isinstance(scanned_file, dict):

                file_path = scanned_file.get(
                    "file_path",
                    scanned_file.get("path", "")
                )

            else:

                file_path = str(scanned_file)

            if not file_path:
                continue

            full_path = (
                extracted_folder / file_path
            ).resolve()

            if (
                extracted_folder.resolve() not in full_path.parents
                or not full_path.is_file()
            ):
                continue

            file_extension = full_path.suffix

            file_size = full_path.stat().st_size

            file_hash = calculate_file_hash(full_path)

            cursor.execute("""
                INSERT INTO scan_files (
                    scan_id,
                    file_path,
                    file_extension,
                    file_size,
                    file_hash,
                    scan_status,
                    findings_count,
                    scanned_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, NOW())
            """, (
                scan_id,
                str(file_path),
                file_extension,
                file_size,
                file_hash,
                "SCANNED",
                0
            ))

            file_id_map[str(file_path)] = cursor.lastrowid

        connection.commit()

        # =================================================
        # SAVE VULNERABILITIES
        # =================================================

        saved_findings = []

        saved_fingerprints = set()

        file_findings_count = {}

        for finding in findings:

            file_path = str(
                finding.get("file_path", "")
            )

            severity = str(
                finding.get("severity", "LOW")
            ).upper()

            if severity not in {
                "CRITICAL",
                "HIGH",
                "MEDIUM",
                "LOW",
                "INFO"
            }:
                severity = "LOW"

            title = finding.get(
                "title",
                "Security Finding"
            )

            fingerprint = generate_fingerprint(finding)

            # Avoid duplicate findings inside the same scan

            if fingerprint in saved_fingerprints:
                continue

            saved_fingerprints.add(fingerprint)

            # Important:
            # A fingerprint must be unique per scan.
            # This prevents previous scans from blocking
            # the same finding in a new scan.

            database_fingerprint = hashlib.sha256(
                f"{scan_id}:{fingerprint}".encode("utf-8")
            ).hexdigest()

            vulnerability_type = finding.get(
                "vulnerability_type",
                title
            )

            description = finding.get(
                "description",
                "Potential security issue detected."
            )

            recommendation = finding.get(
                "recommendation",
                "Review the code and apply appropriate security practices."
            )

            line_number = finding.get("line_number")

            code_snippet = finding.get(
                "code_snippet",
                ""
            )

            impact = finding.get(
                "impact",
                description
            )

            confidence = str(
                finding.get("confidence", "MEDIUM")
            ).upper()

            if confidence not in {
                "HIGH",
                "MEDIUM",
                "LOW"
            }:
                confidence = "MEDIUM"

            owasp_category = finding.get(
                "owasp_category",
                "Unclassified"
            )

            owasp_id = finding.get(
                "owasp_id",
                ""
            )

            file_id = file_id_map.get(file_path)

            cursor.execute("""
                INSERT IGNORE INTO vulnerabilities (
                    scan_id,
                    file_id,
                    title,
                    vulnerability_type,
                    severity,
                    owasp_category,
                    owasp_id,
                    file_path,
                    line_number,
                    code_snippet,
                    description,
                    impact,
                    recommendation,
                    confidence,
                    status,
                    fingerprint
                )
                VALUES (
                    %s, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s, %s, %s, %s, %s
                )
            """, (
                scan_id,
                file_id,
                title,
                vulnerability_type,
                severity,
                owasp_category,
                owasp_id,
                file_path,
                line_number,
                code_snippet,
                description,
                impact,
                recommendation,
                confidence,
                "OPEN",
                database_fingerprint
            ))

            # Only findings successfully inserted into
            # MySQL are included in the final score.

            if cursor.rowcount > 0:

                saved_findings.append({
                    **finding,
                    "severity": severity,
                    "fingerprint": fingerprint
                })

                file_findings_count[file_path] = (
                    file_findings_count.get(file_path, 0) + 1
                )

        connection.commit()

        # =================================================
        # FINAL SCORING
        # =================================================

        total_findings = len(saved_findings)

        severity_counts = get_severity_counts(
            saved_findings
        )

        security_score = calculate_security_score(
            saved_findings
        )

        # =================================================
        # UPDATE SCANNED FILE COUNTS
        # =================================================

        for file_path, count in file_findings_count.items():

            file_id = file_id_map.get(file_path)

            if file_id:

                cursor.execute("""
                    UPDATE scan_files
                    SET findings_count = %s
                    WHERE file_id = %s
                      AND scan_id = %s
                """, (
                    count,
                    file_id,
                    scan_id
                ))

        connection.commit()

        # =================================================
        # UPDATE SCAN SUMMARY
        # =================================================

        cursor.execute("""
            UPDATE scans
            SET
                scan_status = 'COMPLETED',
                security_score = %s,
                total_files = %s,
                files_scanned = %s,
                total_findings = %s,
                critical_count = %s,
                high_count = %s,
                medium_count = %s,
                low_count = %s,
                info_count = %s,
                completed_at = NOW()
            WHERE scan_id = %s
        """, (
            security_score,
            files_scanned,
            files_scanned,
            total_findings,
            severity_counts["CRITICAL"],
            severity_counts["HIGH"],
            severity_counts["MEDIUM"],
            severity_counts["LOW"],
            severity_counts["INFO"],
            scan_id
        ))

        connection.commit()

        # =================================================
        # RETURN RESULT
        # =================================================

        return {
            "status": "success",
            "message": "Project scanned successfully",
            "project_id": project_id,
            "project_name": project_name,
            "scan_id": scan_id,
            "files_scanned": files_scanned,
            "total_findings": total_findings,
            "security_score": security_score,
            "severity_counts": severity_counts,
            "findings": saved_findings
        }

    except HTTPException:

        raise

    except Exception as error:

        print("UPLOAD AND SCAN ERROR:", error)

        if connection and scan_id and cursor:

            try:

                cursor.execute("""
                    UPDATE scans
                    SET
                        scan_status = 'FAILED',
                        completed_at = NOW()
                    WHERE scan_id = %s
                """, (scan_id,))

                connection.commit()

            except Exception as update_error:

                print(
                    "SCAN STATUS UPDATE ERROR:",
                    update_error
                )

        raise HTTPException(
            status_code=500,
            detail="Project scanning failed. Check the backend terminal for details."
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()


# =========================================================
# VULNERABILITY REPORTS
# =========================================================

@app.get("/api/dashboard/vulnerabilities")
def get_vulnerability_reports(
    scan_id: int | None = None
):

    connection = None
    cursor = None

    try:

        connection = get_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        query = """
            SELECT
                v.vulnerability_id,
                v.scan_id,
                p.project_name,
                v.title,
                v.vulnerability_type,
                v.severity,
                v.owasp_category,
                v.owasp_id,
                v.file_path,
                v.line_number,
                v.code_snippet,
                v.description,
                v.impact,
                v.recommendation,
                v.confidence,
                v.status,
                v.detected_at
            FROM vulnerabilities v
            JOIN scans s
                ON v.scan_id = s.scan_id
            JOIN projects p
                ON s.project_id = p.project_id
        """

        if scan_id is not None:

            query += """
                WHERE v.scan_id = %s
            """

            query += """
                ORDER BY v.vulnerability_id DESC
            """

            cursor.execute(
                query,
                (scan_id,)
            )

        else:

            query += """
                ORDER BY v.vulnerability_id DESC
                LIMIT 100
            """

            cursor.execute(query)

        vulnerabilities = cursor.fetchall()

        return {
            "success": True,
            "total_findings": len(vulnerabilities),
            "vulnerabilities": vulnerabilities
        }

    except Exception as error:

        print("VULNERABILITY REPORT ERROR:", error)

        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve vulnerability reports"
        )

    finally:

        if cursor:
            cursor.close()

        if connection:
            connection.close()
