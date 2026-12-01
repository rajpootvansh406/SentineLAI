
import hashlib
from pathlib import Path

from backend.agents.secrets_agent import SecretsDetectionAgent
from backend.agents.code_security_agent import CodeSecurityAgent
from backend.agents.dependency_agent import DependencyAnalysisAgent
from backend.agents.configuration_agent import ConfigurationAnalysisAgent
from backend.agents.security_review_agent import SecurityReviewAgent

from backend.agents.scoring import calculate_scan_metrics


class ScanOrchestrator:

    def __init__(self):

        self.agent_name = "Orchestrator Agent"

        self.secrets_agent = SecretsDetectionAgent()
        self.code_security_agent = CodeSecurityAgent()
        self.dependency_agent = DependencyAnalysisAgent()
        self.configuration_agent = ConfigurationAnalysisAgent()
        self.security_review_agent = SecurityReviewAgent()

    def create_fingerprint(self, finding):

        raw_value = "|".join([
            str(finding.get("file_path", "")).replace("\\", "/"),
            str(finding.get("line_number", "")),
            str(finding.get("title", "")).strip().lower()
        ])

        return hashlib.sha256(
            raw_value.encode("utf-8")
        ).hexdigest()

    def scan_project(self, project_directory):

        project_directory = Path(project_directory).resolve()

        all_findings = []
        scanned_files = []
        scanned_paths = set()

        supported_extensions = (
            self.secrets_agent.supported_extensions
            | self.code_security_agent.supported_extensions
        )

        skipped_directories = {
            "venv",
            ".venv",
            "__pycache__",
            "node_modules",
            ".git",
            "site-packages",
            "dist",
            "build"
        }

        if not project_directory.exists() or not project_directory.is_dir():

            return {
                "status": "failed",
                "message": "Project directory does not exist",
                "files": [],
                "findings": [],
                "total_findings": 0,
                "security_score": None
            }

        # SOURCE CODE SCANNING

        for file_path in project_directory.rglob("*"):

            if not file_path.is_file():
                continue

            if any(
                folder in skipped_directories
                for folder in file_path.relative_to(
                    project_directory
                ).parts
            ):
                continue

            if file_path.suffix.lower() not in supported_extensions:
                continue

            try:
                file_size = file_path.stat().st_size

                if file_size > 1_000_000:
                    continue

                file_hash = hashlib.sha256(
                    file_path.read_bytes()
                ).hexdigest()

            except Exception:
                continue

            relative_path = file_path.relative_to(
                project_directory
            ).as_posix()

            # SECRETS AGENT

            secrets_findings = self.secrets_agent.scan_file(
                file_path
            )

            # CODE SECURITY AGENT

            code_findings = self.code_security_agent.scan_file(
                file_path,
                self.secrets_agent
            )

            file_findings = (
                secrets_findings + code_findings
            )

            for finding in file_findings:

                finding["file_path"] = relative_path

                finding["fingerprint"] = (
                    self.create_fingerprint(finding)
                )

            scanned_files.append({
                "file_path": relative_path,
                "file_name": file_path.name,
                "extension": file_path.suffix.lower(),
                "file_size": file_size,
                "file_hash": file_hash,
                "status": "SCANNED",
                "findings_count": len(file_findings)
            })

            scanned_paths.add(relative_path)

            all_findings.extend(file_findings)

        # DEPENDENCY ANALYSIS

        dependency_findings, dependency_files = (
            self.dependency_agent.scan_directory(
                project_directory
            )
        )

        for finding in dependency_findings:

            original_path = Path(finding["file_path"])

            try:
                relative_path = original_path.relative_to(
                    project_directory
                ).as_posix()
            except ValueError:
                relative_path = original_path.as_posix()

            finding["file_path"] = relative_path

            finding["fingerprint"] = (
                self.create_fingerprint(finding)
            )

        all_findings.extend(dependency_findings)

        # CONFIGURATION ANALYSIS

        configuration_findings, configuration_files = (
            self.configuration_agent.scan_directory(
                project_directory,
                self.secrets_agent
            )
        )

        for finding in configuration_findings:

            original_path = Path(finding["file_path"])

            try:
                relative_path = original_path.relative_to(
                    project_directory
                ).as_posix()
            except ValueError:
                relative_path = original_path.as_posix()

            finding["file_path"] = relative_path

            finding["fingerprint"] = (
                self.create_fingerprint(finding)
            )

        all_findings.extend(configuration_findings)

        # ADD DEPENDENCY AND CONFIGURATION FILES

        additional_files = (
            dependency_files + configuration_files
        )

        for relative_path in additional_files:

            if relative_path in scanned_paths:
                continue

            file_path = project_directory / relative_path

            try:
                file_size = file_path.stat().st_size

                file_hash = hashlib.sha256(
                    file_path.read_bytes()
                ).hexdigest()

            except Exception:
                continue

            file_findings_count = sum(
                1
                for finding in all_findings
                if finding.get("file_path") == relative_path
            )

            scanned_files.append({
                "file_path": relative_path,
                "file_name": file_path.name,
                "extension": file_path.suffix.lower(),
                "file_size": file_size,
                "file_hash": file_hash,
                "status": "SCANNED",
                "findings_count": file_findings_count
            })

            scanned_paths.add(relative_path)

        # REMOVE DUPLICATE FINDINGS AND CALCULATE SCORE

        metrics = calculate_scan_metrics(all_findings)

        all_findings = metrics["findings"]

        severity_counts = metrics["severity_counts"]

        security_score = metrics["security_score"]

        # UPDATE FILE FINDING COUNTS AFTER DEDUPLICATION

        for scanned_file in scanned_files:

            relative_path = scanned_file["file_path"]

            scanned_file["findings_count"] = sum(
                1
                for finding in all_findings
                if finding.get("file_path") == relative_path
            )

        # SECURITY REVIEW

        security_review = (
            self.security_review_agent.review_findings(
                all_findings,
                severity_counts
            )
        )

        # FINAL RESULT

        return {
            "status": "completed",
            "agent": self.agent_name,
            "files_scanned": len(scanned_files),
            "total_findings": len(all_findings),
            "security_score": security_score,
            "severity_counts": severity_counts,
            "security_review": security_review,
            "files": scanned_files,
            "findings": all_findings
        }
