"""PySide6 application shell and screen scaffolding."""

from __future__ import annotations

import json
import os
from html import escape
from pathlib import Path
import re
import tempfile
from typing import Any, Callable, Optional
import urllib.parse
import uuid

from PySide6.QtCore import Qt, QThread, Signal, QUrl
from PySide6.QtGui import QAction, QDesktopServices, QCursor
from PySide6.QtWidgets import (
    QApplication,
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QHeaderView,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QStackedWidget,
    QTextEdit,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .api_client import (
    AssessmentReportSummary,
    AssessmentSummary,
    BackendAuthenticationError,
    BackendConfigurationError,
    BackendHTTPError,
    BackendUnavailableError,
    ConnectionState,
    ConnectionStatus,
    BackendHealthSummary,
    CorrelationSummary,
    ExecutionSummary,
    FindingSummary,
    PlanSummary,
    VigilAPIClient,
)


SCREEN_NAMES = [
    "Overview",
    "New Assessment",
    "Assessment Monitor",
    "Findings",
    "Finding Details",
    "Correlations",
    "Reports",
    "Settings",
]


class ConnectionWorker(QThread):
    finished_status = Signal(object)

    def __init__(self, client: VigilAPIClient) -> None:
        super().__init__()
        self.client = client

    def run(self) -> None:
        try:
            self.finished_status.emit(self.client.check_connection())
        except BackendAuthenticationError as exc:
            self.finished_status.emit(
                ConnectionStatus(ConnectionState.AUTH_ERROR, str(exc))
            )
        except BackendHTTPError as exc:
            self.finished_status.emit(
                ConnectionStatus(ConnectionState.REACHABLE_NOT_READY, exc.detail)
            )
        except BackendConfigurationError as exc:
            self.finished_status.emit(
                ConnectionStatus(ConnectionState.CONFIG_ERROR, str(exc))
            )
        except BackendUnavailableError as exc:
            self.finished_status.emit(
                ConnectionStatus(ConnectionState.UNAVAILABLE, str(exc))
            )


class OverviewWorker(QThread):
    finished = Signal(object)
    failed = Signal(str)

    def __init__(self, client: VigilAPIClient) -> None:
        super().__init__()
        self.client = client

    def run(self) -> None:
        try:
            assessments = self.client.list_assessments()
            self.finished.emit({"assessments": assessments})
        except BackendAuthenticationError:
            self.failed.emit("The backend rejected the configured API key.")
        except BackendConfigurationError as exc:
            self.failed.emit(str(exc))
        except BackendUnavailableError as exc:
            self.failed.emit(str(exc))
        except BackendHTTPError as exc:
            self.failed.emit(exc.detail)


class MonitorWorker(QThread):
    loaded = Signal(str, object, object, object)
    failed = Signal(str, object)

    def __init__(self, client: VigilAPIClient, assessment_id: str) -> None:
        super().__init__()
        self.client = client
        self.assessment_id = assessment_id

    def run(self) -> None:
        try:
            assessment = self.client.get_assessment(self.assessment_id)
            try:
                plan = self.client.get_plan(self.assessment_id)
            except BackendHTTPError as exc:
                if exc.status_code != 404:
                    raise
                plan = None
            try:
                execution = self.client.get_execution(self.assessment_id)
            except BackendHTTPError as exc:
                if exc.status_code != 404:
                    raise
                execution = None
            self.loaded.emit(self.assessment_id, assessment, plan, execution)
        except (
            BackendAuthenticationError,
            BackendConfigurationError,
            BackendUnavailableError,
            BackendHTTPError,
        ) as exc:
            self.failed.emit(self.assessment_id, exc)


class ExecutionWorker(QThread):
    completed = Signal(str, object)
    failed = Signal(str, object)

    def __init__(self, client: VigilAPIClient, assessment_id: str) -> None:
        super().__init__()
        self.client = client
        self.assessment_id = assessment_id

    def run(self) -> None:
        try:
            self.completed.emit(
                self.assessment_id,
                self.client.execute_assessment(self.assessment_id),
            )
        except (
            BackendAuthenticationError,
            BackendConfigurationError,
            BackendUnavailableError,
            BackendHTTPError,
        ) as exc:
            self.failed.emit(self.assessment_id, exc)


class SettingsWorker(QThread):
    finished_status = Signal(object, object)

    def __init__(self, client: VigilAPIClient) -> None:
        super().__init__()
        self.client = client

    def run(self) -> None:
        health = None
        try:
            health = self.client.get_health()
        except (
            BackendAuthenticationError,
            BackendConfigurationError,
            BackendUnavailableError,
            BackendHTTPError,
        ):
            health = None
        try:
            status = self.client.check_connection()
        except (
            BackendAuthenticationError,
            BackendConfigurationError,
            BackendUnavailableError,
            BackendHTTPError,
        ) as exc:
            if isinstance(exc, BackendAuthenticationError):
                status = ConnectionStatus(
                    ConnectionState.AUTH_ERROR,
                    str(exc),
                )
            elif isinstance(exc, BackendConfigurationError):
                status = ConnectionStatus(
                    ConnectionState.CONFIG_ERROR,
                    str(exc),
                )
            elif isinstance(exc, BackendUnavailableError):
                status = ConnectionStatus(
                    ConnectionState.UNAVAILABLE,
                    str(exc),
                )
            else:
                status = ConnectionStatus(
                    ConnectionState.REACHABLE_NOT_READY,
                    exc.detail,
                )
        self.finished_status.emit(status, health)


class CreateAssessmentWorker(QThread):
    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        client: VigilAPIClient,
        source_path: str,
        target_url: Optional[str],
        authorization_confirmed: bool,
    ) -> None:
        super().__init__()
        self.client = client
        self.source_path = source_path
        self.target_url = target_url
        self.authorization_confirmed = authorization_confirmed

    def run(self) -> None:
        try:
            assessment = self.client.create_assessment(
                source_path=self.source_path,
                target_url=self.target_url,
                authorization_confirmed=self.authorization_confirmed,
            )
            self.succeeded.emit(assessment)
        except (
            BackendAuthenticationError,
            BackendConfigurationError,
            BackendUnavailableError,
            BackendHTTPError,
        ) as exc:
            self.failed.emit(str(exc))


class CreateAndPlanWorker(QThread):
    succeeded = Signal(object, object)
    plan_failed = Signal(object, str)
    failed = Signal(str)

    def __init__(
        self,
        client: VigilAPIClient,
        source_path: str,
        target_url: str,
        authorization_confirmed: bool,
    ) -> None:
        super().__init__()
        self.client = client
        self.source_path = source_path
        self.target_url = target_url
        self.authorization_confirmed = authorization_confirmed

    def run(self) -> None:
        try:
            assessment = self.client.create_assessment(
                source_path=self.source_path,
                target_url=self.target_url,
                authorization_confirmed=self.authorization_confirmed,
            )
            try:
                plan = self.client.generate_plan(assessment.assessment_id)
            except (
                BackendAuthenticationError,
                BackendConfigurationError,
                BackendUnavailableError,
                BackendHTTPError,
            ) as exc:
                self.plan_failed.emit(assessment, str(exc))
                return
            self.succeeded.emit(assessment, plan)
        except (
            BackendAuthenticationError,
            BackendConfigurationError,
            BackendUnavailableError,
            BackendHTTPError,
        ) as exc:
            self.failed.emit(str(exc))


class PlaceholderScreen(QWidget):
    def __init__(self, title: str, description: str) -> None:
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(32, 32, 32, 32)

        heading = QLabel(title)
        heading.setObjectName("pageTitle")
        layout.addWidget(heading)

        notice = QLabel(description)
        notice.setWordWrap(True)
        notice.setObjectName("emptyState")
        notice.setTextFormat(Qt.TextFormat.PlainText)
        self.notice = notice
        layout.addWidget(notice)
        layout.addStretch()


_SENSITIVE_KEY = re.compile(
    r"(?i)(password|passwd|pwd|token|api[_-]?key|secret|private[_-]?key|"
    r"authorization|cookie|credential|session|csrf|nonce)"
)
_SECRET_ASSIGNMENT = re.compile(
    r"""(?i)(["']?\b(password|passwd|pwd|token|access[_-]?token|refresh[_-]?token|"""
    r"""api[_-]?key|secret(?:[_-]?key)?|private[_-]?key|client[_-]?secret|"""
    r"""auth(?:orization)?[_-]?(?:key|token)?|session(?:[_-]?id)?|"""
    r"""csrf(?:[_-]?token)?|nonce)\b["']?\s*[:=]\s*)"""
    r"""(?:"[^"]*"|'[^']*'|[^\s&,;}]+)"""
)
_AUTH_HEADER = re.compile(
    r"""(?i)(["']?\b(authorization|proxy-authorization|x-api-key|x-auth-token)"""
    r"""["']?\s*[:=]\s*["']?)(?:bearer\s+[^\s,;}"']+|basic\s+[^\s,;}"']+|"""
    r"""[^\s,;}"']+)"""
)
_COOKIE_HEADER = re.compile(
    r"""(?i)(["']?\b(set-cookie|cookie)\b["']?\s*[:=]\s*["']?)([^"'\r\n}]*)"""
)
_BEARER_CREDENTIAL = re.compile(
    r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/\-=]+"
)
_JWT = re.compile(
    r"(?i)\beyj[a-z0-9_-]{10,}\.[a-z0-9_-]{10,}\.[a-z0-9_-]{10,}\b"
)
_URL_CREDENTIALS = re.compile(r"(?i)(https?://)[^/\s?#]*@")
_REDACTED = "[REDACTED]"


def _redact_finding_value(value: Any, key: Optional[str] = None) -> Any:
    if key and _SENSITIVE_KEY.search(key):
        return _REDACTED
    if isinstance(value, dict):
        return {
            str(child_key): _redact_finding_value(child_value, str(child_key))
            for child_key, child_value in value.items()
        }
    if isinstance(value, list):
        return [_redact_finding_value(item) for item in value]
    if isinstance(value, str):
        text = _URL_CREDENTIALS.sub(r"\1", value)
        text = _COOKIE_HEADER.sub(
            lambda match: (
                f"{match.group(1)}"
                f"{match.group(3).split(';', 1)[0].split('=', 1)[0]}={_REDACTED}"
                if "=" in match.group(3).split(";", 1)[0]
                else f"{match.group(1)}{match.group(3).split(';', 1)[0]}"
            ),
            text,
        )
        text = _AUTH_HEADER.sub(
            lambda match: f"{match.group(1)}{_REDACTED}", text
        )
        text = _BEARER_CREDENTIAL.sub(
            lambda match: f"{match.group(1)} {_REDACTED}", text
        )
        text = _JWT.sub(_REDACTED, text)
        return _SECRET_ASSIGNMENT.sub(
            lambda match: f"{match.group(1)}{_REDACTED}", text
        )
    return value


class FindingDetailsScreen(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.finding: Optional[FindingSummary] = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(32, 24, 32, 24)
        layout.setSpacing(10)
        heading = QLabel("Finding Details")
        heading.setObjectName("pageTitle")
        layout.addWidget(heading)

        self.status_label = QLabel(
            "Open a finding from the assessment-scoped Findings list."
        )
        self.status_label.setObjectName("emptyState")
        self.status_label.setWordWrap(True)
        self.status_label.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.status_label)

        self.details_view = QTextEdit()
        self.details_view.setReadOnly(True)
        self.details_view.setAcceptRichText(False)
        self.details_view.setPlaceholderText(
            "Details are shown only when a valid finding record is selected."
        )
        layout.addWidget(self.details_view, 1)

        buttons = QHBoxLayout()
        self.back_button = QPushButton("Back to Findings")
        self.monitor_button = QPushButton("Back to Assessment Monitor")
        self.overview_button = QPushButton("Back to Overview")
        buttons.addWidget(self.back_button)
        buttons.addWidget(self.monitor_button)
        buttons.addWidget(self.overview_button)
        buttons.addStretch()
        layout.addLayout(buttons)

    def display_finding(
        self,
        finding: Optional[FindingSummary],
        expected_assessment_id: Optional[str] = None,
    ) -> None:
        self.finding = None
        self.details_view.clear()
        if finding is None:
            self.status_label.setText(
                "Finding details unavailable: no finding record was selected."
            )
            return
        if not isinstance(finding, FindingSummary):
            self.status_label.setText(
                "Finding details unavailable: the selected finding context is malformed."
            )
            return

        try:
            uuid.UUID(finding.finding_id)
            uuid.UUID(finding.assessment_id)
        except (AttributeError, TypeError, ValueError):
            self.status_label.setText(
                "Finding details unavailable: the selected finding has malformed identifiers."
            )
            return
        if (
            expected_assessment_id
            and finding.assessment_id.casefold() != expected_assessment_id.casefold()
        ):
            self.status_label.setText(
                "Finding details unavailable: the selected finding does not belong to the current assessment."
            )
            return

        self.finding = finding
        self.status_label.setText(
            "Showing the selected canonical finding record. No finding-detail API request was made."
        )
        self.details_view.setPlainText(self._format_finding(finding))

    @staticmethod
    def _format_finding(finding: FindingSummary) -> str:
        lines: list[str] = []

        def field(label: str, value: Any, unavailable: str) -> None:
            if value is None or value == "":
                lines.append(f"{label}: {unavailable}")
            else:
                safe_value = _redact_finding_value(value, label)
                lines.append(f"{label}: {safe_value}")

        field("Finding ID", finding.finding_id, "Not available in this record")
        field("Assessment ID", finding.assessment_id, "Not available in this record")
        field("Title", finding.title, "Not available in this record")
        if finding.description:
            field("Description", finding.description, "Not available in this record")
        else:
            lines.append(
                "Description: Not separately available; the full scanner message follows."
            )
        field("Full message", finding.message, "Not available in this record")
        field("Origin", finding.origin, "Not available in this record")
        field("Severity", finding.severity, "Not provided in this record")
        field("Confidence", finding.confidence, "Not provided in this record")
        field(
            "Stored finding/validation status",
            finding.validation_status,
            "Not provided in this record",
        )
        origin = finding.origin.strip().casefold() if isinstance(finding.origin, str) else ""
        if origin in ("source", "dependency"):
            lines.append(
                "Validation interpretation: This source/dependency finding has not been runtime-validated."
            )
        elif origin == "runtime" and isinstance(finding.validation_status, str):
            lines.append(
                f"Runtime validation state: {FindingsScreen.validation_label(finding)}"
            )
        else:
            lines.append(
                "Runtime validation state: Not applicable or unavailable for this finding origin."
            )
        field("Tool", finding.tool, "Not provided in this record")
        field("Rule ID", finding.rule_id, "Not provided in this record")

        if isinstance(finding.file_path, str) and finding.file_path:
            location = finding.file_path
            if isinstance(finding.line_start, int):
                location += f":{finding.line_start}"
                if (
                    isinstance(finding.line_end, int)
                    and finding.line_end != finding.line_start
                ):
                    location += f"-{finding.line_end}"
            field("File / affected location", location, "Not provided in this record")
        else:
            field("File / affected location", None, "Not provided in this record")
        field("Package", finding.package_name, "Not applicable or not provided")
        field("Installed version", finding.installed_version, "Not applicable or not provided")
        field("Fixed version", finding.fixed_version, "Not applicable or not provided")
        field("Advisory / CVE ID", finding.vulnerability_id, "Not applicable or not provided")
        field("Created timestamp", finding.created_at, "Not provided in this record")
        lines.extend(
            [
                "",
                "Source content",
                "Not available through the findings API; the desktop does not read source files.",
            ]
        )

        metadata = finding.runtime_metadata
        if not isinstance(metadata, dict):
            metadata = {}
            lines.append(
                "Runtime metadata: Not available as a structured object in this record."
            )
        category = metadata.get("category")
        endpoint = metadata.get("affected_endpoint")
        if not endpoint and origin == "runtime":
            endpoint = finding.file_path
        field("Runtime category", category, "Not provided in runtime metadata")
        field("Runtime endpoint", endpoint, "Not provided in runtime metadata")

        evidence = metadata.get("validation_evidence")
        lines.extend(["", "Validation evidence"])
        if isinstance(evidence, dict) and evidence:
            lines.append(
                json.dumps(
                    _redact_finding_value(evidence),
                    indent=2,
                    sort_keys=True,
                    ensure_ascii=True,
                )
            )
        else:
            lines.append("Not available in this finding record.")

        history = metadata.get("validation_history")
        lines.extend(["", "Validation history"])
        if isinstance(history, list) and history:
            lines.append(
                json.dumps(
                    _redact_finding_value(history),
                    indent=2,
                    sort_keys=True,
                    ensure_ascii=True,
                )
            )
        else:
            lines.append("Not available in this finding record.")

        observations = metadata.get("observations")
        lines.extend(["", "Recorded runtime observations"])
        if isinstance(observations, list) and observations:
            lines.append(
                json.dumps(
                    _redact_finding_value(observations),
                    indent=2,
                    sort_keys=True,
                    ensure_ascii=True,
                )
            )
        else:
            lines.append("Not available in this finding record.")

        lines.extend(
            [
                "",
                "Remediation guidance",
                "Not available in the canonical finding record.",
                "",
                "Correlation details",
                "Correlation records are separate from this finding record and are not retrieved by this screen.",
            ]
        )
        return "\n".join(lines)


class OverviewScreen(QWidget):
    def __init__(self, client: VigilAPIClient) -> None:
        super().__init__()
        self.client = client
        self.worker: Optional[OverviewWorker] = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(32, 24, 32, 24)
        layout.setSpacing(12)

        heading = QLabel("Overview")
        heading.setObjectName("pageTitle")
        layout.addWidget(heading)

        self.status_label = QLabel("Loading assessments...")
        self.status_label.setObjectName("emptyState")
        layout.addWidget(self.status_label)

        metrics = QHBoxLayout()
        metrics.setSpacing(12)
        self.count_label = QLabel("Assessment count: unavailable")
        self.count_label.setObjectName("metric")
        self.validated_label = QLabel("Validated runtime findings: unavailable")
        self.validated_label.setObjectName("metric")
        self.findings_label = QLabel("Recorded findings: unavailable")
        self.findings_label.setObjectName("metric")
        for metric in (self.count_label, self.validated_label, self.findings_label):
            metric.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
            metric.setWordWrap(True)
            metric.setMinimumHeight(72)
            metric.setSizePolicy(
                QSizePolicy.Policy.Expanding,
                QSizePolicy.Policy.Fixed,
            )
            metrics.addWidget(metric)
        layout.addLayout(metrics)

        self.ready_label = QLabel("Backend readiness: unavailable")
        layout.addWidget(self.ready_label)

        refresh = QPushButton("Refresh")
        refresh.clicked.connect(self.refresh)
        layout.addWidget(refresh, alignment=Qt.AlignmentFlag.AlignLeft)

        layout.addStretch()
        self.refresh()

    def refresh(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            return
        self.status_label.setText("Loading assessments...")
        self.count_label.setText("Assessment count: unavailable")
        self.validated_label.setText("Validated runtime findings: unavailable")
        self.findings_label.setText("Recorded findings: unavailable")
        self.ready_label.setText("Backend readiness: unavailable")

        self.worker = OverviewWorker(self.client)
        self.worker.finished.connect(self.load_assessments)
        self.worker.failed.connect(self.load_failed)
        self.worker.start()

    def load_assessments(self, payload: dict) -> None:
        assessments = payload["assessments"]
        if not assessments:
            self.status_label.setText("No assessments exist.")
            self.count_label.setText("Assessment count: 0")
            self.validated_label.setText("Validated runtime findings: 0")
            self.findings_label.setText("Recorded findings: 0")
            return

        self.status_label.setText("Live assessment data loaded.")
        self.count_label.setText(f"Assessment count: {len(assessments)}")
        self.validated_label.setText("Validated runtime findings: unavailable")
        self.findings_label.setText("Recorded findings: unavailable")


    def load_failed(self, detail: str) -> None:
        self.status_label.setText(f"Unable to load assessments: {detail}")
        self.count_label.setText("Assessment count: unavailable")
        self.validated_label.setText("Validated runtime findings: unavailable")
        self.findings_label.setText("Recorded findings: unavailable")


class AssessmentMonitorScreen(QWidget):
    def __init__(self, client: VigilAPIClient) -> None:
        super().__init__()
        self.client = client
        self.worker: Optional[MonitorWorker] = None
        self.execution_worker: Optional[ExecutionWorker] = None
        self.assessment_id: Optional[str] = None
        self._pending_assessment_id: Optional[str] = None
        self.current_execution: Optional[ExecutionSummary] = None
        self.execution_state_loaded = False
        self.execution_outcome_uncertain = False
        self._execution_pending = False
        self.on_execution_completed: Optional[Callable[[str], None]] = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(32, 24, 32, 24)
        layout.setSpacing(10)
        heading = QLabel("Assessment Monitor")
        heading.setObjectName("pageTitle")
        layout.addWidget(heading)

        self.status_label = QLabel("No assessment is selected.")
        self.status_label.setObjectName("emptyState")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        self.assessment_label = QLabel("Assessment: unavailable")
        self.target_label = QLabel("Target URL: unavailable")
        self.source_label = QLabel("Source directory: unavailable")
        self.authorization_label = QLabel("Authorization: unavailable")
        self.created_label = QLabel("Created: unavailable")
        self.updated_label = QLabel("Last updated: not exposed by the backend API")
        self.plan_label = QLabel("Plan: unavailable")
        self.scope_label = QLabel("Plan scope: unavailable")
        self.execution_label = QLabel("Execution state: not loaded.")
        self.execution_label.setTextFormat(Qt.TextFormat.PlainText)
        self.events_label = QLabel(
            "Operational events and latest persisted errors are not exposed by the current API."
        )
        for label in (
            self.assessment_label,
            self.target_label,
            self.source_label,
            self.authorization_label,
            self.created_label,
            self.updated_label,
            self.plan_label,
            self.scope_label,
            self.execution_label,
            self.events_label,
        ):
            label.setWordWrap(True)
            layout.addWidget(label)

        buttons = QHBoxLayout()
        self.refresh_button = QPushButton("Refresh Status")
        self.refresh_button.clicked.connect(self.refresh)
        buttons.addWidget(self.refresh_button)
        self.execute_button = QPushButton("Run Assessment Workflow")
        self.execute_button.clicked.connect(self.start_execution)
        self.execute_button.setEnabled(False)
        buttons.addWidget(self.execute_button)
        self.overview_button = QPushButton("Back to Overview")
        buttons.addWidget(self.overview_button)
        self.findings_button = QPushButton("View Findings")
        buttons.addWidget(self.findings_button)
        self.correlations_button = QPushButton("View Correlations")
        buttons.addWidget(self.correlations_button)
        buttons.addStretch()
        layout.addLayout(buttons)
        layout.addStretch()

    def load_assessment(self, assessment_id: str) -> None:
        if self.assessment_id != assessment_id:
            self.current_execution = None
            self.execution_state_loaded = False
            self.execution_label.setText("Execution state: loading from backend.")
        self.assessment_id = assessment_id
        self._update_execute_button()
        self.refresh()

    def refresh(self) -> None:
        if not self.assessment_id:
            self.status_label.setText("No assessment is selected.")
            return
        if self.worker is not None and self.worker.isRunning():
            self._pending_assessment_id = self.assessment_id
            return
        self.refresh_button.setEnabled(False)
        self.status_label.setText("Loading current assessment and plan from backend...")
        self.worker = MonitorWorker(self.client, self.assessment_id)
        self.worker.loaded.connect(self.display_monitor_data)
        self.worker.failed.connect(self.monitor_worker_failed)
        self.worker.finished.connect(self.monitor_worker_finished)
        self.worker.start()

    def display_monitor_data(
        self,
        assessment_id: str,
        assessment: AssessmentSummary,
        plan: Optional[PlanSummary],
        execution: Optional[ExecutionSummary],
    ) -> None:
        if assessment_id != self.assessment_id:
            return
        self.display_assessment(assessment, plan)
        self.display_execution(assessment_id, execution)

    def monitor_worker_finished(self) -> None:
        self.worker = None
        pending_id = self._pending_assessment_id
        self._pending_assessment_id = None
        if pending_id:
            self.assessment_id = pending_id
            self.refresh()
        else:
            self._update_execute_button()

    def monitor_worker_failed(
        self, assessment_id: str, error: Exception
    ) -> None:
        if assessment_id != self.assessment_id:
            return
        self.execution_state_loaded = False
        self.load_failed(error)

    def display_assessment(
        self,
        assessment: AssessmentSummary,
        plan: Optional[PlanSummary],
    ) -> None:
        if assessment.assessment_id != self.assessment_id:
            return
        self.status_label.setText(f"Current backend status: {assessment.status}")
        self.assessment_label.setText(f"Assessment ID: {assessment.assessment_id}")
        self.target_label.setText(
            f"Target URL: {assessment.target_url or 'Not provided'}"
        )
        self.source_label.setText(f"Source directory: {assessment.source_path}")
        self.authorization_label.setText(
            f"Authorization confirmed: {assessment.authorization_confirmed}; "
            f"localhost-only scope: "
            f"{'enabled' if assessment.local_target_authorized else 'not enabled'}"
        )
        self.created_label.setText(f"Created: {assessment.created_at}")
        self.updated_label.setText("Last updated: not exposed by the backend API")
        if plan is None:
            self.plan_label.setText("Plan: not generated")
            self.scope_label.setText("Plan scope: unavailable")
        else:
            self.plan_label.setText(
                f"Plan ID: {plan.plan_id}; status: {plan.status}; "
                f"authorization confirmed: {plan.authorization_confirmed}; "
                f"localhost-only scope: "
                f"{'enabled' if plan.local_target_authorized else 'not enabled'}"
            )
            exclusions = ", ".join(plan.excluded_paths) or "none"
            categories = ", ".join(plan.allowed_categories) or "none"
            self.scope_label.setText(
                f"Allowed origin: {plan.allowed_origin}; categories: {categories}; "
                f"excluded paths: {exclusions}; crawl depth: {plan.max_crawl_depth}; "
                f"request rate: {plan.max_requests_per_second}/s"
            )
        self.refresh_button.setEnabled(True)
        self._update_execute_button()

    def display_execution(
        self,
        assessment_id: str,
        execution: Optional[ExecutionSummary],
    ) -> None:
        if assessment_id != self.assessment_id:
            return
        self.current_execution = execution
        self.execution_state_loaded = True
        self.execution_outcome_uncertain = False
        if execution is None:
            self.execution_label.setText(
                "No persisted execution is recorded for this assessment. "
                "No stage status is available yet. Runtime reconnaissance and "
                "validation are not started by this source-analysis action."
            )
        else:
            self.execution_label.setText(self._format_execution(execution))
        self._update_execute_button()

    @staticmethod
    def _format_execution(execution: ExecutionSummary) -> str:
        def stage_text(name: str) -> str:
            stage = execution.stages.get(name)
            if stage is None:
                return f"{name}: unavailable"
            detail = f" — {stage.detail}" if stage.detail else ""
            return f"{name}: {stage.status.replace('_', ' ')}{detail}"

        source_stages = (
            "source_scan",
            "dependency_scan",
            "dependency_manifest_scan",
            "dependency_environment_scan",
        )
        runtime_stages = (
            "planning",
            "reconnaissance",
            "vulnerability_analysis",
            "validation",
            "correlation",
        )
        report_stages = ("report_generation",)
        lines = [
            f"Execution: {execution.status.replace('_', ' ')}",
            "Source track: "
            + "; ".join(stage_text(name) for name in source_stages),
            "Runtime track: "
            + "; ".join(stage_text(name) for name in runtime_stages),
            "Reporting: "
            + "; ".join(stage_text(name) for name in report_stages),
        ]
        if execution.recovery_decision:
            lines.append(f"Recovery: {execution.recovery_decision}")
        return "\n".join(lines)

    def start_execution(self) -> None:
        if not self.assessment_id:
            self.status_label.setText("Select an assessment before starting execution.")
            return
        if self._execution_pending:
            return
        if not self.execution_state_loaded or self.execution_outcome_uncertain:
            self.execution_label.setText(
                "Refresh execution status before starting or retrying execution."
            )
            return
        if (
            self.current_execution is not None
            and self.current_execution.status == "running"
        ):
            self.execution_label.setText(
                "Execution is already running. Refresh status to retrieve persisted stages."
            )
            return

        self._execution_pending = True
        self._update_execute_button()
        self.execution_label.setText(
            "Execution request submitted; waiting for the backend response. "
            "Refresh Status retrieves persisted stage state while it runs."
        )
        self.execution_worker = ExecutionWorker(
            self.client, self.assessment_id
        )
        self.execution_worker.completed.connect(self.execution_completed)
        self.execution_worker.failed.connect(self.execution_failed)
        self.execution_worker.finished.connect(self.execution_worker_finished)
        self.execution_worker.start()

    def execution_completed(
        self, assessment_id: str, execution: ExecutionSummary
    ) -> None:
        if assessment_id != self.assessment_id:
            return
        self.display_execution(assessment_id, execution)
        self.status_label.setText(
            f"Backend execution returned status: {execution.status}."
        )
        report_stage = execution.stages.get("report_generation")
        if (
            report_stage is not None
            and report_stage.status == "completed"
            and self.on_execution_completed is not None
        ):
            self.on_execution_completed(assessment_id)
        self.refresh()

    def execution_failed(self, assessment_id: str, error: Exception) -> None:
        if assessment_id != self.assessment_id:
            return
        self.execution_state_loaded = False
        self.execution_outcome_uncertain = True
        if isinstance(error, BackendAuthenticationError):
            message = "Execution failed: the backend rejected the configured API key."
        elif isinstance(error, BackendConfigurationError):
            message = "Execution failed: backend API configuration is invalid."
        elif isinstance(error, BackendUnavailableError):
            message = (
                "Execution request timed out or the backend became unavailable. "
                "The outcome may be unknown; refresh status before retrying."
            )
        elif isinstance(error, BackendHTTPError):
            message = f"Execution failed with HTTP {error.status_code}: {error.detail}"
        else:
            message = "Execution failed. Refresh status before retrying."
        self.execution_label.setText(message)
        self.status_label.setText(message)
        self.refresh()

    def execution_worker_finished(self) -> None:
        self.execution_worker = None
        self._execution_pending = False
        self._update_execute_button()

    def _update_execute_button(self) -> None:
        is_running = (
            self.current_execution is not None
            and self.current_execution.status == "running"
        )
        self.execute_button.setEnabled(
            bool(
                self.assessment_id
                and self.execution_state_loaded
                and not self.execution_outcome_uncertain
                and not self._execution_pending
                and not is_running
                and not (self.worker is not None and self.worker.isRunning())
            )
        )

    def load_failed(self, error: Exception) -> None:
        if isinstance(error, BackendAuthenticationError):
            message = "Authentication failed. The backend rejected the configured API key."
        elif isinstance(error, BackendConfigurationError):
            message = f"Configuration error: {error}"
        elif isinstance(error, BackendUnavailableError):
            message = f"Backend unavailable: {error}"
        elif isinstance(error, BackendHTTPError) and error.status_code == 404:
            message = "Assessment not found."
        elif isinstance(error, BackendHTTPError):
            message = f"Backend returned HTTP {error.status_code}: {error.detail}"
        else:
            message = "Unable to load assessment details."
        self.status_label.setText(message)
        self.refresh_button.setEnabled(True)
        self._update_execute_button()


class FindingsAssessmentsWorker(QThread):
    loaded = Signal(object)
    failed = Signal(object)

    def __init__(self, client: VigilAPIClient) -> None:
        super().__init__()
        self.client = client

    def run(self) -> None:
        try:
            self.loaded.emit(self.client.list_assessments())
        except (
            BackendAuthenticationError,
            BackendConfigurationError,
            BackendUnavailableError,
            BackendHTTPError,
        ) as exc:
            self.failed.emit(exc)


class FindingsWorker(QThread):
    loaded = Signal(str, object)
    failed = Signal(str, object)

    def __init__(self, client: VigilAPIClient, assessment_id: str) -> None:
        super().__init__()
        self.client = client
        self.assessment_id = assessment_id

    def run(self) -> None:
        try:
            self.loaded.emit(
                self.assessment_id,
                self.client.list_findings(self.assessment_id),
            )
        except (
            BackendAuthenticationError,
            BackendConfigurationError,
            BackendUnavailableError,
            BackendHTTPError,
        ) as exc:
            self.failed.emit(self.assessment_id, exc)


class CorrelationsAssessmentsWorker(QThread):
    loaded = Signal(object)
    failed = Signal(object)

    def __init__(self, client: VigilAPIClient) -> None:
        super().__init__()
        self.client = client

    def run(self) -> None:
        try:
            self.loaded.emit(self.client.list_assessments())
        except (
            BackendAuthenticationError,
            BackendConfigurationError,
            BackendUnavailableError,
            BackendHTTPError,
        ) as exc:
            self.failed.emit(exc)


class CorrelationsWorker(QThread):
    loaded = Signal(str, object, object)
    failed = Signal(str, object)

    def __init__(self, client: VigilAPIClient, assessment_id: str) -> None:
        super().__init__()
        self.client = client
        self.assessment_id = assessment_id

    def run(self) -> None:
        try:
            correlations = self.client.list_correlations(self.assessment_id)
            findings = self.client.list_findings(self.assessment_id)
            self.loaded.emit(self.assessment_id, correlations, findings)
        except (
            BackendAuthenticationError,
            BackendConfigurationError,
            BackendUnavailableError,
            BackendHTTPError,
        ) as exc:
            self.failed.emit(self.assessment_id, exc)


class ReportsAssessmentsWorker(QThread):
    loaded = Signal(object)
    failed = Signal(object)

    def __init__(self, client: VigilAPIClient) -> None:
        super().__init__()
        self.client = client

    def run(self) -> None:
        try:
            self.loaded.emit(self.client.list_assessments())
        except (
            BackendAuthenticationError,
            BackendConfigurationError,
            BackendUnavailableError,
            BackendHTTPError,
        ) as exc:
            self.failed.emit(exc)


class ReportHistoryWorker(QThread):
    loaded = Signal(str, object)
    failed = Signal(str, object)

    def __init__(self, client: VigilAPIClient, assessment_id: str) -> None:
        super().__init__()
        self.client = client
        self.assessment_id = assessment_id

    def run(self) -> None:
        try:
            self.loaded.emit(
                self.assessment_id,
                self.client.list_reports(self.assessment_id, limit=50),
            )
        except (
            BackendAuthenticationError,
            BackendConfigurationError,
            BackendUnavailableError,
            BackendHTTPError,
        ) as exc:
            self.failed.emit(self.assessment_id, exc)


class ReportDetailWorker(QThread):
    loaded = Signal(str, str, object)
    failed = Signal(str, str, object)

    def __init__(
        self,
        client: VigilAPIClient,
        assessment_id: str,
        report_id: str,
    ) -> None:
        super().__init__()
        self.client = client
        self.assessment_id = assessment_id
        self.report_id = report_id

    def run(self) -> None:
        try:
            if self.report_id == "latest":
                report = self.client.get_latest_report(self.assessment_id)
                resolved_report_id = report.report_id
            else:
                report = self.client.get_report(
                    self.assessment_id,
                    self.report_id,
                )
                resolved_report_id = report.report_id
            self.loaded.emit(
                self.assessment_id,
                resolved_report_id,
                report,
            )
        except (
            BackendAuthenticationError,
            BackendConfigurationError,
            BackendUnavailableError,
            BackendHTTPError,
        ) as exc:
            self.failed.emit(
                self.assessment_id,
                self.report_id,
                exc,
            )


class ReportExportWorker(QThread):
    exported = Signal(str, str, str, object)
    failed = Signal(str, str, str, object)

    def __init__(
        self,
        client: VigilAPIClient,
        assessment_id: str,
        report_id: str,
        export_format: str,
    ) -> None:
        super().__init__()
        self.client = client
        self.assessment_id = assessment_id
        self.report_id = report_id
        self.export_format = export_format

    def run(self) -> None:
        try:
            if self.export_format == "html":
                content = self.client.export_report_html(
                    self.assessment_id,
                    self.report_id,
                )
            else:
                content = self.client.export_report_json(
                    self.assessment_id,
                    self.report_id,
                )
            self.exported.emit(
                self.assessment_id,
                self.report_id,
                self.export_format,
                content,
            )
        except (
            BackendAuthenticationError,
            BackendConfigurationError,
            BackendUnavailableError,
            BackendHTTPError,
        ) as exc:
            self.failed.emit(
                self.assessment_id,
                self.report_id,
                self.export_format,
                exc,
            )


class FindingsScreen(QWidget):
    VALIDATION_STATES = (
        "Suspected",
        "Validated",
        "Rejected",
        "Inconclusive",
        "Not assessed",
        "Not assessed (source/dependency)",
    )
    SEVERITY_RANK = {
        "critical": 5,
        "high": 4,
        "medium": 3,
        "low": 2,
        "info": 1,
    }
    CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1}

    def __init__(self, client: VigilAPIClient) -> None:
        super().__init__()
        self.client = client
        self.assessment_worker: Optional[FindingsAssessmentsWorker] = None
        self.findings_worker: Optional[FindingsWorker] = None
        self.current_assessment_id: Optional[str] = None
        self.loaded_assessment_id: Optional[str] = None
        self._pending_assessment_id: Optional[str] = None
        self.findings: list[FindingSummary] = []
        self.findings_by_id: dict[str, FindingSummary] = {}
        self.on_assessment_selected: Optional[Callable[[str], None]] = None
        self.on_open_finding: Optional[Callable[[FindingSummary], None]] = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(32, 24, 32, 24)
        layout.setSpacing(10)
        heading = QLabel("Findings")
        heading.setObjectName("pageTitle")
        layout.addWidget(heading)

        context_row = QHBoxLayout()
        context_row.addWidget(QLabel("Assessment"))
        self.assessment_filter = QComboBox()
        self.assessment_filter.addItem("Select assessment...", None)
        self.assessment_filter.currentIndexChanged.connect(
            self._assessment_selection_changed
        )
        context_row.addWidget(self.assessment_filter, 1)
        self.reload_assessments_button = QPushButton("Load Assessments")
        self.reload_assessments_button.clicked.connect(self.load_assessments)
        context_row.addWidget(self.reload_assessments_button)
        self.reload_findings_button = QPushButton("Refresh Findings")
        self.reload_findings_button.clicked.connect(self.refresh_findings)
        context_row.addWidget(self.reload_findings_button)
        layout.addLayout(context_row)

        filters = QHBoxLayout()
        self.origin_filter = QComboBox()
        self.origin_filter.addItem("All origins", "")
        self.severity_filter = QComboBox()
        self.severity_filter.addItem("All severities", "")
        self.confidence_filter = QComboBox()
        self.confidence_filter.addItem("All confidence levels", "")
        self.status_filter = QComboBox()
        self.status_filter.addItem("All runtime validation states", "")
        for state in self.VALIDATION_STATES:
            self.status_filter.addItem(state, state)
        self.sort_filter = QComboBox()
        self.sort_filter.addItem("Newest first", "newest")
        self.sort_filter.addItem("Oldest first", "oldest")
        self.sort_filter.addItem("Severity (highest first)", "severity")
        self.sort_filter.addItem("Confidence (highest first)", "confidence")
        self.sort_filter.addItem("Title (A-Z)", "title")
        for label, control in (
            ("Origin", self.origin_filter),
            ("Severity", self.severity_filter),
            ("Confidence", self.confidence_filter),
            ("Runtime validation", self.status_filter),
            ("Sort", self.sort_filter),
        ):
            filters.addWidget(QLabel(label))
            filters.addWidget(control)
            control.currentIndexChanged.connect(self.render_findings)
        layout.addLayout(filters)

        search_row = QHBoxLayout()
        search_row.addWidget(QLabel("Search"))
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText(
            "Search title, description, rule, package, advisory or location"
        )
        self.search_input.textChanged.connect(self.render_findings)
        search_row.addWidget(self.search_input, 1)
        layout.addLayout(search_row)

        self.status_label = QLabel(
            "Select an assessment to retrieve its persisted findings."
        )
        self.status_label.setObjectName("emptyState")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)
        self.count_label = QLabel("Findings returned: unavailable")
        self.count_label.setObjectName("metric")
        layout.addWidget(self.count_label)

        self.table = QTableWidget(0, 9)
        self.table.setHorizontalHeaderLabels(
            [
                "Title",
                "Origin",
                "Category",
                "Severity",
                "Confidence",
                "Runtime validation",
                "File / endpoint",
                "Assessment",
                "Recorded",
            ]
        )
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setMinimumHeight(250)
        self.table.setAlternatingRowColors(True)
        self.table.setWordWrap(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.table.resizeRowsToContents()
        self.table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch
        )
        self.table.horizontalHeader().setSectionResizeMode(
            6, QHeaderView.ResizeMode.Stretch
        )
        self.table.horizontalHeader().setSectionResizeMode(
            7, QHeaderView.ResizeMode.ResizeToContents
        )
        self.table.itemSelectionChanged.connect(self.update_selection)
        self.table.cellDoubleClicked.connect(self.table_cell_double_clicked)
        layout.addWidget(self.table, 1)

        self.selected_detail = QLabel("Select a finding to view its available list details.")
        self.selected_detail.setWordWrap(True)
        self.selected_detail.setObjectName("emptyState")
        self.selected_detail.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.selected_detail)

        buttons = QHBoxLayout()
        self.open_detail_button = QPushButton("Open Finding Details")
        self.open_detail_button.setEnabled(False)
        self.open_detail_button.clicked.connect(self.open_selected_finding)
        buttons.addWidget(self.open_detail_button)
        self.monitor_button = QPushButton("Back to Assessment Monitor")
        buttons.addWidget(self.monitor_button)
        self.overview_button = QPushButton("Back to Overview")
        buttons.addWidget(self.overview_button)
        buttons.addStretch()
        layout.addLayout(buttons)

    def load_assessments(self) -> None:
        if self.assessment_worker is not None and self.assessment_worker.isRunning():
            return
        self.status_label.setText("Loading assessments from backend...")
        self.count_label.setText("Findings returned: unavailable")
        self.assessment_worker = FindingsAssessmentsWorker(self.client)
        self.assessment_worker.loaded.connect(self.display_assessments)
        self.assessment_worker.failed.connect(self.assessments_failed)
        self.assessment_worker.start()

    def refresh_findings(self) -> None:
        if self.current_assessment_id:
            self.load_assessment(self.current_assessment_id)
        else:
            self.load_assessments()

    def display_assessments(self, assessments: list[AssessmentSummary]) -> None:
        current_id = self.current_assessment_id
        self.assessment_filter.blockSignals(True)
        self.assessment_filter.clear()
        self.assessment_filter.addItem("Select assessment...", None)
        for assessment in assessments:
            self.assessment_filter.addItem(
                f"{assessment.assessment_id} — {assessment.status}",
                assessment.assessment_id,
            )
        if current_id:
            index = self.assessment_filter.findData(current_id)
            if index >= 0:
                self.assessment_filter.setCurrentIndex(index)
        self.assessment_filter.blockSignals(False)
        if not assessments:
            self.current_assessment_id = None
            self.clear_findings()
            self.status_label.setText(
                "No assessments are available. Findings require an assessment context."
            )
        elif not current_id:
            self.clear_findings()
            self.status_label.setText(
                "Select an assessment to load its persisted findings."
            )

    def assessments_failed(self, error: Exception) -> None:
        self.clear_findings()
        self.status_label.setText(self._error_message(error))
        self.count_label.setText("Findings returned: unavailable")

    def load_assessment(self, assessment_id: str) -> None:
        self.current_assessment_id = assessment_id
        self.assessment_filter.blockSignals(True)
        index = self.assessment_filter.findData(assessment_id)
        if index < 0:
            self.assessment_filter.addItem(
                f"Assessment ID: {assessment_id}",
                assessment_id,
            )
            index = self.assessment_filter.count() - 1
        self.assessment_filter.setCurrentIndex(index)
        self.assessment_filter.blockSignals(False)
        if self.on_assessment_selected:
            self.on_assessment_selected(assessment_id)
        self.clear_findings()
        self.status_label.setText(
            f"Loading findings for assessment {assessment_id}..."
        )
        self.fetch_findings(assessment_id)

    def _assessment_selection_changed(self, index: int) -> None:
        assessment_id = self.assessment_filter.itemData(index)
        if isinstance(assessment_id, str) and assessment_id:
            self.load_assessment(assessment_id)
        else:
            self.current_assessment_id = None
            self.clear_findings()
            self.status_label.setText(
                "Select an assessment to load its persisted findings."
            )

    def fetch_findings(self, assessment_id: str) -> None:
        if self.findings_worker is not None and self.findings_worker.isRunning():
            if self.findings_worker.assessment_id != assessment_id:
                self._pending_assessment_id = assessment_id
            return
        self._pending_assessment_id = None
        self.findings_worker = FindingsWorker(self.client, assessment_id)
        self.findings_worker.loaded.connect(self.findings_loaded)
        self.findings_worker.failed.connect(self.findings_failed)
        self.findings_worker.finished.connect(self.findings_worker_finished)
        self.findings_worker.start()

    def findings_worker_finished(self) -> None:
        self.findings_worker = None
        pending_id = self._pending_assessment_id
        self._pending_assessment_id = None
        if pending_id and pending_id == self.current_assessment_id:
            self.fetch_findings(pending_id)

    def findings_loaded(
        self,
        assessment_id: str,
        findings: list[FindingSummary],
    ) -> None:
        if assessment_id != self.current_assessment_id:
            return
        self.findings = findings
        self.loaded_assessment_id = assessment_id
        self._populate_filter_options()
        self.render_findings()
        if findings:
            self.status_label.setText(
                f"Loaded persisted findings for assessment {assessment_id}."
            )
        else:
            self.status_label.setText(
                "No findings are recorded for this assessment. This does not indicate that a scan completed."
            )

    def findings_failed(self, assessment_id: str, error: Exception) -> None:
        if assessment_id != self.current_assessment_id:
            return
        self.clear_findings()
        self.status_label.setText(self._error_message(error))
        self.count_label.setText("Findings returned: unavailable")

    def _error_message(self, error: Exception) -> str:
        if isinstance(error, BackendAuthenticationError):
            return "Authentication failed. The backend rejected the configured API key."
        if isinstance(error, BackendConfigurationError):
            return "Backend API configuration is invalid."
        if isinstance(error, BackendUnavailableError):
            return "Backend unavailable. Check the connection and try again."
        if isinstance(error, BackendHTTPError):
            if error.status_code == 404:
                return "Assessment not found (HTTP 404)."
            if error.status_code == 503:
                return "Backend unavailable (HTTP 503)."
            return f"Backend request failed (HTTP {error.status_code})."
        return "Unable to load findings."

    def _populate_filter_options(self) -> None:
        self._set_filter_options(
            self.origin_filter,
            "All origins",
            sorted({finding.origin for finding in self.findings}, key=str.casefold),
        )
        self._set_filter_options(
            self.severity_filter,
            "All severities",
            sorted(
                {
                    finding.severity or "unknown"
                    for finding in self.findings
                },
                key=lambda value: (
                    -self.SEVERITY_RANK.get(value.casefold(), 0),
                    value.casefold(),
                ),
            ),
        )
        self._set_filter_options(
            self.confidence_filter,
            "All confidence levels",
            sorted(
                {
                    finding.confidence or "not provided"
                    for finding in self.findings
                },
                key=lambda value: (
                    -self.CONFIDENCE_RANK.get(value.casefold(), 0),
                    value.casefold(),
                ),
            ),
        )

    @staticmethod
    def _set_filter_options(
        combo: QComboBox,
        all_label: str,
        options: list[str],
    ) -> None:
        selected = combo.currentData()
        combo.blockSignals(True)
        combo.clear()
        combo.addItem(all_label, "")
        for option in options:
            combo.addItem(option, option)
        selected_index = combo.findData(selected)
        combo.setCurrentIndex(selected_index if selected_index >= 0 else 0)
        combo.blockSignals(False)

    @staticmethod
    def validation_label(finding: FindingSummary) -> str:
        origin = (
            finding.origin.strip().casefold()
            if isinstance(finding.origin, str)
            else ""
        )
        if origin in ("source", "dependency"):
            return "Not assessed (source/dependency)"
        status = (
            finding.validation_status.strip().casefold()
            if isinstance(finding.validation_status, str)
            else ""
        )
        labels = {
            "suspected": "Suspected",
            "validated": "Validated",
            "rejected": "Rejected",
            "inconclusive": "Inconclusive",
        }
        return labels.get(status, "Not assessed")

    def render_findings(self) -> None:
        origin_filter = self.origin_filter.currentData()
        severity_filter = self.severity_filter.currentData()
        confidence_filter = self.confidence_filter.currentData()
        status_filter = self.status_filter.currentData()
        search = self.search_input.text().strip().casefold()

        visible = [
            finding
            for finding in self.findings
            if (not origin_filter or finding.origin == origin_filter)
            and (
                not severity_filter
                or (finding.severity or "unknown") == severity_filter
            )
            and (
                not confidence_filter
                or (finding.confidence or "not provided") == confidence_filter
            )
            and (
                not status_filter
                or self.validation_label(finding) == status_filter
            )
            and (
                not search
                or search
                in " ".join(
                    (
                        finding.title,
                        finding.message,
                        finding.description or "",
                        finding.rule_id or "",
                        finding.file_path or "",
                        finding.package_name or "",
                        finding.vulnerability_id or "",
                        str(finding.runtime_metadata or {}),
                    )
                ).casefold()
            )
        ]
        sort_mode = self.sort_filter.currentData()
        if sort_mode == "newest":
            visible.sort(key=lambda finding: finding.created_at, reverse=True)
        elif sort_mode == "oldest":
            visible.sort(key=lambda finding: finding.created_at)
        elif sort_mode == "severity":
            visible.sort(
                key=lambda finding: self.SEVERITY_RANK.get(
                    (finding.severity or "").casefold(), 0
                ),
                reverse=True,
            )
        elif sort_mode == "confidence":
            visible.sort(
                key=lambda finding: self.CONFIDENCE_RANK.get(
                    (finding.confidence or "").casefold(), 0
                ),
                reverse=True,
            )
        elif sort_mode == "title":
            visible.sort(key=lambda finding: finding.title.casefold())

        self.findings_by_id = {
            finding.finding_id: finding for finding in visible
        }
        self.table.setRowCount(len(visible))
        self.open_detail_button.setEnabled(False)
        for row, finding in enumerate(visible):
            location = finding.file_path or ""
            if location and finding.line_start is not None:
                location += f":{finding.line_start}"
                if finding.line_end is not None and finding.line_end != finding.line_start:
                    location += f"-{finding.line_end}"
            if not location and finding.runtime_metadata:
                endpoint = finding.runtime_metadata.get("affected_endpoint")
                if isinstance(endpoint, str):
                    location = endpoint
            category = "Not provided"
            if finding.runtime_metadata:
                metadata_category = finding.runtime_metadata.get("category")
                if isinstance(metadata_category, str) and metadata_category:
                    category = metadata_category
            values = (
                finding.title,
                finding.origin,
                category,
                finding.severity or "Unknown",
                finding.confidence or "Not provided",
                self.validation_label(finding),
                location or "Not provided",
                finding.assessment_id,
                finding.created_at or "Not provided",
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column == 0:
                    item.setData(Qt.ItemDataRole.UserRole, finding.finding_id)
                self.table.setItem(row, column, item)

        total = len(self.findings)
        self.count_label.setText(
            f"Findings returned: {total}; visible after filters: {len(visible)}."
        )
        if total and not visible:
            self.status_label.setText("No findings match the selected filters.")
        elif total:
            self.status_label.setText(
                "Showing findings returned for the selected assessment."
            )
        elif not total and self.current_assessment_id:
            self.status_label.setText(
                "No findings are recorded for this assessment. This does not indicate that a scan completed."
            )

    def clear_findings(self) -> None:
        self.findings = []
        self.findings_by_id = {}
        self.loaded_assessment_id = None
        self.table.setRowCount(0)
        self.count_label.setText("Findings returned: unavailable")
        self.selected_detail.setText(
            "Select a finding to view its available list details."
        )
        self.open_detail_button.setEnabled(False)
        self._populate_filter_options()

    def update_selection(self) -> None:
        row = self.table.currentRow()
        item = self.table.item(row, 0) if row >= 0 else None
        finding_id = item.data(Qt.ItemDataRole.UserRole) if item else None
        finding = self.findings_by_id.get(finding_id)
        if finding is None:
            self.selected_detail.setText(
                "Select a finding to view its available list details."
            )
            self.open_detail_button.setEnabled(False)
            return

        self.open_detail_button.setEnabled(True)
        location = finding.file_path or "not provided"
        if finding.file_path and finding.line_start is not None:
            location += f":{finding.line_start}"
            if finding.line_end is not None and finding.line_end != finding.line_start:
                location += f"-{finding.line_end}"
        package_details = ""
        if finding.package_name:
            package_details = (
                f"\nPackage: {finding.package_name}; installed: "
                f"{finding.installed_version or 'not provided'}; fixed: "
                f"{finding.fixed_version or 'not provided'}"
            )
        advisory = finding.vulnerability_id or finding.rule_id
        self.selected_detail.setText(
            f"Finding ID: {finding.finding_id}\n"
            f"Assessment ID: {finding.assessment_id}\n"
            f"Tool: {finding.tool}; rule/advisory: {advisory or 'not provided'}\n"
            f"Origin: {finding.origin}; severity: {finding.severity or 'unknown'}; "
            f"confidence: {finding.confidence or 'not provided'}\n"
            f"Runtime validation: {self.validation_label(finding)}\n"
            f"Recorded API status: {finding.validation_status or 'not provided'}\n"
            f"Location: {location}; recorded: {finding.created_at or 'not provided'}"
            f"{package_details}\n"
            f"Description: {finding.description or finding.message}"
        )

    def open_selected_finding(self) -> None:
        row = self.table.currentRow()
        item = self.table.item(row, 0) if row >= 0 else None
        finding_id = item.data(Qt.ItemDataRole.UserRole) if item else None
        finding = self.findings_by_id.get(finding_id)
        if finding is not None and self.on_open_finding is not None:
            self.on_open_finding(finding)

    def table_cell_double_clicked(self, row: int, column: int) -> None:
        self.table.setCurrentCell(row, column)
        self.open_selected_finding()


class CorrelationsScreen(QWidget):
    def __init__(self, client: VigilAPIClient) -> None:
        super().__init__()
        self.client = client
        self.assessment_worker: Optional[CorrelationsAssessmentsWorker] = None
        self.correlations_worker: Optional[CorrelationsWorker] = None
        self._pending_assessment_id: Optional[str] = None
        self.current_assessment_id: Optional[str] = None
        self.loaded_assessment_id: Optional[str] = None
        self.correlations: list[CorrelationSummary] = []
        self.findings_by_id: dict[str, FindingSummary] = {}
        self.on_assessment_selected: Optional[Callable[[str], None]] = None
        self.on_open_finding: Optional[Callable[[FindingSummary], None]] = None
        self.selected_correlation: Optional[CorrelationSummary] = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(32, 24, 32, 24)
        layout.setSpacing(10)
        heading = QLabel("Correlations")
        heading.setObjectName("pageTitle")
        layout.addWidget(heading)

        context = QHBoxLayout()
        context.addWidget(QLabel("Assessment"))
        self.assessment_filter = QComboBox()
        self.assessment_filter.addItem("Select assessment...", None)
        self.assessment_filter.currentIndexChanged.connect(
            self._assessment_selection_changed
        )
        context.addWidget(self.assessment_filter, 1)
        self.load_assessments_button = QPushButton("Load Assessments")
        self.load_assessments_button.clicked.connect(self.load_assessments)
        context.addWidget(self.load_assessments_button)
        self.refresh_button = QPushButton("Refresh Correlations")
        self.refresh_button.clicked.connect(self.refresh)
        context.addWidget(self.refresh_button)
        layout.addLayout(context)

        self.status_label = QLabel(
            "Select an assessment to retrieve its persisted correlations."
        )
        self.status_label.setObjectName("emptyState")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)
        self.count_label = QLabel("Persisted correlations: unavailable")
        self.count_label.setObjectName("metric")
        layout.addWidget(self.count_label)

        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(
            [
                "Correlation ID",
                "Source finding",
                "Runtime finding",
                "Confidence",
                "Provenance",
                "Relationship evidence",
                "Updated",
            ]
        )
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.setWordWrap(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.table.horizontalHeader().setSectionResizeMode(
            5, QHeaderView.ResizeMode.Stretch
        )
        self.table.itemSelectionChanged.connect(self._selection_changed)
        layout.addWidget(self.table, 1)

        self.detail_label = QLabel(
            "Select a persisted correlation to review its rationale and evidence."
        )
        self.detail_label.setWordWrap(True)
        self.detail_label.setObjectName("emptyState")
        self.detail_label.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.detail_label)

        buttons = QHBoxLayout()
        self.open_source_button = QPushButton("Open Source Finding")
        self.open_source_button.setEnabled(False)
        self.open_source_button.clicked.connect(
            lambda: self._open_finding("source")
        )
        buttons.addWidget(self.open_source_button)
        self.open_runtime_button = QPushButton("Open Runtime Finding")
        self.open_runtime_button.setEnabled(False)
        self.open_runtime_button.clicked.connect(
            lambda: self._open_finding("runtime")
        )
        buttons.addWidget(self.open_runtime_button)
        self.findings_button = QPushButton("Back to Findings")
        buttons.addWidget(self.findings_button)
        self.monitor_button = QPushButton("Back to Assessment Monitor")
        buttons.addWidget(self.monitor_button)
        self.overview_button = QPushButton("Back to Overview")
        buttons.addWidget(self.overview_button)
        buttons.addStretch()
        layout.addLayout(buttons)

    def load_assessments(self) -> None:
        if self.assessment_worker is not None and self.assessment_worker.isRunning():
            return
        self.status_label.setText("Loading assessments from backend...")
        self.assessment_worker = CorrelationsAssessmentsWorker(self.client)
        self.assessment_worker.loaded.connect(self.display_assessments)
        self.assessment_worker.failed.connect(self.assessments_failed)
        self.assessment_worker.start()

    def display_assessments(self, assessments: list[AssessmentSummary]) -> None:
        current = self.current_assessment_id
        self.assessment_filter.blockSignals(True)
        self.assessment_filter.clear()
        self.assessment_filter.addItem("Select assessment...", None)
        for assessment in assessments:
            self.assessment_filter.addItem(
                f"{assessment.assessment_id} - {assessment.status}",
                assessment.assessment_id,
            )
        if current:
            index = self.assessment_filter.findData(current)
            if index >= 0:
                self.assessment_filter.setCurrentIndex(index)
        self.assessment_filter.blockSignals(False)
        if not assessments:
            self.status_label.setText(
                "No assessments are available. Correlations require an assessment context."
            )
            self.clear_correlations()
        elif not current:
            self.status_label.setText(
                "Select an assessment to load its persisted correlations."
            )

    def assessments_failed(self, error: Exception) -> None:
        self.clear_correlations()
        self.status_label.setText(self._error_message(error))

    def load_assessment(self, assessment_id: str) -> None:
        if not assessment_id:
            return
        self.current_assessment_id = assessment_id
        self.assessment_filter.blockSignals(True)
        index = self.assessment_filter.findData(assessment_id)
        if index < 0:
            self.assessment_filter.addItem(
                f"Assessment ID: {assessment_id}",
                assessment_id,
            )
            index = self.assessment_filter.count() - 1
        self.assessment_filter.setCurrentIndex(index)
        self.assessment_filter.blockSignals(False)
        if self.on_assessment_selected:
            self.on_assessment_selected(assessment_id)
        self.refresh()

    def _assessment_selection_changed(self, index: int) -> None:
        assessment_id = self.assessment_filter.itemData(index)
        if isinstance(assessment_id, str) and assessment_id:
            self.load_assessment(assessment_id)
        else:
            self.current_assessment_id = None
            self.loaded_assessment_id = None
            self.clear_correlations()
            self.status_label.setText(
                "Select an assessment to load its persisted correlations."
            )

    def refresh(self) -> None:
        if not self.current_assessment_id:
            self.status_label.setText("No assessment is selected.")
            return
        if self.correlations_worker is not None and self.correlations_worker.isRunning():
            self._pending_assessment_id = self.current_assessment_id
            return
        self.refresh_button.setEnabled(False)
        self.status_label.setText(
            f"Loading persisted correlations for assessment {self.current_assessment_id}..."
        )
        self.correlations_worker = CorrelationsWorker(
            self.client,
            self.current_assessment_id,
        )
        self.correlations_worker.loaded.connect(self.correlations_loaded)
        self.correlations_worker.failed.connect(self.correlations_failed)
        self.correlations_worker.finished.connect(
            self.correlations_worker_finished
        )
        self.correlations_worker.start()

    def correlations_worker_finished(self) -> None:
        self.correlations_worker = None
        pending_id = self._pending_assessment_id
        self._pending_assessment_id = None
        if pending_id and pending_id == self.current_assessment_id:
            self.refresh()

    def correlations_loaded(
        self,
        assessment_id: str,
        correlations: list[CorrelationSummary],
        findings: list[FindingSummary],
    ) -> None:
        self.refresh_button.setEnabled(True)
        if assessment_id != self.current_assessment_id:
            return
        self.loaded_assessment_id = assessment_id
        self.correlations = correlations
        self.findings_by_id = {
            finding.finding_id: finding for finding in findings
        }
        self.table.setRowCount(0)
        for row, correlation in enumerate(correlations):
            self.table.insertRow(row)
            source = self.findings_by_id.get(correlation.source_finding_id)
            runtime = self.findings_by_id.get(correlation.runtime_finding_id)
            source_text = (
                f"{source.title} ({source.finding_id})"
                if source is not None
                else f"Unresolved ID: {correlation.source_finding_id}"
            )
            runtime_text = (
                f"{runtime.title} ({runtime.finding_id})"
                if runtime is not None
                else f"Unresolved ID: {correlation.runtime_finding_id}"
            )
            values = (
                correlation.correlation_id,
                source_text,
                runtime_text,
                self._confidence_text(correlation.confidence),
                self._provenance_text(correlation.provenance_status),
                correlation.rationale,
                correlation.updated_at or "Not provided",
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setData(Qt.ItemDataRole.UserRole, correlation.correlation_id)
                self.table.setItem(row, column, item)
            self.table.setRowHeight(row, 64)
        self.table.resizeRowsToContents()
        self.count_label.setText(
            f"Persisted correlations: {len(correlations)}"
        )
        if correlations:
            self.status_label.setText(
                f"Loaded persisted correlation records for assessment {assessment_id}. "
                "These records indicate evidence-based association, not confirmed causality or exploitability."
            )
        else:
            self.status_label.setText(
                f"No correlation records are currently returned for assessment {assessment_id}. "
                "This is a zero persisted-correlation result, not a claim that no relationship exists."
            )
        self.selected_correlation = None
        self.open_source_button.setEnabled(False)
        self.open_runtime_button.setEnabled(False)
        self.detail_label.setText(
            "Select a persisted correlation to review its rationale and evidence."
        )

    def correlations_failed(
        self,
        assessment_id: str,
        error: Exception,
    ) -> None:
        self.refresh_button.setEnabled(True)
        if assessment_id != self.current_assessment_id:
            return
        self.clear_correlations()
        self.status_label.setText(self._error_message(error))
        self.count_label.setText("Persisted correlations: unavailable")

    def clear_correlations(self) -> None:
        self.correlations = []
        self.findings_by_id = {}
        self.loaded_assessment_id = None
        self.selected_correlation = None
        self.table.setRowCount(0)
        self.detail_label.setText(
            "Select a persisted correlation to review its rationale and evidence."
        )
        self.open_source_button.setEnabled(False)
        self.open_runtime_button.setEnabled(False)
        self.count_label.setText("Persisted correlations: unavailable")

    def _selection_changed(self) -> None:
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            self.selected_correlation = None
            self.open_source_button.setEnabled(False)
            self.open_runtime_button.setEnabled(False)
            return
        correlation_id = self.table.item(
            rows[0].row(), 0
        ).data(Qt.ItemDataRole.UserRole)
        correlation = next(
            (
                item
                for item in self.correlations
                if item.correlation_id == correlation_id
            ),
            None,
        )
        self.selected_correlation = correlation
        if correlation is None:
            return
        source = self.findings_by_id.get(correlation.source_finding_id)
        runtime = self.findings_by_id.get(correlation.runtime_finding_id)
        self.open_source_button.setEnabled(source is not None)
        self.open_runtime_button.setEnabled(runtime is not None)
        evidence_text = json.dumps(
            [dict(entry) for entry in correlation.evidence],
            indent=2,
            sort_keys=True,
            ensure_ascii=True,
        )
        source_state = (
            f"{source.title} ({source.finding_id})"
            if source is not None
            else f"Unresolved source finding ID: {correlation.source_finding_id}"
        )
        runtime_state = (
            f"{runtime.title} ({runtime.finding_id})"
            if runtime is not None
            else f"Unresolved runtime finding ID: {correlation.runtime_finding_id}"
        )
        self.detail_label.setText(
            f"Correlation ID: {correlation.correlation_id}\n"
            f"Assessment ID: {correlation.assessment_id}\n"
            f"Source: {source_state}\n"
            f"Runtime: {runtime_state}\n"
            f"Confidence: {self._confidence_text(correlation.confidence)}\n"
            f"Provenance: {self._provenance_text(correlation.provenance_status)}\n"
            f"Type: {correlation.correlation_type}\n"
            f"Created: {correlation.created_at or 'Not provided'}\n"
            f"Updated: {correlation.updated_at or 'Not provided'}\n"
            f"Rationale: {correlation.rationale}\n"
            f"Evidence:\n{evidence_text}\n\n"
            "This is a persisted evidence-based association. "
            "It does not establish root-cause causality or exploitability."
        )

    def _open_finding(self, origin: str) -> None:
        if self.selected_correlation is None:
            return
        finding_id = (
            self.selected_correlation.source_finding_id
            if origin == "source"
            else self.selected_correlation.runtime_finding_id
        )
        finding = self.findings_by_id.get(finding_id)
        if finding is not None and self.on_open_finding:
            self.on_open_finding(finding)

    @staticmethod
    def _confidence_text(confidence: str) -> str:
        if confidence == "high":
            return "High: validation/dataflow evidence is required"
        if confidence == "medium":
            return "Medium: route/source/runtime association"
        return f"Unknown confidence: {confidence or 'not provided'}"

    @staticmethod
    def _provenance_text(provenance: str) -> str:
        if provenance == "current":
            return "Current: correlation plan matches the current plan"
        if provenance == "stale":
            return "Stale: correlation plan differs from the current plan"
        return "Unknown: correlation plan/current plan cannot be compared"

    @staticmethod
    def _error_message(error: Exception) -> str:
        if isinstance(error, BackendAuthenticationError):
            return "Authentication failed. The backend rejected the configured API key."
        if isinstance(error, BackendConfigurationError):
            return "Backend API configuration is invalid."
        if isinstance(error, BackendUnavailableError):
            return "Backend unavailable. Check the connection and try again."
        if isinstance(error, BackendHTTPError):
            if error.status_code == 404:
                return "Assessment not found (HTTP 404)."
            if error.status_code == 503:
                return "Backend unavailable (HTTP 503)."
            return f"Backend request failed (HTTP {error.status_code})."
        return "Unable to load correlations."


class ReportsScreen(QWidget):
    def __init__(self, client: VigilAPIClient) -> None:
        super().__init__()
        self.client = client
        self.assessment_worker: Optional[ReportsAssessmentsWorker] = None
        self.history_worker: Optional[ReportHistoryWorker] = None
        self.detail_worker: Optional[ReportDetailWorker] = None
        self.export_worker: Optional[ReportExportWorker] = None
        self._pending_history_assessment_id: Optional[str] = None
        self._pending_assessment_refresh = False
        self._completed_assessment_id_pending: Optional[str] = None
        self._pending_detail_report_id: Optional[str] = None
        self.requested_detail_report_id: Optional[str] = None
        self._populating_history = False
        self.current_assessment_id: Optional[str] = None
        self.loaded_assessment_id: Optional[str] = None
        self.history: list[AssessmentReportSummary] = []
        self.selected_report: Optional[AssessmentReportSummary] = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(32, 24, 32, 24)
        layout.setSpacing(10)
        heading = QLabel("Reports")
        heading.setObjectName("pageTitle")
        layout.addWidget(heading)

        context = QHBoxLayout()
        context.addWidget(QLabel("Assessment"))
        self.assessment_filter = QComboBox()
        self.assessment_filter.addItem("Select assessment...", None)
        self.assessment_filter.currentIndexChanged.connect(
            self._assessment_selection_changed
        )
        context.addWidget(self.assessment_filter, 1)
        self.load_assessments_button = QPushButton("Load Assessments")
        self.load_assessments_button.clicked.connect(self.load_assessments)
        context.addWidget(self.load_assessments_button)
        self.refresh_button = QPushButton("Refresh History")
        self.refresh_button.clicked.connect(self.refresh_history)
        context.addWidget(self.refresh_button)
        layout.addLayout(context)

        self.status_label = QLabel(
            "Select an assessment to retrieve its persisted report history."
        )
        self.status_label.setObjectName("emptyState")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)
        self.count_label = QLabel("Persisted report versions: unavailable")
        self.count_label.setObjectName("metric")
        layout.addWidget(self.count_label)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(
            [
                "Report ID",
                "Schema",
                "Generated",
                "Verdict",
                "Findings",
                "Snapshot",
            ]
        )
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.setWordWrap(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.ResizeToContents
        )
        self.table.cellClicked.connect(self._history_row_clicked)
        layout.addWidget(self.table, 1)

        self.details = QTextEdit()
        self.details.setReadOnly(True)
        self.details.setAcceptRichText(False)
        self.details.setPlaceholderText(
            "Select a report version to view its snapshot details."
        )
        layout.addWidget(self.details, 1)

        buttons = QHBoxLayout()
        self.retrieve_latest_button = QPushButton("Retrieve Latest")
        self.retrieve_latest_button.clicked.connect(self.retrieve_latest)
        buttons.addWidget(self.retrieve_latest_button)
        self.save_json_button = QPushButton("Save JSON")
        self.save_json_button.clicked.connect(self.export_json)
        buttons.addWidget(self.save_json_button)
        self.save_html_button = QPushButton("Save HTML / Open")
        self.save_html_button.clicked.connect(self.export_html)
        buttons.addWidget(self.save_html_button)
        self.monitor_button = QPushButton("Back to Assessment Monitor")
        buttons.addWidget(self.monitor_button)
        self.overview_button = QPushButton("Back to Overview")
        buttons.addWidget(self.overview_button)
        buttons.addStretch()
        layout.addLayout(buttons)
        self._set_actions_enabled(False)

    def load_assessments(self) -> None:
        if self.assessment_worker is not None and self.assessment_worker.isRunning():
            self._pending_assessment_refresh = True
            return
        self.status_label.setText("Loading assessments from backend...")
        self.assessment_worker = ReportsAssessmentsWorker(self.client)
        self.assessment_worker.loaded.connect(self.display_assessments)
        self.assessment_worker.failed.connect(self.assessments_failed)
        self.assessment_worker.finished.connect(
            self.assessment_worker_finished
        )
        self.assessment_worker.start()

    def assessment_worker_finished(self) -> None:
        self.assessment_worker = None
        if self._pending_assessment_refresh:
            self._pending_assessment_refresh = False
            self.load_assessments()

    def display_assessments(self, assessments: list[AssessmentSummary]) -> None:
        current = self.current_assessment_id
        self.assessment_filter.blockSignals(True)
        self.assessment_filter.clear()
        self.assessment_filter.addItem("Select assessment...", None)
        for assessment in assessments:
            self.assessment_filter.addItem(
                f"{assessment.assessment_id} - {assessment.status}",
                assessment.assessment_id,
            )
        if current:
            index = self.assessment_filter.findData(current)
            if index >= 0:
                self.assessment_filter.setCurrentIndex(index)
        self.assessment_filter.blockSignals(False)
        if not assessments:
            self.status_label.setText(
                "No assessments are available. Reports require an assessment context."
            )
            self.clear_history()
        completed_id = self._completed_assessment_id_pending
        if completed_id and any(
            item.assessment_id == completed_id for item in assessments
        ):
            self._completed_assessment_id_pending = None
            if self.current_assessment_id is None:
                self.load_assessment(completed_id)
            elif self.current_assessment_id == completed_id:
                self.refresh_history()

    def assessment_execution_completed(self, assessment_id: str) -> None:
        self._completed_assessment_id_pending = assessment_id
        self.load_assessments()

    def assessments_failed(self, error: Exception) -> None:
        self.clear_history()
        self.status_label.setText(self._error_message(error))
        self.count_label.setText("Persisted report versions: unavailable")

    def load_assessment(self, assessment_id: str) -> None:
        self.current_assessment_id = assessment_id
        self.assessment_filter.blockSignals(True)
        index = self.assessment_filter.findData(assessment_id)
        if index < 0:
            self.assessment_filter.addItem(
                f"Assessment ID: {assessment_id}",
                assessment_id,
            )
            index = self.assessment_filter.count() - 1
        self.assessment_filter.setCurrentIndex(index)
        self.assessment_filter.blockSignals(False)
        self.refresh_history()

    def _assessment_selection_changed(self, index: int) -> None:
        assessment_id = self.assessment_filter.itemData(index)
        if isinstance(assessment_id, str) and assessment_id:
            self.load_assessment(assessment_id)
        else:
            self.current_assessment_id = None
            self.clear_history()
            self.status_label.setText(
                "Select an assessment to retrieve its persisted report history."
            )

    def refresh_history(self) -> None:
        if not self.current_assessment_id:
            self.status_label.setText("No assessment is selected.")
            return
        if self.history_worker is not None and self.history_worker.isRunning():
            self._pending_history_assessment_id = self.current_assessment_id
            return
        assessment_id = self.current_assessment_id
        self.clear_history()
        self.status_label.setText(
            f"Loading persisted report history for assessment {assessment_id}..."
        )
        self.history_worker = ReportHistoryWorker(self.client, assessment_id)
        self.history_worker.loaded.connect(self.history_loaded)
        self.history_worker.failed.connect(self.history_failed)
        self.history_worker.finished.connect(self.history_worker_finished)
        self.history_worker.start()

    def history_worker_finished(self) -> None:
        self.history_worker = None
        pending = self._pending_history_assessment_id
        self._pending_history_assessment_id = None
        if pending and pending == self.current_assessment_id:
            self.refresh_history()

    def history_loaded(
        self,
        assessment_id: str,
        reports: list[AssessmentReportSummary],
    ) -> None:
        if assessment_id != self.current_assessment_id:
            return
        self.loaded_assessment_id = assessment_id
        self.selected_report = None
        self.details.clear()
        self._set_actions_enabled(False)
        self.history = reports
        self._populating_history = True
        self.table.blockSignals(True)
        self.table.setRowCount(0)
        for row, report in enumerate(reports):
            self.table.insertRow(row)
            counts = report.counts
            values = (
                report.report_id,
                report.schema_version or "Not provided",
                report.generated_at or "Not provided",
                self._verdict_text(report.verdict),
                str(counts.get("total_findings", "not provided")),
                report.snapshot_consistency or "Not provided",
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setData(Qt.ItemDataRole.UserRole, report.report_id)
                self.table.setItem(row, column, item)
        self.table.blockSignals(False)
        self._populating_history = False
        self.count_label.setText(
            f"Persisted report versions: {len(reports)}"
        )
        if not reports:
            self.status_label.setText(
                f"No report history is persisted for assessment {assessment_id}. "
                "This is an empty history, not evidence that a report was never needed."
            )
            self.details.clear()
            self._set_actions_enabled(False)
            return
        self.status_label.setText(
            f"Loaded persisted report snapshots for assessment {assessment_id}. "
            "Each report is a snapshot of data available when it was generated."
        )
        self.table.setCurrentCell(0, 0)
        self.retrieve_latest_button.setEnabled(True)

    def history_failed(
        self,
        assessment_id: str,
        error: Exception,
    ) -> None:
        if assessment_id != self.current_assessment_id:
            return
        self.clear_history()
        self.status_label.setText(self._error_message(error))
        self.count_label.setText("Persisted report versions: unavailable")

    def clear_history(self) -> None:
        self.history = []
        self.loaded_assessment_id = None
        self.selected_report = None
        self.table.setRowCount(0)
        self.details.clear()
        self.count_label.setText("Persisted report versions: unavailable")
        self._set_actions_enabled(False)

    def _history_row_clicked(self, row: int, _column: int) -> None:
        if self._populating_history or row < 0 or row >= self.table.rowCount():
            return
        report_id = self.table.item(row, 0).data(Qt.ItemDataRole.UserRole)
        report = next(
            (
                item for item in self.history
                if item.report_id == report_id
            ),
            None,
        )
        if report is None:
            return
        self.requested_detail_report_id = report.report_id
        self.status_label.setText(
            f"Retrieving selected report snapshot {report.report_id}..."
        )
        self._set_actions_enabled(False)
        self._retrieve_detail(report.report_id)

    def _history_selection_changed(self) -> None:
        if self._populating_history:
            return
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            self.selected_report = None
            self.details.clear()
            self._set_actions_enabled(False)
            return
        report_id = self.table.item(
            rows[0].row(), 0
        ).data(Qt.ItemDataRole.UserRole)
        report = next(
            (
                item for item in self.history
                if item.report_id == report_id
            ),
            None,
        )
        if report is None:
            return
        self.requested_detail_report_id = report.report_id
        self.status_label.setText(
            f"Retrieving selected report snapshot {report.report_id}..."
        )
        self._set_actions_enabled(False)
        if self.detail_worker is not None and self.detail_worker.isRunning():
            self._pending_detail_report_id = report.report_id
            return
        self.detail_worker = ReportDetailWorker(
            self.client,
            self.current_assessment_id or "",
            report.report_id,
        )
        self.detail_worker.loaded.connect(self.report_detail_loaded)
        self.detail_worker.failed.connect(self.report_detail_failed)
        self.detail_worker.finished.connect(self.detail_worker_finished)
        self.detail_worker.start()

    def detail_worker_finished(self) -> None:
        self.detail_worker = None
        pending = self._pending_detail_report_id
        self._pending_detail_report_id = None
        if pending and pending == self.requested_detail_report_id:
            self._retrieve_detail(pending)

    def _retrieve_detail(self, report_id: str) -> None:
        if not self.current_assessment_id:
            return
        if self.detail_worker is not None and self.detail_worker.isRunning():
            self._pending_detail_report_id = report_id
            return
        self.requested_detail_report_id = report_id
        self.detail_worker = ReportDetailWorker(
            self.client,
            self.current_assessment_id,
            report_id,
        )
        self.detail_worker.loaded.connect(self.report_detail_loaded)
        self.detail_worker.failed.connect(self.report_detail_failed)
        self.detail_worker.finished.connect(self.detail_worker_finished)
        self.detail_worker.start()

    def report_detail_loaded(
        self,
        assessment_id: str,
        report_id: str,
        report: AssessmentReportSummary,
    ) -> None:
        if assessment_id != self.current_assessment_id:
            return
        if report.assessment_id != assessment_id:
            return
        if (
            self.requested_detail_report_id is not None
            and
            self.requested_detail_report_id not in ("latest", report.report_id)
        ):
            return
        self.selected_report = report
        self.status_label.setText(
            f"Showing report snapshot {report_id}. "
            "This snapshot does not update automatically."
        )
        self.details.setPlainText(self._format_report(report))
        self._set_actions_enabled(True)

    def report_detail_failed(
        self,
        assessment_id: str,
        report_id: str,
        error: Exception,
    ) -> None:
        if assessment_id != self.current_assessment_id:
            return
        self.selected_report = None
        self.details.clear()
        if isinstance(error, BackendHTTPError) and error.status_code == 404:
            if report_id == "latest":
                message = (
                    "No report has been persisted for this assessment yet. "
                    "Run assessment execution, then refresh report history."
                )
            else:
                message = "The selected report snapshot is no longer available."
        else:
            message = self._error_message(error)
        self.status_label.setText(message)
        self._set_actions_enabled(False)

    def retrieve_latest(self) -> None:
        if not self.current_assessment_id:
            return
        if self.detail_worker is not None and self.detail_worker.isRunning():
            return
        assessment_id = self.current_assessment_id
        self.requested_detail_report_id = "latest"
        self.status_label.setText(
            f"Retrieving latest persisted report for assessment {assessment_id}..."
        )
        self.detail_worker = ReportDetailWorker(
            self.client,
            assessment_id,
            "latest",
        )
        self.detail_worker.loaded.connect(self.report_detail_loaded)
        self.detail_worker.failed.connect(self.report_detail_failed)
        self.detail_worker.start()

    @staticmethod
    def _verdict_text(verdict: str) -> str:
        if verdict == "at_risk":
            return "At Risk"
        if verdict == "inconclusive":
            return "Inconclusive"
        if verdict == "no_issues_found":
            return "No issues found in tested scope"
        return "Unknown verdict"

    @staticmethod
    def _format_report(report: AssessmentReportSummary) -> str:
        counts = report.counts
        lines = [
            f"Report ID: {report.report_id}",
            f"Assessment ID: {report.assessment_id}",
            f"Schema version: {report.schema_version or 'Not provided'}",
            f"Generated: {report.generated_at or 'Not provided'}",
            f"Snapshot started: {report.snapshot_started_at or 'Not provided'}",
            f"Snapshot consistency: {report.snapshot_consistency or 'Not provided'}",
            f"Verdict: {ReportsScreen._verdict_text(report.verdict)}",
            f"Verdict rationale: {escape(report.verdict_rationale or 'Not provided')}",
            "",
            "Finding counts",
        ]
        for key in (
            "total_findings",
            "validated",
            "suspected",
            "rejected",
            "inconclusive",
            "other_status",
        ):
            lines.append(f"{key}: {counts.get(key, 'not provided')}")
        if counts.get("by_severity"):
            lines.append("By severity:")
            for severity, count in sorted(counts["by_severity"].items()):
                lines.append(f"  {severity}: {count}")
        lines.extend(["", "Coverage"])
        for item in report.coverage:
            lines.append(
                f"{item.get('phase', 'unknown')}: "
                f"{item.get('status', 'unknown')} - "
                f"{escape(str(item.get('detail', 'No detail provided')))}"
            )
        if not report.coverage:
            lines.append("No coverage summary was provided.")
        lines.extend(["", "Limitations"])
        for limitation in report.limitations:
            lines.append(f"- {escape(limitation)}")
        if not report.limitations:
            lines.append("No limitations were provided.")
        lines.extend(["", "Findings"])
        if report.findings:
            for finding in report.findings:
                lines.append(
                    f"- {escape(str(finding.get('finding_id', 'unknown ID')))}: "
                    f"{escape(str(finding.get('title', 'Untitled')))}; "
                    f"origin={escape(str(finding.get('origin', 'unknown')))}; "
                    f"severity={escape(str(finding.get('severity') or 'unknown'))}; "
                    f"validation_status={escape(str(finding.get('validation_status', 'unknown')))}"
                )
        else:
            lines.append("No canonical findings recorded in this snapshot.")
        lines.extend(
            [
                "",
                "Snapshot notice:",
                "This report reflects persisted assessment data available at generation time.",
                "No issues found in tested scope is not a claim of universal safety.",
            ]
        )
        return "\n".join(lines)

    def export_json(self) -> None:
        self._start_export("json")

    def export_html(self) -> None:
        self._start_export("html")

    def _start_export(self, export_format: str) -> None:
        if self.selected_report is None or not self.current_assessment_id:
            return
        if self.export_worker is not None and self.export_worker.isRunning():
            return
        report = self.selected_report
        self.status_label.setText(
            f"Downloading {export_format.upper()} export for report {report.report_id}..."
        )
        self.export_worker = ReportExportWorker(
            self.client,
            self.current_assessment_id,
            report.report_id,
            export_format,
        )
        self.export_worker.exported.connect(self.export_completed)
        self.export_worker.failed.connect(self.export_failed)
        self.export_worker.start()

    def export_completed(
        self,
        assessment_id: str,
        report_id: str,
        export_format: str,
        content: bytes,
    ) -> None:
        if assessment_id != self.current_assessment_id:
            return
        safe_assessment_id = (
            "".join(
                character
                for character in assessment_id
                if character.isalnum() or character in ("-", "_")
            )
            or "assessment"
        )
        safe_report_id = (
            "".join(
                character
                for character in report_id
                if character.isalnum() or character in ("-", "_")
            )
            or "report"
        )
        suffix = ".html" if export_format == "html" else ".json"
        filename = (
            f"vigil-{safe_assessment_id}-{safe_report_id}{suffix}"
        )
        path, _ = QFileDialog.getSaveFileName(
            self,
            f"Save {export_format.upper()} Report",
            str(Path.home() / filename),
            "HTML report (*.html)" if export_format == "html"
            else "JSON report (*.json)",
        )
        if not path:
            self.status_label.setText("Report export cancelled; no file was written.")
            return
        try:
            Path(path).write_bytes(content)
        except OSError as exc:
            self.status_label.setText(
                f"Report export failed: {str(exc)}"
            )
            return
        self.status_label.setText(
            f"Saved {export_format.upper()} report snapshot to {path}"
        )
        if export_format == "html":
            if not QDesktopServices.openUrl(QUrl.fromLocalFile(path)):
                self.status_label.setText(
                    f"Saved HTML report to {path}, but the operating system could not open it."
                )

    def export_failed(
        self,
        assessment_id: str,
        report_id: str,
        export_format: str,
        error: Exception,
    ) -> None:
        if assessment_id != self.current_assessment_id:
            return
        self.status_label.setText(
            f"{export_format.upper()} export failed: "
            f"{self._error_message(error)}"
        )

    def _set_actions_enabled(self, enabled: bool) -> None:
        self.save_json_button.setEnabled(enabled)
        self.save_html_button.setEnabled(enabled)

    def _error_message(self, error: Exception) -> str:
        if isinstance(error, BackendAuthenticationError):
            return "Authentication failed. The backend rejected the configured API key."
        if isinstance(error, BackendConfigurationError):
            return "Backend API configuration is invalid."
        if isinstance(error, BackendUnavailableError):
            return "Backend unavailable. Check the connection and try again."
        if isinstance(error, BackendHTTPError):
            if error.status_code == 404:
                return "Report or assessment not found (HTTP 404)."
            if error.status_code == 503:
                return "Backend unavailable (HTTP 503)."
            return f"Backend request failed (HTTP {error.status_code})."
        return "Unable to load or export reports."


class SettingsScreen(QWidget):
    def __init__(self, client: VigilAPIClient) -> None:
        super().__init__()
        self.client = client
        self.worker: Optional[SettingsWorker] = None
        self._refresh_generation = 0

        layout = QVBoxLayout(self)
        layout.setContentsMargins(32, 24, 32, 24)
        layout.setSpacing(10)
        heading = QLabel("Settings")
        heading.setObjectName("pageTitle")
        layout.addWidget(heading)

        self.status_label = QLabel("Backend status: not checked")
        self.status_label.setObjectName("emptyState")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        self.backend_url_label = QLabel("Backend URL: unavailable")
        self.auth_label = QLabel("Bearer authentication: unavailable")
        self.app_version_label = QLabel("Application version: unavailable")
        self.request_timeout_label = QLabel(
            f"Desktop backend timeout: {client.timeout_seconds:g} seconds"
        )
        for label in (
            self.backend_url_label,
            self.auth_label,
            self.app_version_label,
            self.request_timeout_label,
        ):
            label.setWordWrap(True)
            layout.addWidget(label)

        external_heading = QLabel("Externally managed configuration")
        external_heading.setObjectName("pageTitle")
        external_heading.setStyleSheet("font-size: 18px;")
        layout.addWidget(external_heading)
        self.external_config = QTextEdit()
        self.external_config.setReadOnly(True)
        self.external_config.setAcceptRichText(False)
        layout.addWidget(self.external_config, 1)

        fixed_heading = QLabel("Fixed application behavior")
        fixed_heading.setObjectName("pageTitle")
        fixed_heading.setStyleSheet("font-size: 18px;")
        layout.addWidget(fixed_heading)
        fixed_text = QTextEdit()
        fixed_text.setReadOnly(True)
        fixed_text.setAcceptRichText(False)
        fixed_text.setPlainText(
            "No settings are persisted by the desktop in this milestone.\n"
            "- API bearer authentication is required for protected backend routes.\n"
            "- Backend URL and desktop API key come from process environment variables.\n"
            "- MongoDB URI, database name, scanner, local-target and LLM settings are backend-process configuration.\n"
            "- Reconnaissance budgets and destructive-action restrictions are fixed safety behavior.\n"
            "- Source/dependency findings remain read-only and runtime validation uses bounded scope controls.\n"
            "- HTML reports are exported and opened through the operating system, not embedded as trusted markup."
        )
        layout.addWidget(fixed_text, 1)

        buttons = QHBoxLayout()
        self.refresh_button = QPushButton("Refresh Connection Status")
        self.refresh_button.clicked.connect(self.refresh)
        buttons.addWidget(self.refresh_button)
        self.overview_button = QPushButton("Back to Overview")
        buttons.addWidget(self.overview_button)
        buttons.addStretch()
        layout.addLayout(buttons)

        self._populate_environment_diagnostics()
        self.refresh()

    @staticmethod
    def _safe_backend_url(raw_url: str) -> str:
        try:
            parsed = urllib.parse.urlsplit(raw_url)
            if parsed.scheme not in ("http", "https"):
                return "Invalid backend URL: only HTTP and HTTPS are supported"
            host = parsed.hostname or "invalid-host"
            port = f":{parsed.port}" if parsed.port else ""
            scheme = parsed.scheme or "unknown"
            path = parsed.path.rstrip("/") if parsed.path else ""
            return f"{scheme}://{host}{port}{path}"
        except (ValueError, AttributeError):
            return "Invalid backend URL"

    def _populate_environment_diagnostics(self) -> None:
        raw_url = self.client.base_url
        self.backend_url_label.setText(
            f"Backend URL: {self._safe_backend_url(raw_url)}"
        )

        desktop_key = os.environ.get("VIGIL_DESKTOP_API_KEY")
        api_key = os.environ.get("VIGIL_API_KEY")
        if desktop_key:
            if len(desktop_key) >= 32:
                auth_status = "Configured via VIGIL_DESKTOP_API_KEY (value masked)"
            else:
                auth_status = "Invalid: VIGIL_DESKTOP_API_KEY is shorter than 32 characters"
        elif api_key:
            if len(api_key) >= 32:
                auth_status = "Configured via VIGIL_API_KEY (value masked)"
            else:
                auth_status = "Invalid: VIGIL_API_KEY is shorter than 32 characters"
        else:
            auth_status = "Not configured: set VIGIL_API_KEY or VIGIL_DESKTOP_API_KEY"
        self.auth_label.setText(f"Bearer authentication: {auth_status}")

        lines = [
            "Desktop environment:",
            f"- VIGIL_BACKEND_URL: {'set' if os.environ.get('VIGIL_BACKEND_URL') else 'not set; default is used'}",
            f"- VIGIL_API_KEY: {'set' if api_key is not None else 'not set'}",
            f"- VIGIL_DESKTOP_API_KEY: {'set' if desktop_key is not None else 'not set'}",
            "",
            "Backend-process environment (externally managed; values not read by desktop):",
            "- VIGIL_MONGODB_URI",
            "- VIGIL_MONGODB_DATABASE",
            "- VIGIL_MONGODB_SERVER_SELECTION_TIMEOUT_MS",
            "- VIGIL_MONGODB_CONNECT_TIMEOUT_MS",
            "- VIGIL_ALLOW_LOCAL_TARGETS",
            "- VIGIL_SEMGREP_PATH",
            "- VIGIL_SEMGREP_RULESET",
            "- VIGIL_SEMGREP_TIMEOUT",
            "- VIGIL_PIP_AUDIT_PATH",
            "- VIGIL_PIP_AUDIT_TIMEOUT",
            "- VIGIL_OPENROUTER_API_KEY",
            "- VIGIL_OPENROUTER_MODEL",
            "- VIGIL_OPENROUTER_BASE_URL",
            "- VIGIL_OPENROUTER_TIMEOUT",
            "- VIGIL_LLM_MAX_SNIPPET_CHARS",
            "- VIGIL_LLM_REDACT_HEX",
            "",
            "Change these externally managed values in the backend process environment.",
            "Restart the backend and reopen desktop connection status after changes.",
        ]
        self.external_config.setPlainText("\n".join(lines))

    def refresh(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            return
        self._populate_environment_diagnostics()
        generation = self._refresh_generation + 1
        self._refresh_generation = generation
        self.refresh_button.setEnabled(False)
        self.status_label.setText("Backend status: checking health and readiness...")
        self.app_version_label.setText("Application version: checking")
        self.worker = SettingsWorker(self.client)
        self.worker.finished_status.connect(
            lambda status, health: self._refresh_finished(
                generation,
                status,
                health,
            )
        )
        self.worker.start()

    def _refresh_finished(
        self,
        generation: int,
        status: ConnectionStatus,
        health: Optional[BackendHealthSummary],
    ) -> None:
        if generation != self._refresh_generation:
            return
        self.refresh_button.setEnabled(True)
        if health is not None:
            self.app_version_label.setText(
                f"Application version: {health.version}"
            )
        else:
            self.app_version_label.setText(
                "Application version: unavailable"
            )

        if status.state == ConnectionState.READY:
            self.status_label.setText(
                "Backend status: Ready - health and MongoDB readiness checks passed."
            )
        elif status.state == ConnectionState.AUTH_ERROR:
            self.status_label.setText(
                "Backend status: Authentication failed - the configured bearer key was rejected."
            )
        elif status.state == ConnectionState.CONFIG_ERROR:
            self.status_label.setText(
                "Backend status: Configuration error - desktop API key or backend URL is missing or invalid."
            )
        elif status.state == ConnectionState.UNAVAILABLE:
            self.status_label.setText(
                "Backend status: Unavailable - the backend could not be reached or timed out."
            )
        elif status.state == ConnectionState.REACHABLE_NOT_READY:
            self.status_label.setText(
                "Backend status: Reachable but not ready - check backend and MongoDB readiness."
            )
        else:
            self.status_label.setText(
                "Backend status: Unknown - the readiness result was incomplete."
            )

    def diagnostic_text(self) -> str:
        return "\n".join(
            (
                self.backend_url_label.text(),
                self.auth_label.text(),
                self.app_version_label.text(),
                self.request_timeout_label.text(),
                self.status_label.text(),
            )
        )


class NewAssessmentScreen(QWidget):
    def __init__(
        self,
        client: VigilAPIClient,
        directory_picker: Optional[Callable[..., Optional[str]]] = None,
        on_assessment_created: Optional[
            Callable[[AssessmentSummary, Optional[PlanSummary]], None]
        ] = None,
        on_open_monitor: Optional[
            Callable[[AssessmentSummary, Optional[PlanSummary]], None]
        ] = None,
        on_overview_refresh: Optional[Callable[[], None]] = None,
    ) -> None:
        super().__init__()
        self.client = client
        self.on_assessment_created = on_assessment_created
        self.on_open_monitor = on_open_monitor
        self.on_overview_refresh = on_overview_refresh
        self.directory_picker = (
            directory_picker
            if directory_picker is not None
            else lambda: QFileDialog.getExistingDirectory(
                self,
                "Select Source Directory",
                "",
            )
        )
        self.worker: Optional[CreateAndPlanWorker] = None
        self.pending_assessment: Optional[AssessmentSummary] = None
        self.pending_plan: Optional[PlanSummary] = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(32, 24, 32, 24)
        layout.setSpacing(10)

        heading = QLabel("New Assessment")
        heading.setObjectName("pageTitle")
        layout.addWidget(heading)

        warning = QLabel(
            "Active testing requires explicit operator authorization. "
            "A target URL is never authorization."
        )
        warning.setWordWrap(True)
        warning.setObjectName("warning")
        layout.addWidget(warning)

        layout.addWidget(QLabel("Target URL (optional for source-only assessment)"))
        self.target_url = QLineEdit()
        self.target_url.setPlaceholderText("Optional: https://app.example.test")
        layout.addWidget(self.target_url)

        layout.addWidget(QLabel("Local source directory"))
        source_row = QHBoxLayout()
        self.source_path = QLineEdit()
        self.source_path.setReadOnly(True)
        source_row.addWidget(self.source_path)
        choose = QPushButton("Browse...")
        choose.clicked.connect(self.choose_directory)
        source_row.addWidget(choose)
        layout.addLayout(source_row)

        layout.addWidget(QLabel("Scope"))
        scope = QTextEdit()
        scope.setMaximumHeight(90)
        scope.setReadOnly(True)
        scope.setText(
            "The backend pins the exact authorized target origin and enforces "
            "excluded paths and the assessment plan."
        )
        layout.addWidget(scope)

        self.authorization_confirmed = QCheckBox(
            "I confirm that I own or am explicitly authorized to assess this target."
        )
        layout.addWidget(self.authorization_confirmed)

        self.review_button = QPushButton("Review")
        self.review_button.clicked.connect(self.review_configuration)
        layout.addWidget(self.review_button, alignment=Qt.AlignmentFlag.AlignLeft)

        self.review_panel = QFrame()
        self.review_panel.setObjectName("reviewPanel")
        review_layout = QVBoxLayout(self.review_panel)
        self.review_target = QLabel("")
        self.review_source = QLabel("")
        self.review_authorization = QLabel("")
        for label in (self.review_target, self.review_source, self.review_authorization):
            label.setWordWrap(True)
            review_layout.addWidget(label)
        layout.addWidget(self.review_panel)
        self.review_panel.hide()

        self.create_button = QPushButton("Create Assessment and Generate Plan")
        self.create_button.clicked.connect(self.create_assessment)
        layout.addWidget(self.create_button, alignment=Qt.AlignmentFlag.AlignLeft)
        self.create_button.hide()

        self.edit_button = QPushButton("Edit Configuration")
        self.edit_button.clicked.connect(self.edit_configuration)
        layout.addWidget(self.edit_button, alignment=Qt.AlignmentFlag.AlignLeft)
        self.edit_button.hide()

        self.monitor_button = QPushButton("Open Assessment Monitor")
        self.monitor_button.clicked.connect(self.open_monitor)
        layout.addWidget(self.monitor_button, alignment=Qt.AlignmentFlag.AlignLeft)
        self.monitor_button.hide()

        self.result_label = QLabel("")
        self.result_label.setWordWrap(True)
        layout.addWidget(self.result_label)
        layout.addStretch()

    def choose_directory(self) -> None:
        selected = self.directory_picker()
        if selected:
            self.source_path.setText(selected)

    def validate_configuration(self) -> Optional[str]:
        target_url = self.target_url.text().strip()
        source_path = self.source_path.text().strip()
        if target_url:
            try:
                parsed = urllib.parse.urlsplit(target_url)
            except ValueError:
                return "Enter a valid HTTP or HTTPS target URL."
            if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
                return "Target URL must be an HTTP or HTTPS URL."
            if parsed.username or parsed.password:
                return "Target URLs containing embedded credentials are not allowed."
            if not self.authorization_confirmed.isChecked():
                return "Explicit authorization confirmation is required for active testing."
        if not source_path:
            return "Select a local source directory."
        if not Path(source_path).is_dir():
            return "The selected source directory does not exist."
        return None

    def review_configuration(self) -> None:
        error = self.validate_configuration()
        if error:
            self.result_label.setText(error)
            return
        target_url = self.target_url.text().strip()
        self.review_target.setText(
            f"Target: {target_url or 'No target (source-only assessment)'}"
        )
        self.review_source.setText(f"Source: {self.source_path.text().strip()}")
        if target_url:
            self.review_authorization.setText(
                "Authorization: explicitly confirmed; active testing permission is granted "
                "only by this operator action."
            )
        else:
            self.review_authorization.setText(
                "Authorization: no active target; authorization confirmation is not required."
            )
        self.review_panel.show()
        self.review_button.hide()
        self.create_button.show()
        self.edit_button.show()
        self.result_label.setText(
            "Review the configuration. No assessment is created until backend confirmation."
        )

    def edit_configuration(self) -> None:
        self.review_panel.hide()
        self.review_button.show()
        self.create_button.hide()
        self.edit_button.hide()
        self.monitor_button.hide()
        self.pending_assessment = None
        self.pending_plan = None
        self.result_label.setText("Configuration returned to edit mode.")

    def create_assessment(self) -> None:
        source_path = self.source_path.text().strip()
        target_url = self.target_url.text().strip()
        error = self.validate_configuration()
        if error:
            self.result_label.setText(error)
            return

        if not self.create_button.isEnabled():
            return
        self.create_button.setEnabled(False)
        self.edit_button.setEnabled(False)
        self.result_label.setText(
            "Creating assessment and generating the plan through the backend..."
        )
        self.worker = CreateAndPlanWorker(
            self.client,
            source_path,
            target_url,
            self.authorization_confirmed.isChecked(),
        )
        self.worker.succeeded.connect(self.creation_succeeded)
        self.worker.plan_failed.connect(self.plan_generation_failed)
        self.worker.failed.connect(self.creation_failed)
        self.worker.start()

    def creation_succeeded(
        self,
        assessment: AssessmentSummary,
        plan: PlanSummary,
    ) -> None:
        self.create_button.setEnabled(True)
        self.edit_button.setEnabled(True)
        self.pending_assessment = assessment
        self.pending_plan = plan
        exclusions = ", ".join(plan.excluded_paths) if plan.excluded_paths else "none"
        categories = ", ".join(plan.allowed_categories) if plan.allowed_categories else "none"
        ready = plan.status.lower() == "ready" and plan.authorization_confirmed
        if ready:
            self.result_label.setText(
                f"Assessment created: {assessment.assessment_id}\n"
                f"Status: {assessment.status}\n"
                f"Plan: {plan.plan_id}\n"
                f"Plan status: {plan.status}\n"
                f"Authorization confirmed: {plan.authorization_confirmed}\n"
                f"Allowed origin: {plan.allowed_origin}\n"
                f"Excluded paths: {exclusions}\n"
                f"Allowed categories: {categories}\n"
                f"Crawl depth: {plan.max_crawl_depth}; "
                f"rate: {plan.max_requests_per_second}/s"
            )
            self.monitor_button.show()
        else:
            self.result_label.setText(
                f"Assessment created: {assessment.assessment_id}\n"
                f"Status: {assessment.status}\n"
                f"Plan status: {plan.status}\n"
                f"Authorization confirmed: {plan.authorization_confirmed}\n"
                "Active operations are disabled until a READY, authorized plan exists."
            )
            self.monitor_button.hide()
        if self.on_assessment_created:
            self.on_assessment_created(assessment, plan)
        if self.on_overview_refresh:
            self.on_overview_refresh()

    def open_monitor(self) -> None:
        if self.pending_assessment is None or self.pending_plan is None:
            return
        if (
            self.pending_plan.status.lower() == "ready"
            and self.pending_plan.authorization_confirmed
            and self.on_open_monitor
        ):
            self.on_open_monitor(self.pending_assessment, self.pending_plan)

    def plan_generation_failed(
        self,
        assessment: AssessmentSummary,
        detail: str,
    ) -> None:
        self.create_button.setEnabled(True)
        self.edit_button.setEnabled(True)
        self.pending_assessment = assessment
        self.pending_plan = None
        self.monitor_button.hide()
        self.result_label.setText(
            f"Assessment created: {assessment.assessment_id}\n"
            f"Status: {assessment.status}\n"
            f"Plan generation failed: {detail}\n"
            "The assessment remains persisted, but active operations are disabled."
        )
        if self.on_assessment_created:
            self.on_assessment_created(assessment, None)
        if self.on_overview_refresh:
            self.on_overview_refresh()

    def creation_failed(self, detail: str) -> None:
        self.create_button.setEnabled(True)
        self.edit_button.setEnabled(True)
        self.result_label.setText(f"Assessment was not created: {detail}")


class VigilMainWindow(QMainWindow):
    def __init__(self, client: Optional[VigilAPIClient] = None) -> None:
        super().__init__()
        self.client = client or VigilAPIClient()
        self.connection_worker: Optional[ConnectionWorker] = None
        self.current_assessment_id: Optional[str] = None
        self.current_plan: Optional[PlanSummary] = None
        self.current_finding: Optional[FindingSummary] = None

        self.setWindowTitle("Vigil")
        self.resize(1280, 800)
        self.setMinimumSize(900, 600)

        root = QWidget()
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(12, 16, 12, 16)
        brand = QLabel("Vigil")
        brand.setObjectName("brand")
        sidebar_layout.addWidget(brand)

        self.nav_buttons: dict[str, QPushButton] = {}
        for name in SCREEN_NAMES:
            button = QPushButton(name)
            button.setCheckable(True)
            button.setAutoExclusive(True)
            button.setFocusPolicy(Qt.FocusPolicy.TabFocus)
            button.setMinimumHeight(42)
            button.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
            button.clicked.connect(
                lambda _checked=False, screen_name=name: self.navigate(screen_name)
            )
            sidebar_layout.addWidget(button)
            self.nav_buttons[name] = button
        sidebar_layout.addStretch()
        sidebar.setFixedWidth(220)

        workspace = QWidget()
        workspace_layout = QVBoxLayout(workspace)
        workspace_layout.setContentsMargins(0, 0, 0, 0)

        topbar = QFrame()
        topbar.setObjectName("topbar")
        topbar_layout = QHBoxLayout(topbar)
        topbar_layout.setContentsMargins(24, 10, 24, 10)
        topbar_layout.addStretch()
        self.connection_label = QLabel("Connection: checking")
        topbar_layout.addWidget(self.connection_label)
        refresh = QPushButton("Check connection")
        refresh.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        refresh.clicked.connect(self.check_connection)
        topbar_layout.addWidget(refresh)
        workspace_layout.addWidget(topbar)

        self.pages = QStackedWidget()
        self.overview = OverviewScreen(self.client)
        self.pages.addWidget(self.overview)
        self.new_assessment = NewAssessmentScreen(
            self.client,
            on_assessment_created=self.assessment_created,
            on_open_monitor=self.open_assessment_monitor,
            on_overview_refresh=self.overview.refresh,
        )
        self.pages.addWidget(self.new_assessment)
        self.monitor_screen = AssessmentMonitorScreen(self.client)
        self.monitor_screen.overview_button.clicked.connect(
            lambda: self.navigate("Overview")
        )
        self.monitor_screen.findings_button.clicked.connect(
            lambda: self.navigate("Findings")
        )
        self.monitor_screen.correlations_button.clicked.connect(
            lambda: self.navigate("Correlations")
        )
        self.pages.addWidget(self.monitor_screen)
        self.findings_screen = FindingsScreen(self.client)
        self.findings_screen.on_assessment_selected = self.findings_assessment_selected
        self.findings_screen.on_open_finding = self.open_finding_details
        self.findings_screen.monitor_button.clicked.connect(
            lambda: self.navigate("Assessment Monitor")
        )
        self.findings_screen.overview_button.clicked.connect(
            lambda: self.navigate("Overview")
        )
        self.pages.addWidget(self.findings_screen)
        self.finding_details = FindingDetailsScreen()
        self.finding_details.back_button.clicked.connect(
            lambda: self.navigate("Findings")
        )
        self.finding_details.monitor_button.clicked.connect(
            lambda: self.navigate("Assessment Monitor")
        )
        self.finding_details.overview_button.clicked.connect(
            lambda: self.navigate("Overview")
        )
        self.pages.addWidget(self.finding_details)
        self.correlations_screen = CorrelationsScreen(self.client)
        self.correlations_screen.on_assessment_selected = (
            self.correlations_assessment_selected
        )
        self.correlations_screen.on_open_finding = self.open_finding_details
        self.correlations_screen.findings_button.clicked.connect(
            lambda: self.navigate("Findings")
        )
        self.correlations_screen.monitor_button.clicked.connect(
            lambda: self.navigate("Assessment Monitor")
        )
        self.correlations_screen.overview_button.clicked.connect(
            lambda: self.navigate("Overview")
        )
        self.pages.addWidget(self.correlations_screen)
        self.reports_screen = ReportsScreen(self.client)
        self.monitor_screen.on_execution_completed = (
            self.reports_screen.assessment_execution_completed
        )
        self.reports_screen.monitor_button.clicked.connect(
            lambda: self.navigate("Assessment Monitor")
        )
        self.reports_screen.overview_button.clicked.connect(
            lambda: self.navigate("Overview")
        )
        self.pages.addWidget(self.reports_screen)
        self.settings_screen = SettingsScreen(self.client)
        self.settings_screen.overview_button.clicked.connect(
            lambda: self.navigate("Overview")
        )
        self.pages.addWidget(self.settings_screen)
        workspace_layout.addWidget(self.pages)

        root_layout.addWidget(sidebar)
        root_layout.addWidget(workspace)
        self.setCentralWidget(root)

        self.apply_theme()
        self.navigate("Overview")
        self.check_connection()

    def assessment_created(
        self,
        assessment: AssessmentSummary,
        plan: Optional[PlanSummary],
    ) -> None:
        self.current_assessment_id = assessment.assessment_id
        self.current_plan = plan

    def open_assessment_monitor(
        self,
        assessment: AssessmentSummary,
        plan: Optional[PlanSummary],
    ) -> None:
        self.assessment_created(assessment, plan)
        self.navigate("Assessment Monitor")

    def findings_assessment_selected(self, assessment_id: str) -> None:
        self.current_assessment_id = assessment_id
        if self.current_plan is not None and self.current_plan.assessment_id != assessment_id:
            self.current_plan = None

    def correlations_assessment_selected(self, assessment_id: str) -> None:
        self.current_assessment_id = assessment_id
        if self.current_plan is not None and self.current_plan.assessment_id != assessment_id:
            self.current_plan = None

    def open_finding_details(self, finding: FindingSummary) -> None:
        self.current_finding = finding
        self.navigate("Finding Details")

    def apply_theme(self) -> None:
        self.setStyleSheet(
            """
            QMainWindow, QWidget { background: #f7f9fc; color: #172033; font-family: "Segoe UI"; font-size: 14px; }
            #sidebar { background: #eef3fa; border-right: 1px solid #d8e1ee; }
            #brand { font-size: 24px; font-weight: 700; color: #1d4ed8; padding: 4px 8px 14px 8px; }
            #topbar { background: #ffffff; border-bottom: 1px solid #d8e1ee; }
            #topbar QLabel { color: #475569; }
            #pageTitle { font-size: 28px; font-weight: 700; color: #172033; padding: 0px 0px 4px 0px; }
            #emptyState, #warning { background: #ffffff; border: 1px solid #d8e1ee; border-radius: 7px; padding: 14px 16px; }
            #warning { border-left: 4px solid #d97706; }
            #metric { background: #ffffff; border: 1px solid #d8e1ee; border-radius: 7px; padding: 14px 16px; color: #334155; }
            #reviewPanel { background: #ffffff; border: 1px solid #d8e1ee; border-left: 4px solid #2563eb; border-radius: 7px; padding: 12px 14px; }
            QPushButton { background: #ffffff; border: 1px solid #cbd5e1; border-radius: 6px; min-height: 34px; padding: 7px 14px; color: #1e293b; }
            QPushButton:checked { background: #2563eb; color: #ffffff; border-color: #2563eb; }
            QPushButton:pressed { border: 1px solid #94a3b8; padding-top: 8px; padding-bottom: 6px; }
            QPushButton:disabled { background: #eef2f7; color: #94a3b8; border-color: #dbe3ee; }
            QPushButton:focus, QLineEdit:focus, QTextEdit:focus, QCheckBox:focus, QComboBox:focus { border: 2px solid #2563eb; }
            QLineEdit, QTextEdit, QComboBox { background: #ffffff; border: 1px solid #cbd5e1; border-radius: 6px; padding: 7px 9px; min-height: 28px; }
            QLineEdit:read-only, QTextEdit:read-only { background: #f8fafc; color: #475569; }
            QComboBox { min-width: 120px; }
            QComboBox::drop-down { border: none; width: 24px; }
            QCheckBox { spacing: 8px; }
            QTableWidget { background: #ffffff; alternate-background-color: #f8fafc; border: 1px solid #d8e1ee; border-radius: 6px; gridline-color: #e2e8f0; selection-background-color: #dbeafe; selection-color: #172033; }
            QTableWidget::item { padding: 7px 6px; }
            QHeaderView::section { background: #eef3fa; color: #334155; border: none; border-right: 1px solid #d8e1ee; border-bottom: 1px solid #cbd5e1; padding: 8px 6px; font-weight: 600; }
            QScrollBar:vertical { background: #f1f5f9; width: 10px; margin: 0px; }
            QScrollBar::handle:vertical { background: #cbd5e1; border-radius: 4px; min-height: 24px; }
            QScrollBar:horizontal { background: #f1f5f9; height: 10px; margin: 0px; }
            QScrollBar::handle:horizontal { background: #cbd5e1; border-radius: 4px; min-width: 24px; }
            """
        )
        self._apply_widget_cursors(self)

    def _apply_widget_cursors(self, widget: QWidget) -> None:
        for button in widget.findChildren(QPushButton):
            button.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        for control in widget.findChildren(QCheckBox):
            control.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        for control in widget.findChildren(QComboBox):
            control.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        for control in widget.findChildren(QLineEdit):
            control.setCursor(QCursor(Qt.CursorShape.IBeamCursor))
        for control in widget.findChildren(QTextEdit):
            control.setCursor(QCursor(Qt.CursorShape.IBeamCursor))

    def navigate(self, name: str) -> None:
        if name not in SCREEN_NAMES:
            return
        index = SCREEN_NAMES.index(name)
        self.pages.setCurrentIndex(index)
        for button_name, button in self.nav_buttons.items():
            button.setChecked(button_name == name)
        if name == "Assessment Monitor" and self.current_assessment_id:
            self.monitor_screen.load_assessment(self.current_assessment_id)
        elif name == "Findings":
            if self.current_assessment_id:
                if (
                    self.findings_screen.current_assessment_id
                    != self.current_assessment_id
                    or self.findings_screen.loaded_assessment_id
                    != self.current_assessment_id
                ):
                    self.findings_screen.load_assessment(
                        self.current_assessment_id
                    )
            else:
                self.findings_screen.load_assessments()
        elif name == "Finding Details":
            self.finding_details.display_finding(
                self.current_finding,
                expected_assessment_id=self.current_assessment_id,
            )
        elif name == "Correlations":
            if self.current_assessment_id:
                if (
                    self.correlations_screen.current_assessment_id
                    != self.current_assessment_id
                    or self.correlations_screen.loaded_assessment_id
                    != self.current_assessment_id
                ):
                    self.correlations_screen.load_assessment(
                        self.current_assessment_id
                    )
            else:
                self.correlations_screen.load_assessments()
        elif name == "Reports":
            if self.current_assessment_id:
                if (
                    self.reports_screen.current_assessment_id
                    != self.current_assessment_id
                    or self.reports_screen.loaded_assessment_id
                    != self.current_assessment_id
                ):
                    self.reports_screen.load_assessment(
                        self.current_assessment_id
                    )
                else:
                    self.reports_screen.refresh_history()
            else:
                self.reports_screen.load_assessments()
        elif name == "Settings":
            self.settings_screen._populate_environment_diagnostics()

    def check_connection(self) -> None:
        self.connection_label.setText("Connection: checking")
        self.connection_worker = ConnectionWorker(self.client)
        self.connection_worker.finished_status.connect(self.connection_checked)
        self.connection_worker.start()

    def connection_checked(self, status: ConnectionStatus) -> None:
        labels = {
            ConnectionState.CHECKING: "Connection: checking",
            ConnectionState.READY: "Connection: connected and ready",
            ConnectionState.REACHABLE_NOT_READY: "Connection: backend reachable, not ready",
            ConnectionState.UNAVAILABLE: "Connection: backend unavailable",
            ConnectionState.AUTH_ERROR: "Connection: authentication/configuration error",
            ConnectionState.CONFIG_ERROR: "Connection: configuration error",
        }
        self.connection_label.setText(f"{labels[status.state]} — {status.detail}")
        if hasattr(self.overview, "ready_label"):
            if status.state == ConnectionState.READY:
                self.overview.ready_label.setText("Backend readiness: ready")
            elif status.state == ConnectionState.REACHABLE_NOT_READY:
                self.overview.ready_label.setText(
                    "Backend readiness: reachable but not ready"
                )
            elif status.state in (
                ConnectionState.UNAVAILABLE,
                ConnectionState.AUTH_ERROR,
                ConnectionState.CONFIG_ERROR,
            ):
                self.overview.ready_label.setText(
                    f"Backend readiness: unavailable — {status.detail}"
                )
