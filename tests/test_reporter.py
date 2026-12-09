import io
import unittest
from pathlib import Path
from unittest.mock import patch

from rich.console import Console

from repo_auditor.models import AuditReport, Finding, Severity
from repo_auditor.reporter import render_report


class LiteralReportTextTests(unittest.TestCase):
    def render(self, report):
        stream = io.StringIO()
        console = Console(file=stream, width=200, color_system=None)
        with patch("repo_auditor.reporter.console", console):
            render_report(report)
        return stream.getvalue()

    def test_bracketed_directory_in_clean_report(self):
        report = AuditReport(Path("example[docs]"))
        self.assertIn("example[docs]", self.render(report))

    def test_bracketed_text_in_findings(self):
        finding = Finding(
            category="config[dev]",
            severity=Severity.INFO,
            title="Settings in [project]",
            description="Review [build-system]",
            snippet='requires = ["example[docs]"]',
            file_path=Path("settings[old].toml"),
            line_number=7,
        )
        output = self.render(AuditReport(Path("example"), [finding]))
        for value in (
            finding.category,
            finding.title,
            finding.description,
            finding.snippet,
            "settings[old].toml:7",
        ):
            with self.subTest(value=value):
                self.assertIn(value, output)
