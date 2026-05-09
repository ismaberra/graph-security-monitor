"""
test_reporter.py — Tests pour la génération de rapports.
"""

import json
import unittest
import tempfile
from pathlib import Path

from correlator import EnrichedAlert
from reporter import generate_report, _compute_stats


def make_enriched_alert(
    alert_id: str = "a1",
    title: str = "Test Alert",
    severity: str = "high",
    risk_score: int = 40,
    risk_level: str = "HIGH",
    user_name: str = "Jean Martin",
    suspicious_countries: list = None,
) -> EnrichedAlert:
    return EnrichedAlert(
        alert_id=alert_id,
        title=title,
        severity=severity,
        category="TestCategory",
        created_at="2024-01-15T10:00:00Z",
        description="Test description",
        risk_score=risk_score,
        risk_level=risk_level,
        user_display_name=user_name,
        user_principal_name=f"{user_name.lower().replace(' ', '.')}@test.ch" if user_name else None,
        user_department="IT",
        account_enabled=True,
        total_signins=5,
        recent_failed_signins=2,
        suspicious_countries=suspicious_countries or [],
        signin_ips=["1.2.3.4", "5.6.7.8"],
        enrichment_complete=True,
    )


class TestGenerateReport(unittest.TestCase):

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()
        self.tmp_path = Path(self.tmp_dir)

    def test_creates_output_directory(self):
        """Le dossier de sortie est créé s'il n'existe pas."""
        out_dir = self.tmp_path / "new_output_dir"
        generate_report([], output_dir=out_dir)
        self.assertTrue(out_dir.exists())

    def test_creates_markdown_report_file(self):
        """Un fichier .md est bien créé dans output_dir."""
        result = generate_report([make_enriched_alert()], output_dir=self.tmp_path)
        report_path = Path(result["report_path"])
        self.assertTrue(report_path.exists())
        self.assertEqual(report_path.suffix, ".md")

    def test_creates_jsonl_events_file(self):
        """Un fichier events.jsonl est bien créé."""
        result = generate_report([make_enriched_alert()], output_dir=self.tmp_path)
        events_path = Path(result["events_path"])
        self.assertTrue(events_path.exists())

    def test_markdown_contains_alert_title(self):
        """Le titre de l'alerte apparaît dans le rapport Markdown."""
        alert = make_enriched_alert(title="Suspicious Brute Force Attack")
        result = generate_report([alert], output_dir=self.tmp_path)
        content = Path(result["report_path"]).read_text(encoding="utf-8")
        self.assertIn("Suspicious Brute Force Attack", content)

    def test_markdown_contains_user_name(self):
        """Le nom de l'utilisateur apparaît dans le rapport."""
        alert = make_enriched_alert(user_name="Alice Dupont")
        result = generate_report([alert], output_dir=self.tmp_path)
        content = Path(result["report_path"]).read_text(encoding="utf-8")
        self.assertIn("Alice Dupont", content)

    def test_markdown_shows_risk_level(self):
        """Le niveau de risque (CRITICAL, HIGH...) est présent dans le rapport."""
        alert = make_enriched_alert(risk_level="CRITICAL", risk_score=80)
        result = generate_report([alert], output_dir=self.tmp_path)
        content = Path(result["report_path"]).read_text(encoding="utf-8")
        self.assertIn("CRITICAL", content)

    def test_markdown_shows_suspicious_countries(self):
        """Les pays suspects apparaissent dans le rapport."""
        alert = make_enriched_alert(suspicious_countries=["RU", "KP"])
        result = generate_report([alert], output_dir=self.tmp_path)
        content = Path(result["report_path"]).read_text(encoding="utf-8")
        self.assertIn("RU", content)

    def test_jsonl_valid_json_per_line(self):
        """Chaque ligne du fichier JSONL est un JSON valide."""
        alerts = [make_enriched_alert(alert_id=f"a{i}") for i in range(3)]
        result = generate_report(alerts, output_dir=self.tmp_path)
        events_path = Path(result["events_path"])
        for line in events_path.read_text(encoding="utf-8").strip().split("\n"):
            if line:
                obj = json.loads(line)
                self.assertIn("alert_id", obj)
                self.assertIn("risk_score", obj)

    def test_jsonl_appends_on_second_call(self):
        """Les événements s'accumulent (append) si le script tourne plusieurs fois."""
        alert = make_enriched_alert()
        generate_report([alert], output_dir=self.tmp_path)
        generate_report([alert], output_dir=self.tmp_path)
        events_path = self.tmp_path / "events.jsonl"
        lines = [l for l in events_path.read_text().strip().split("\n") if l]
        self.assertEqual(len(lines), 2)

    def test_jsonl_event_structure(self):
        """Chaque événement JSONL contient les champs attendus par un SIEM."""
        alert = make_enriched_alert()
        result = generate_report([alert], output_dir=self.tmp_path)
        events_path = Path(result["events_path"])
        event = json.loads(events_path.read_text().strip())
        for field in ["timestamp", "source", "alert_id", "risk_score", "risk_level", "user", "behavior"]:
            self.assertIn(field, event, f"Champ manquant dans l'événement JSONL: {field}")

    def test_empty_alerts_list_generates_valid_report(self):
        """Un rapport vide (aucune alerte) est quand même généré sans erreur."""
        result = generate_report([], output_dir=self.tmp_path)
        self.assertEqual(result["stats"]["total"], 0)
        self.assertTrue(Path(result["report_path"]).exists())

    def test_returns_correct_stats(self):
        """La fonction retourne des statistiques correctes."""
        alerts = [
            make_enriched_alert(risk_level="CRITICAL", risk_score=70),
            make_enriched_alert(risk_level="HIGH", risk_score=45),
            make_enriched_alert(risk_level="LOW", risk_score=10),
        ]
        result = generate_report(alerts, output_dir=self.tmp_path)
        stats = result["stats"]
        self.assertEqual(stats["total"], 3)
        self.assertEqual(stats["critical"], 1)
        self.assertEqual(stats["high"], 1)
        self.assertEqual(stats["low"], 1)


class TestComputeStats(unittest.TestCase):

    def test_counts_by_level(self):
        alerts = [
            make_enriched_alert(risk_level="CRITICAL"),
            make_enriched_alert(risk_level="CRITICAL"),
            make_enriched_alert(risk_level="HIGH"),
            make_enriched_alert(risk_level="MEDIUM"),
            make_enriched_alert(risk_level="LOW"),
        ]
        stats = _compute_stats(alerts)
        self.assertEqual(stats["total"], 5)
        self.assertEqual(stats["critical"], 2)
        self.assertEqual(stats["high"], 1)
        self.assertEqual(stats["medium"], 1)
        self.assertEqual(stats["low"], 1)

    def test_with_user_context_count(self):
        alerts = [
            make_enriched_alert(user_name="Jean Martin"),
            make_enriched_alert(user_name=None),
        ]
        stats = _compute_stats(alerts)
        self.assertEqual(stats["with_user_context"], 1)

    def test_empty_list(self):
        stats = _compute_stats([])
        self.assertEqual(stats["total"], 0)
        self.assertEqual(stats["critical"], 0)


if __name__ == "__main__":
    unittest.main()
