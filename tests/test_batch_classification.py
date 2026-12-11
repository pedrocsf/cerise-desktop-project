import os
import sys
import unittest

REPOSITORY_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPOSITORY_ROOT not in sys.path:
    sys.path.insert(0, REPOSITORY_ROOT)

from batch_classification import (
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    ClassificationContext,
    LOST_EVENTS_DEGRADED_THRESHOLD,
    SEVERITY_LABELS,
    VERDICT_SAFE,
    VERDICT_SUSPICIOUS,
    VERDICT_THREAT,
    VERDICT_UNKNOWN,
    classify_batch_response,
    format_severity_display,
    parse_raw_classification,
    severity_label_for,
)


class ParseRawClassificationTests(unittest.TestCase):
    def test_parses_standard_and_markdown_fields(self):
        standard = parse_raw_classification(
            "VERDICT: THREAT\nSEVERITY: 5\nCONFIDENCE: HIGH\nANALYSIS: ransomware"
        )
        self.assertEqual(standard.verdict, VERDICT_THREAT)
        self.assertEqual(standard.severity, 5)
        self.assertEqual(standard.confidence, CONFIDENCE_HIGH)

        markdown = parse_raw_classification(
            "**VERDICT:** SUSPICIOUS\n**SEVERITY:** 3/5\n**CONFIDENCE:** MEDIUM\nANALYSIS: check"
        )
        self.assertEqual(markdown.verdict, VERDICT_SUSPICIOUS)
        self.assertEqual(markdown.severity, 3)
        self.assertEqual(markdown.confidence, CONFIDENCE_MEDIUM)

        unknown = parse_raw_classification(
            "VERDICT: UNKNOWN\nSEVERITY: N/A\nCONFIDENCE: LOW\nANALYSIS: sensors dead"
        )
        self.assertEqual(unknown.verdict, VERDICT_UNKNOWN)
        self.assertIsNone(unknown.severity)
        self.assertEqual(unknown.confidence, CONFIDENCE_LOW)

    def test_handles_empty_or_unstructured_response(self):
        empty = parse_raw_classification("")
        self.assertEqual(empty.verdict, VERDICT_UNKNOWN)
        self.assertIsNone(empty.severity)
        self.assertIsNone(empty.confidence)

        unstructured = parse_raw_classification("No structured markers here.")
        self.assertEqual(unstructured.verdict, VERDICT_UNKNOWN)
        self.assertIsNone(unstructured.severity)
        self.assertIsNone(unstructured.confidence)


class SeverityLabelTests(unittest.TestCase):
    def test_ocsf_sigma_labels_and_formatting(self):
        self.assertEqual(SEVERITY_LABELS[1], "Informational")
        self.assertEqual(SEVERITY_LABELS[2], "Low")
        self.assertEqual(SEVERITY_LABELS[3], "Medium")
        self.assertEqual(SEVERITY_LABELS[4], "High")
        self.assertEqual(SEVERITY_LABELS[5], "Critical")
        self.assertEqual(severity_label_for(None), "Unknown")
        self.assertEqual(format_severity_display(4), "4 / 5 (High)")
        self.assertEqual(format_severity_display(None), "N/A")


class VerdictSeverityInvariantTests(unittest.TestCase):
    def test_clamps_safe_severity_above_upper_bound(self):
        result = classify_batch_response("VERDICT: SAFE\nSEVERITY: 4\nCONFIDENCE: HIGH\nANALYSIS: benign")
        self.assertEqual(result.verdict, VERDICT_SAFE)
        self.assertEqual(result.severity, 2)
        self.assertEqual(result.severity_label, "Low")
        self.assertEqual(result.raw_severity, 4)
        self.assertEqual(len(result.adjustments), 1)

    def test_clamps_suspicious_severity_outside_bounds(self):
        low = classify_batch_response(
            "VERDICT: SUSPICIOUS\nSEVERITY: 1\nCONFIDENCE: MEDIUM\nANALYSIS: odd",
            ClassificationContext(rag={"confidence": "MEDIUM"}),
        )
        self.assertEqual(low.severity, 2)
        self.assertEqual(low.severity_label, "Low")
        self.assertTrue(low.adjustments)

        high = classify_batch_response(
            "VERDICT: SUSPICIOUS\nSEVERITY: 5\nCONFIDENCE: MEDIUM\nANALYSIS: odd",
            ClassificationContext(rag={"confidence": "MEDIUM"}),
        )
        self.assertEqual(high.severity, 3)
        self.assertEqual(high.severity_label, "Medium")
        self.assertTrue(high.adjustments)

    def test_raises_threat_severity_below_lower_bound(self):
        result = classify_batch_response(
            "VERDICT: THREAT\nSEVERITY: 2\nCONFIDENCE: HIGH\nANALYSIS: confirmed malware",
            ClassificationContext(rag={"confidence": "HIGH"}),
        )
        self.assertEqual(result.verdict, VERDICT_THREAT)
        self.assertEqual(result.severity, 4)
        self.assertEqual(result.severity_label, "High")
        self.assertEqual(result.raw_severity, 2)
        self.assertTrue(result.adjustments)

    def test_assigns_default_severity_when_missing(self):
        result = classify_batch_response(
            "VERDICT: THREAT\nCONFIDENCE: HIGH\nANALYSIS: missing severity",
            ClassificationContext(rag={"confidence": "HIGH"}),
        )
        self.assertEqual(result.severity, 4)
        self.assertEqual(result.severity_label, "High")
        self.assertTrue(result.adjustments)

    def test_clears_severity_when_verdict_is_unknown(self):
        result = classify_batch_response("VERDICT: UNKNOWN\nSEVERITY: 3\nCONFIDENCE: HIGH\nANALYSIS: blind")
        self.assertEqual(result.verdict, VERDICT_UNKNOWN)
        self.assertIsNone(result.severity)
        self.assertEqual(result.severity_label, "Unknown")
        self.assertEqual(result.confidence, CONFIDENCE_LOW)
        self.assertEqual(len(result.adjustments), 2)


class DegradedTelemetryAndConfidenceTests(unittest.TestCase):
    def test_safe_turns_into_unknown_when_sensors_are_silent(self):
        ctx = ClassificationContext(
            digest_stats={"silent_sensors": ["log_tampering"], "lost_events": 0, "sensor_health": {}},
        )
        result = classify_batch_response("VERDICT: SAFE\nSEVERITY: 1\nCONFIDENCE: HIGH\nANALYSIS: quiet", ctx)
        self.assertEqual(result.verdict, VERDICT_UNKNOWN)
        self.assertIsNone(result.severity)
        self.assertEqual(result.confidence, CONFIDENCE_LOW)
        self.assertEqual(result.raw_verdict, VERDICT_SAFE)
        self.assertTrue(any("SAFE to UNKNOWN" in msg for msg in result.adjustments))

    def test_safe_turns_into_unknown_when_sensor_is_dead(self):
        ctx = ClassificationContext(
            digest_stats={
                "silent_sensors": [],
                "lost_events": 0,
                "sensor_health": {"persistence_activity": {"dead": True}},
            },
        )
        result = classify_batch_response("VERDICT: SAFE\nSEVERITY: 1\nCONFIDENCE: HIGH\nANALYSIS: quiet", ctx)
        self.assertEqual(result.verdict, VERDICT_UNKNOWN)
        self.assertIsNone(result.severity)
        self.assertEqual(result.confidence, CONFIDENCE_LOW)

    def test_safe_turns_into_unknown_when_lost_events_hit_threshold(self):
        ctx = ClassificationContext(
            digest_stats={"silent_sensors": [], "lost_events": LOST_EVENTS_DEGRADED_THRESHOLD, "sensor_health": {}},
        )
        result = classify_batch_response("VERDICT: SAFE\nSEVERITY: 1\nCONFIDENCE: HIGH\nANALYSIS: quiet", ctx)
        self.assertEqual(result.verdict, VERDICT_UNKNOWN)
        self.assertIsNone(result.severity)
        self.assertEqual(result.confidence, CONFIDENCE_LOW)

    def test_external_safe_is_not_overridden_by_sensor_rules(self):
        ctx = ClassificationContext(
            digest_stats={"silent_sensors": ["log_tampering"], "lost_events": 500},
            external=True,
        )
        result = classify_batch_response("VERDICT: SAFE\nSEVERITY: 1\nCONFIDENCE: HIGH\nANALYSIS: backup", ctx)
        self.assertEqual(result.verdict, VERDICT_SAFE)
        self.assertEqual(result.severity, 1)
        self.assertEqual(result.confidence, CONFIDENCE_HIGH)

    def test_threat_is_preserved_under_degraded_telemetry_with_confidence_cap_on_silent_sensors(self):
        ctx = ClassificationContext(
            digest_stats={"silent_sensors": ["log_tampering"], "lost_events": 0, "sensor_health": {}},
            rag={"confidence": "HIGH"},
        )
        result = classify_batch_response("VERDICT: THREAT\nSEVERITY: 5\nCONFIDENCE: HIGH\nANALYSIS: tamper", ctx)
        self.assertEqual(result.verdict, VERDICT_THREAT)
        self.assertEqual(result.severity, 5)
        self.assertEqual(result.confidence, CONFIDENCE_MEDIUM)
        self.assertTrue(any("Capped confidence" in msg for msg in result.adjustments))

    def test_suspicious_confidence_capped_to_low_under_weak_rag_without_search(self):
        ctx = ClassificationContext(
            rag={"confidence": "LOW", "hyde_degraded": False},
            search={"performed": False},
        )
        result = classify_batch_response("VERDICT: SUSPICIOUS\nSEVERITY: 2\nCONFIDENCE: HIGH\nANALYSIS: maybe", ctx)
        self.assertEqual(result.verdict, VERDICT_SUSPICIOUS)
        self.assertEqual(result.severity, 2)
        self.assertEqual(result.confidence, CONFIDENCE_LOW)
        self.assertTrue(result.adjustments)

    def test_suspicious_confidence_capped_to_low_when_telemetry_degraded(self):
        ctx = ClassificationContext(
            digest_stats={"silent_sensors": ["suspicious_exec"], "lost_events": 0},
            rag={"confidence": "HIGH"},
        )
        result = classify_batch_response("VERDICT: SUSPICIOUS\nSEVERITY: 3\nCONFIDENCE: HIGH\nANALYSIS: anomaly", ctx)
        self.assertEqual(result.verdict, VERDICT_SUSPICIOUS)
        self.assertEqual(result.severity, 3)
        self.assertEqual(result.confidence, CONFIDENCE_LOW)

    def test_to_dict_includes_ocsf_ids(self):
        result = classify_batch_response(
            "VERDICT: THREAT\nSEVERITY: 5\nCONFIDENCE: HIGH\nANALYSIS: critical",
            ClassificationContext(rag={"confidence": "HIGH"}),
        )
        payload = result.to_dict()
        self.assertEqual(payload["verdict"], VERDICT_THREAT)
        self.assertEqual(payload["severity"], 5)
        self.assertEqual(payload["severity_label"], "Critical")
        self.assertEqual(payload["ocsf_severity_id"], 5)
        self.assertEqual(payload["confidence"], CONFIDENCE_HIGH)
        self.assertEqual(payload["ocsf_confidence_id"], 3)
        self.assertEqual(payload["adjustments"], [])


if __name__ == "__main__":
    unittest.main()
