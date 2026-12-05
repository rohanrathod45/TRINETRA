import unittest
from fastapi.testclient import TestClient

from app.main import app


class TestTrinetraAiService(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.client = TestClient(app)

    def test_health_endpoint(self) -> None:
        res = self.client.get("/health")
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertTrue(body["success"])
        self.assertTrue(body["anomaly_model_loaded"])
        self.assertTrue(body["classifier_model_loaded"])

    def test_nlp_extract(self) -> None:
        res = self.client.post(
            "/ai/nlp/extract",
            json={
                "text": "Microsoft patched CVE-2024-3094 targeted by APT29 using 198.51.100.77.",
                "source": "unit-test",
                "known_actors": ["APT29"],
            },
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        ioc_vals = [item["normalized_value"].upper() for item in data["iocs"]]
        actor_names = [item["name"].upper() for item in data["threat_actors"]]
        self.assertIn("CVE-2024-3094", ioc_vals)
        self.assertIn("APT29", actor_names)

    def test_anomaly_and_classifier_endpoints(self) -> None:
        flows = [
            {
                "src_ip": "10.0.1.15",
                "dst_ip": "198.51.100.10",
                "dst_port": 443,
                "protocol": "HTTPS",
                "connection_count": 6,
                "bytes_sent": 1850,
                "bytes_received": 14200,
                "unique_destinations": 1,
                "failed_connections": 0,
                "connection_duration": 1.25,
                "request_frequency": 3.4,
            },
            {
                "src_ip": "203.0.113.88",
                "dst_ip": "10.0.1.10",
                "dst_port": 22,
                "protocol": "TCP",
                "connection_count": 240,
                "bytes_sent": 4200,
                "bytes_received": 180,
                "unique_destinations": 85,
                "failed_connections": 195,
                "connection_duration": 0.35,
                "request_frequency": 120.5,
            },
        ]

        anom_res = self.client.post("/ai/anomaly/detect", json={"flows": flows})
        self.assertEqual(anom_res.status_code, 200)
        anom_data = anom_res.json()
        self.assertFalse(anom_data["results"][0]["is_anomaly"])
        self.assertTrue(anom_data["results"][1]["is_anomaly"])

        clf_res = self.client.post("/ai/classify/predict", json={"flows": flows})
        self.assertEqual(clf_res.status_code, 200)
        clf_data = clf_res.json()
        self.assertEqual(clf_data["results"][0]["predicted_label"], "Benign")
        self.assertEqual(clf_data["results"][1]["predicted_label"], "Scanning")


if __name__ == "__main__":
    unittest.main()
