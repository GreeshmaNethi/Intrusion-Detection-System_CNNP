import io
import os
import sys
import pytest

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BACKEND_DIR)
os.chdir(BACKEND_DIR)

from fastapi.testclient import TestClient
from app.main import app
from app.services.dataset_service import suggest_attack_category
from app.services.severity_service import generate_cisco_ios_acl


def test_standard_threat_category_mapping():
    assert suggest_attack_category("BENIGN") == "Normal Traffic"
    assert suggest_attack_category("DDoS") == "DDoS"
    assert suggest_attack_category("DoS Hulk") == "DoS"
    assert suggest_attack_category("PortScan") == "Port Scanning"
    assert suggest_attack_category("SSH-Patator") == "Brute Force"
    assert suggest_attack_category("Bot") == "Botnet"
    assert suggest_attack_category("Infiltration") == "Infiltration"
    assert suggest_attack_category("Web Attack - Sql Injection") == "Web Attacks"
    assert suggest_attack_category("ZeroDayCustom") == "Other malicious traffic"


def test_cisco_ios_acl_generator_uses_actual_ips_and_requires_interface_confirmation():
    acl_unconfirmed = generate_cisco_ios_acl(
        acl_number=101,
        src_ip="192.168.1.12",
        dst_ip="10.0.30.10",
        protocol="tcp",
        scope="src_to_any",
        add_log=False,
    )
    assert "access-list 101 deny ip host 192.168.1.12 any" in acl_unconfirmed["acl_rules"]
    assert "access-list 101 permit ip any any" in acl_unconfirmed["acl_rules"]
    assert acl_unconfirmed["interface_confirmed"] is False
    assert "SELECT_INTERFACE" in acl_unconfirmed["full_config_text"]
    assert len(acl_unconfirmed["testing_guide"]) >= 4

    acl_confirmed = generate_cisco_ios_acl(
        acl_number=110,
        src_ip="203.0.113.77",
        dst_ip="10.0.30.20",
        protocol="tcp",
        dst_port=22,
        scope="src_to_dst_port",
        router_interface="GigabitEthernet0/0",
        acl_direction="in",
        add_log=True,
    )
    assert acl_confirmed["interface_confirmed"] is True
    assert "access-list 110 deny tcp host 203.0.113.77 host 10.0.30.20 eq 22 log" in acl_confirmed["acl_rules"]
    assert "interface GigabitEthernet0/0" in acl_confirmed["full_config_text"]
    assert "ip access-group 110 in" in acl_confirmed["full_config_text"]

    with pytest.raises(ValueError):
        generate_cisco_ios_acl(src_ip="not-an-ip")


def test_prompt3_alerts_analytics_mitigation_and_dashboard_e2e():
    with TestClient(app) as client:
        r = client.post(
            "/api/auth/login",
            json={"email": "analyst@netsentinel.ai", "password": "NetSentinel@2026"},
        )
        assert r.status_code == 200, r.text
        headers = {"Authorization": "Bearer " + r.json()["access_token"]}

        # 1. Configurable severity rules read & update
        r = client.get("/api/alerts/severity-rules", headers=headers)
        assert r.status_code == 200 and "category_severity" in r.json()
        r = client.put(
            "/api/alerts/severity-rules",
            headers=headers,
            json={"escalation_confidence_threshold": 0.88},
        )
        assert r.status_code == 200 and r.json()["saved"] is True

        # 2. Live prediction auto-generates an alert with unique alert_code
        r = client.post(
            "/api/detection/analyze",
            headers=headers,
            json={
                "src_ip": "198.51.100.88",
                "dst_ip": "10.0.30.10",
                "src_port": 54321,
                "dst_port": 80,
                "protocol": "TCP",
                "packet_count": 11000,
                "byte_count": 880000,
                "duration_sec": 1.1,
                "flag_syn_count": 4100,
                "switch_id": "OF-SW-DMZ-03",
                "auto_mitigate": False,
            },
        )
        assert r.status_code == 200, r.text
        det = r.json()
        assert det["is_malicious"] is True
        assert det["alert_id"] is not None
        assert det["alert_code"].startswith("NS-ALT-")
        alert_id = det["alert_id"]

        # 3. Search, inspect, add investigation notes & export alerts CSV
        r = client.get("/api/alerts", headers=headers, params={"search": "198.51.100.88"})
        assert r.status_code == 200 and len(r.json()["alerts"]) >= 1
        r = client.patch(
            f"/api/alerts/{alert_id}",
            headers=headers,
            json={"status": "investigating", "investigation_notes": "Confirmed SYN spike in lab capture."},
        )
        assert r.status_code == 200
        assert r.json()["status"] == "investigating"
        assert "Confirmed SYN spike" in r.json()["investigation_notes"]

        r_csv = client.get("/api/alerts/export/csv", headers=headers)
        assert r_csv.status_code == 200 and "198.51.100.88" in r_csv.text

        # 4. Threat Intelligence analytics with filters
        r = client.get(
            "/api/intelligence/analytics",
            headers=headers,
            params={"src_ip": "198.51.100.88"},
        )
        assert r.status_code == 200
        analytics = r.json()
        assert analytics["total_events"] >= 1
        assert len(analytics["source_ip_stats"]) >= 1
        assert len(analytics["severity_distribution"]) == 4

        # 5. Generate Cisco IOS ACL from the real alert IP, record manual outcome, and download .txt
        r = client.post(
            "/api/mitigation/acl/generate",
            headers=headers,
            json={
                "alert_id": alert_id,
                "src_ip": "198.51.100.88",
                "acl_number": 105,
                "scope": "src_to_any",
                "router_interface": "GigabitEthernet0/1",
                "acl_direction": "in",
                "save_to_history": True,
            },
        )
        assert r.status_code == 201, r.text
        acl_res = r.json()
        assert "198.51.100.88" in acl_res["full_config_text"]
        action_id = acl_res["history_record"]["id"]

        r = client.patch(
            f"/api/mitigation/acl/{action_id}/status",
            headers=headers,
            json={
                "status": "verified",
                "outcome_notes": "Tested in Cisco Packet Tracer: ping blocked after ACL 105 inbound on G0/1.",
            },
        )
        assert r.status_code == 200 and r.json()["status"] == "verified"

        r_dl = client.get(f"/api/mitigation/acl/{action_id}/download", headers=headers)
        assert r_dl.status_code == 200 and "access-list 105 deny" in r_dl.text

        # 6. Dashboard summary reflects new predictions, alerts, and ACL actions
        r = client.get("/api/dashboard/summary", headers=headers)
        assert r.status_code == 200
        kpis = r.json()["kpis"]
        assert kpis["predictions_count"] >= 1
        assert kpis["acl_actions_count"] >= 1
