import io
import os
import sys
import uuid
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BACKEND_DIR)
os.chdir(BACKEND_DIR)

from fastapi.testclient import TestClient
from app.main import app


def test_alembic_upgrade_creates_all_tables(tmp_path):
    db_file = tmp_path / "alembic_test.db"
    cfg = Config(os.path.join(BACKEND_DIR, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(BACKEND_DIR, "alembic"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file}")

    command.upgrade(cfg, "head")

    eng = create_engine(f"sqlite:///{db_file}")
    tables = set(inspect(eng).get_table_names())
    expected = {
        "users",
        "network_topologies",
        "network_devices",
        "network_links",
        "traffic_records",
        "datasets",
        "ml_model_runs",
        "security_alerts",
        "mitigation_actions",
        "mitigation_rules",
        "threat_intel_indicators",
        "prediction_batches",
        "prediction_records",
        "generated_reports",
        "system_settings",
        "alembic_version",
    }
    assert expected.issubset(tables)


def test_auth_profile_scoping_topologies_reports_pdf_and_security_headers():
    with TestClient(app) as client:
        # 1. Health check & security headers
        r = client.get("/api/health")
        assert r.status_code == 200
        assert r.json()["database_connected"] is True
        assert r.headers.get("x-content-type-options") == "nosniff"
        assert r.headers.get("x-frame-options") == "DENY"

        # 2. Register User A and User B
        email_a = f"usera_{uuid.uuid4().hex[:6]}@netsentinel.ai"
        email_b = f"userb_{uuid.uuid4().hex[:6]}@netsentinel.ai"
        ra = client.post(
            "/api/auth/register",
            json={"full_name": "User Alpha", "email": email_a, "password": "Password123!", "organization": "Lab A"},
        )
        assert ra.status_code == 201, ra.text
        headers_a = {"Authorization": "Bearer " + ra.json()["access_token"]}

        rb = client.post(
            "/api/auth/register",
            json={"full_name": "User Beta", "email": email_b, "password": "Password123!", "organization": "Lab B"},
        )
        assert rb.status_code == 201, rb.text
        headers_b = {"Authorization": "Bearer " + rb.json()["access_token"]}

        # 3. Profile update & password change for User A
        rp = client.put(
            "/api/auth/profile",
            headers=headers_a,
            json={"full_name": "User Alpha Updated", "organization": "Lab A Pro"},
        )
        assert rp.status_code == 200 and rp.json()["full_name"] == "User Alpha Updated"

        rpwd = client.put(
            "/api/auth/password",
            headers=headers_a,
            json={"current_password": "Password123!", "new_password": "Password456!"},
        )
        assert rpwd.status_code == 200

        # 4. User A uploads a private dataset -> User B is blocked (403)
        csv_bytes = (
            b"Source IP,Destination IP,Source Port,Destination Port,Protocol,Flow Duration,"
            b"Total Fwd Packets,Total Length of Fwd Packets,SYN Flag Count,Label\n"
            b"10.0.0.1,10.0.0.2,1234,80,TCP,1000,10,500,1,BENIGN\n"
        )
        rds = client.post(
            "/api/datasets/upload",
            headers=headers_a,
            files={"file": ("alpha_private.csv", io.BytesIO(csv_bytes), "text/csv")},
        )
        assert rds.status_code == 201, rds.text
        ds_id = rds.json()["dataset"]["id"]
        assert client.get(f"/api/datasets/{ds_id}", headers=headers_b).status_code == 403
        assert client.delete(f"/api/datasets/{ds_id}", headers=headers_b).status_code == 403

        # 5. User A predicts a malicious flow -> auto-creates private alert & prediction -> User B blocked (403)
        rdet = client.post(
            "/api/detection/analyze",
            headers=headers_a,
            json={
                "src_ip": "198.51.100.200",
                "dst_ip": "10.0.30.10",
                "src_port": 50000,
                "dst_port": 80,
                "protocol": "TCP",
                "packet_count": 10000,
                "byte_count": 780000,
                "duration_sec": 1.1,
                "flag_syn_count": 3500,
                "switch_id": "OF-SW-DMZ-03",
                "auto_mitigate": False,
            },
        )
        assert rdet.status_code == 200, rdet.text
        pred_id = rdet.json()["prediction_id"]
        alert_id = rdet.json()["alert_id"]
        assert alert_id is not None

        assert client.patch(
            f"/api/detection/history/{pred_id}/verify",
            headers=headers_b,
            json={"verification_status": "verified_attack"},
        ).status_code == 403
        assert client.get(f"/api/alerts/{alert_id}", headers=headers_b).status_code == 403

        # 6. User A creates Cisco ACL from private alert -> User B blocked (403)
        racl = client.post(
            "/api/mitigation/acl/generate",
            headers=headers_a,
            json={"alert_id": alert_id, "src_ip": "198.51.100.200", "acl_number": 109, "save_to_history": True},
        )
        assert racl.status_code == 201, racl.text
        action_id = racl.json()["history_record"]["id"]
        assert client.get(f"/api/mitigation/acl/{action_id}/download", headers=headers_b).status_code == 403

        # 7. User A creates and saves a Topology + searches/filters
        rt = client.post(
            "/api/topology/topologies",
            headers=headers_a,
            json={"name": "Alpha Private Topology", "description": "Packet Tracer Lab", "clone_from_topology_id": 1},
        )
        assert rt.status_code == 201, rt.text
        topo_id = rt.json()["id"]

        r_filt = client.get(
            "/api/topology",
            headers=headers_a,
            params={"topology_id": topo_id, "device_type": "router", "search": "Edge"},
        )
        assert r_filt.status_code == 200
        assert all(d["device_type"] == "router" for d in r_filt.json()["devices"])
        assert client.get("/api/topology", headers=headers_b, params={"topology_id": topo_id}).status_code == 403

        # 8. User A generates a filtered report & downloads real PDF
        rr = client.post(
            "/api/reports/generate",
            headers=headers_a,
            json={"title": "Alpha Security Audit", "report_type": "executive_summary", "attack_category": "DDoS"},
        )
        assert rr.status_code == 201, rr.text
        rep_id = rr.json()["id"]

        r_pdf = client.get(f"/api/reports/{rep_id}/pdf", headers=headers_a)
        assert r_pdf.status_code == 200
        assert r_pdf.headers["content-type"] == "application/pdf"
        assert r_pdf.content.startswith(b"%PDF-")
        assert client.get(f"/api/reports/{rep_id}/pdf", headers=headers_b).status_code == 403

        # 9. Settings model_config & dataset_config
        rs = client.put(
            "/api/settings/model_config",
            headers=headers_a,
            json={"values": {"default_algorithm": "random_forest", "default_test_split": 0.2}},
        )
        assert rs.status_code == 200 and rs.json()["saved"] is True

        # Clean up User A's created resources
        assert client.delete(f"/api/datasets/{ds_id}", headers=headers_a).status_code == 200
        assert client.delete(f"/api/mitigation/acl/{action_id}", headers=headers_a).status_code == 200
        assert client.delete(f"/api/topology/topologies/{topo_id}", headers=headers_a).status_code == 200
        assert client.delete(f"/api/reports/{rep_id}", headers=headers_a).status_code == 200
