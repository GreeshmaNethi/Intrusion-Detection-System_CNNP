import json
import random
from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session

from app.models import (
    GeneratedReport,
    MitigationRule,
    MLModelRun,
    NetworkDevice,
    NetworkLink,
    NetworkTopology,
    SecurityAlert,
    SystemSetting,
    ThreatIntelIndicator,
    TrafficRecord,
    User,
)
from app.security import hash_password
from app.services.ml_service import train_and_evaluate


def seed_database(db: Session) -> None:
    """Populate realistic SDN demo data on first run so the app opens richly populated."""
    # 1. Default demo analyst user
    if db.query(User).count() == 0:
        db.add(
            User(
                full_name="Ananya Rao",
                email="analyst@netsentinel.ai",
                hashed_password=hash_password("NetSentinel@2026"),
                role="lead_analyst",
                organization="NetSentinel SDN Research Lab",
                is_active=True,
            )
        )
        db.commit()

    # 2. Simulated SDN Network Topology
    demo_topo = db.query(NetworkTopology).filter(NetworkTopology.is_demo.is_(True)).first()
    if not demo_topo:
        demo_topo = NetworkTopology(
            name="Campus SDN Demo Topology",
            description="Initial visual simulation of routers, OpenFlow switches, servers, and lab PCs.",
            is_simulated=True,
            is_demo=True,
            created_by="analyst@netsentinel.ai",
        )
        db.add(demo_topo)
        db.commit()
        db.refresh(demo_topo)

    # Backfill topology_id on any legacy seeded devices/links
    db.query(NetworkDevice).filter(NetworkDevice.topology_id.is_(None)).update(
        {"topology_id": demo_topo.id}, synchronize_session=False
    )
    db.query(NetworkLink).filter(NetworkLink.topology_id.is_(None)).update(
        {"topology_id": demo_topo.id}, synchronize_session=False
    )
    db.commit()

    if db.query(NetworkDevice).count() == 0:
        devices_spec = [
            ("SDN-Controller-01", "controller", "10.0.0.1", "00:1A:2B:00:00:01", "online", "Control Plane", 480, 75, 24.5, 420.0, "Central Ryu/OpenFlow 1.3 SDN Controller"),
            ("Edge-Router-01", "router", "10.0.0.254", "00:1A:2B:00:01:FE", "online", "Perimeter DMZ", 270, 175, 38.2, 890.0, "Northbound internet gateway router"),
            ("Edge-Router-02", "router", "10.0.1.254", "00:1A:2B:00:02:FE", "warning", "Backup DMZ", 690, 175, 67.4, 1140.0, "Secondary gateway experiencing elevated SYN rate"),
            ("OF-SW-CORE-01", "switch", "10.0.10.1", "00:1A:2B:10:00:01", "online", "Core Rack A", 370, 295, 41.0, 2480.0, "OpenFlow core aggregation switch"),
            ("OF-SW-ACCESS-02", "switch", "10.0.20.1", "00:1A:2B:20:00:01", "online", "Lab Wing B", 590, 295, 29.8, 1340.0, "Access layer switch for student hosts"),
            ("OF-SW-DMZ-03", "switch", "10.0.30.1", "00:1A:2B:30:00:01", "warning", "Server Zone", 160, 295, 74.1, 1820.0, "DMZ OpenFlow switch enforcing ACL policies"),
            ("SRV-WebPortal", "server", "10.0.30.10", "00:1A:2B:30:00:10", "online", "Server Zone", 95, 445, 52.3, 640.0, "Primary campus web & API server"),
            ("SRV-Database", "server", "10.0.30.20", "00:1A:2B:30:00:20", "online", "Server Zone", 230, 445, 44.6, 510.0, "PostgreSQL telemetry cluster node"),
            ("HOST-LabPC-01", "host", "10.0.10.101", "00:1A:2B:10:01:01", "online", "Core Rack A", 365, 455, 19.2, 128.0, "Authorized researcher workstation"),
            ("HOST-LabPC-02", "host", "10.0.20.102", "00:1A:2B:20:01:02", "quarantined", "Lab Wing B", 525, 455, 88.9, 980.0, "Quarantined host flagged for DDoS flood simulation"),
            ("HOST-IoT-Sensor", "host", "10.0.20.108", "00:1A:2B:20:01:08", "online", "Lab Wing B", 675, 455, 14.5, 42.0, "Smart building telemetry endpoint"),
            ("SRV-ThreatHoneypot", "server", "10.0.30.99", "00:1A:2B:30:00:99", "online", "Honeypot VLAN", 815, 360, 31.0, 215.0, "Deception trap for suspicious flows"),
        ]
        device_objs = {}
        for name, dtype, ip, mac, status, loc, x, y, cpu, tput, desc in devices_spec:
            d = NetworkDevice(
                topology_id=demo_topo.id,
                name=name,
                device_type=dtype,
                ip_address=ip,
                mac_address=mac,
                status=status,
                location=loc,
                pos_x=float(x),
                pos_y=float(y),
                cpu_usage=cpu,
                throughput_mbps=tput,
                description=desc,
                is_simulated=True,
            )
            db.add(d)
            db.flush()
            device_objs[name] = d.id

        links_spec = [
            ("SDN-Controller-01", "OF-SW-CORE-01", 10000, 0.4, "active", "control"),
            ("SDN-Controller-01", "OF-SW-ACCESS-02", 10000, 0.5, "active", "control"),
            ("SDN-Controller-01", "OF-SW-DMZ-03", 10000, 0.5, "active", "control"),
            ("Edge-Router-01", "OF-SW-DMZ-03", 10000, 1.1, "active", "fiber"),
            ("Edge-Router-01", "OF-SW-CORE-01", 10000, 0.9, "active", "fiber"),
            ("Edge-Router-02", "OF-SW-CORE-01", 10000, 2.3, "congested", "fiber"),
            ("Edge-Router-02", "OF-SW-ACCESS-02", 10000, 1.6, "active", "fiber"),
            ("OF-SW-CORE-01", "OF-SW-ACCESS-02", 40000, 0.6, "active", "fiber"),
            ("OF-SW-DMZ-03", "SRV-WebPortal", 1000, 0.8, "active", "ethernet"),
            ("OF-SW-DMZ-03", "SRV-Database", 1000, 0.7, "active", "ethernet"),
            ("OF-SW-CORE-01", "HOST-LabPC-01", 1000, 1.2, "active", "ethernet"),
            ("OF-SW-ACCESS-02", "HOST-LabPC-02", 1000, 4.8, "blocked", "ethernet"),
            ("OF-SW-ACCESS-02", "HOST-IoT-Sensor", 100, 2.1, "active", "wireless"),
            ("OF-SW-ACCESS-02", "SRV-ThreatHoneypot", 1000, 1.1, "active", "vlan"),
        ]
        for s_name, t_name, bw, lat, st, ltype in links_spec:
            db.add(
                NetworkLink(
                    topology_id=demo_topo.id,
                    source_device_id=device_objs[s_name],
                    target_device_id=device_objs[t_name],
                    bandwidth_mbps=bw,
                    latency_ms=lat,
                    status=st,
                    link_type=ltype,
                )
            )
        db.commit()

    # 3. Demo Traffic Records (220 rich SDN flows across last 24h)
    if db.query(TrafficRecord).count() == 0:
        rng = random.Random(2026)
        now = datetime.now(timezone.utc)
        internal_ips = ["10.0.10.101", "10.0.20.102", "10.0.20.108", "10.0.30.10", "10.0.30.20"]
        external_ips = [
            "185.220.101.45",
            "45.155.205.233",
            "91.134.209.18",
            "198.51.100.74",
            "203.0.113.52",
            "172.64.155.12",
            "104.21.44.8",
        ]
        switches = ["OF-SW-CORE-01", "OF-SW-ACCESS-02", "OF-SW-DMZ-03"]
        attack_choices = ["DDoS Flood", "Port Scan", "Brute Force", "Botnet C2", "SQL Injection"]
        attack_weights = [0.34, 0.24, 0.18, 0.14, 0.10]

        records = []
        for i in range(220):
            ts = now - timedelta(minutes=rng.randint(4, 1440))
            is_mal = rng.random() < 0.27
            if not is_mal:
                proto = rng.choice(["TCP", "TLS", "HTTP", "UDP", "DNS"])
                pkts = rng.randint(10, 180)
                avg_sz = round(rng.uniform(140, 880), 2)
                bytes_cnt = int(pkts * avg_sz)
                dur = round(rng.uniform(0.5, 18.0), 2)
                syn = rng.randint(0, 2)
                cat = "Benign"
                src_ip = rng.choice(internal_ips)
                dst_ip = rng.choice(internal_ips + ["172.64.155.12", "104.21.44.8"])
                dst_port = rng.choice([80, 443, 53, 5432, 8080])
                conf = round(rng.uniform(0.91, 0.99), 4)
            else:
                cat = rng.choices(attack_choices, weights=attack_weights, k=1)[0]
                src_ip = rng.choice(external_ips if cat != "Botnet C2" else ["10.0.20.102", "185.220.101.45"])
                dst_ip = rng.choice(["10.0.30.10", "10.0.30.20", "10.0.10.101", "10.0.20.102"])
                if cat == "DDoS Flood":
                    proto = rng.choice(["UDP", "TCP", "ICMP"])
                    pkts = rng.randint(1800, 15500)
                    avg_sz = round(rng.uniform(46, 150), 2)
                    dur = round(rng.uniform(0.4, 3.8), 2)
                    syn = rng.randint(450, 4200) if proto == "TCP" else rng.randint(0, 5)
                    dst_port = rng.choice([80, 443, 53])
                elif cat == "Port Scan":
                    proto = "TCP"
                    pkts = rng.randint(40, 320)
                    avg_sz = round(rng.uniform(42, 70), 2)
                    dur = round(rng.uniform(0.1, 1.4), 2)
                    syn = rng.randint(25, 220)
                    dst_port = rng.randint(1024, 65000)
                elif cat == "Brute Force":
                    proto = "TCP"
                    pkts = rng.randint(150, 820)
                    avg_sz = round(rng.uniform(110, 210), 2)
                    dur = round(rng.uniform(4.0, 20.0), 2)
                    syn = rng.randint(40, 190)
                    dst_port = rng.choice([22, 3389, 21])
                elif cat == "Botnet C2":
                    proto = rng.choice(["DNS", "TCP", "HTTP"])
                    pkts = rng.randint(55, 240)
                    avg_sz = round(rng.uniform(75, 160), 2)
                    dur = round(rng.uniform(22.0, 110.0), 2)
                    syn = rng.randint(6, 18)
                    dst_port = rng.choice([4444, 6667, 8443, 53])
                else:
                    proto = "HTTP"
                    pkts = rng.randint(45, 220)
                    avg_sz = round(rng.uniform(560, 1280), 2)
                    dur = round(rng.uniform(0.8, 5.2), 2)
                    syn = rng.randint(3, 10)
                    dst_port = rng.choice([80, 443, 8080])
                bytes_cnt = int(pkts * avg_sz)
                conf = round(rng.uniform(0.84, 0.99), 4)

            records.append(
                TrafficRecord(
                    timestamp=ts,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=rng.randint(1025, 64000),
                    dst_port=dst_port,
                    protocol=proto,
                    packet_count=pkts,
                    byte_count=bytes_cnt,
                    duration_sec=dur,
                    avg_packet_size=avg_sz,
                    flow_rate_pps=round(pkts / max(dur, 0.05), 2),
                    flag_syn_count=syn,
                    label="Malicious" if is_mal else "Normal",
                    attack_category=cat,
                    confidence=conf,
                    is_malicious=is_mal,
                    switch_id=rng.choice(switches),
                    is_demo=True,
                )
            )
        db.add_all(records)
        db.commit()

    # 4. Security Alerts
    if db.query(SecurityAlert).count() == 0:
        now = datetime.now(timezone.utc)
        alerts_seed = [
            ("Volumetric SYN/UDP DDoS Surge", "Inbound flood from 185.220.101.45 exceeding 4,200 pps on Edge-Router-02.", "critical", "open", "DDoS Flood", "185.220.101.45", "10.0.30.10", 0.97, "OF-SW-DMZ-03", "Apply OpenFlow DROP rule", 12),
            ("Automated SQL Injection Probe", "Repeated malformed HTTP query payloads targeting SRV-WebPortal login endpoint.", "critical", "open", "SQL Injection", "45.155.205.233", "10.0.30.10", 0.94, "OF-SW-DMZ-03", "Drop source IP & redirect to honeypot", 28),
            ("SSH Credential Brute Force", "182 rapid TCP SYN handshakes on port 22 from external host.", "high", "acknowledged", "Brute Force", "91.134.209.18", "10.0.30.20", 0.92, "OF-SW-CORE-01", "Rate-limit SSH ingress traffic", 55),
            ("Botnet C2 Beacon Detected", "Periodic low-volume DNS/TLS beaconing observed from quarantined lab host.", "high", "mitigated", "Botnet C2", "10.0.20.102", "198.51.100.74", 0.89, "OF-SW-ACCESS-02", "Quarantine HOST-LabPC-02 VLAN", 84),
            ("Distributed Horizontal Port Scan", "Sequential SYN sweep scanning 420+ ephemeral ports across Server Zone.", "medium", "open", "Port Scan", "203.0.113.52", "10.0.30.10", 0.87, "OF-SW-DMZ-03", "Apply temporary ACL throttle", 142),
            ("Unusual ICMP Echo Spike", "Moderate ICMP echo request burst originating from secondary subnet.", "medium", "acknowledged", "DDoS Flood", "185.220.101.45", "10.0.10.101", 0.83, "OF-SW-CORE-01", "Throttle ICMP echo packets", 210),
            ("Suspicious Outbound DNS Tunneling", "Elevated TXT query entropy on port 53 from student lab workstation.", "medium", "resolved", "Botnet C2", "10.0.20.108", "198.51.100.74", 0.81, "OF-SW-ACCESS-02", "Inspect DNS query payload", 340),
            ("Reconnaissance Banner Grab", "Low-rate TCP connect probes against internal HTTP services.", "low", "open", "Port Scan", "45.155.205.233", "10.0.30.20", 0.78, "OF-SW-DMZ-03", "Continue passive monitoring", 460),
            ("Repeated Failed Auth Burst", "Minor authentication retry spike on admin staging port 8080.", "low", "resolved", "Brute Force", "91.134.209.18", "10.0.30.10", 0.76, "OF-SW-CORE-01", "Log event for audit review", 620),
            ("DDoS Reflection Test Triggered", "Simulated UDP reflection surge mitigated by automated SDN policy.", "high", "mitigated", "DDoS Flood", "185.220.101.45", "10.0.20.102", 0.96, "OF-SW-ACCESS-02", "Automated drop policy active", 790),
        ]
        for title, desc, sev, st, cat, sip, dip, conf, dev, rec, mins in alerts_seed:
            db.add(
                SecurityAlert(
                    timestamp=now - timedelta(minutes=mins),
                    title=title,
                    description=desc,
                    severity=sev,
                    status=st,
                    attack_category=cat,
                    src_ip=sip,
                    dst_ip=dip,
                    confidence=conf,
                    affected_device=dev,
                    recommended_action=rec,
                    is_demo=True,
                )
            )
        db.commit()

    # 5. Mitigation Rules
    if db.query(MitigationRule).count() == 0:
        rules_seed = [
            ("Block DDoS Source 185.220.101.45", "DROP", "185.220.101.45", 80, "ANY", "OF-SW-DMZ-03", 1000, "active", True, 4820, "Auto-mitigated high-rate SYN/UDP flood"),
            ("Quarantine Compromised Lab Host", "QUARANTINE", "10.0.20.102", None, "ANY", "OF-SW-ACCESS-02", 950, "active", True, 1294, "Isolated due to suspected Botnet C2 beaconing"),
            ("Rate-Limit SSH Brute Force", "RATE_LIMIT", "91.134.209.18", 22, "TCP", "OF-SW-CORE-01", 820, "active", False, 612, "Throttled to 5 conn/min on SSH ingress"),
            ("Redirect SQLi Probe to Honeypot", "REDIRECT", "45.155.205.233", 443, "HTTP", "OF-SW-DMZ-03", 780, "active", True, 348, "Diverted suspicious HTTP queries to SRV-ThreatHoneypot"),
            ("Throttle Port Scanner Subnet", "RATE_LIMIT", "203.0.113.52", None, "TCP", "OF-SW-DMZ-03", 640, "paused", False, 195, "Temporarily paused during campus maintenance"),
        ]
        for name, action, ip, port, proto, sw, prio, st, auto, hits, reason in rules_seed:
            db.add(
                MitigationRule(
                    rule_name=name,
                    action=action,
                    target_ip=ip,
                    target_port=port,
                    protocol=proto,
                    switch_name=sw,
                    priority=prio,
                    status=st,
                    auto_triggered=auto,
                    hit_count=hits,
                    reason=reason,
                    is_demo=True,
                )
            )
        db.commit()

    # 6. Threat Intelligence IOCs
    if db.query(ThreatIntelIndicator).count() == 0:
        iocs_seed = [
            ("185.220.101.45", "ip", "DDoS Botnet Node", "critical", 0.96, "Simulated OTX Feed", "High-confidence volumetric flood source targeting HTTP/UDP ingress.", "ddos,botnet,syn-flood", "blocked"),
            ("45.155.205.233", "ip", "Web Exploit Scanner", "critical", 0.93, "Simulated AbuseIPDB", "Automated SQL injection and path traversal scanning infrastructure.", "sqli,scanner,http", "blocked"),
            ("91.134.209.18", "ip", "SSH Brute Forcer", "high", 0.90, "Campus Honeypot Telemetry", "Repeated dictionary credential stuffing attempts against OpenSSH.", "ssh,bruteforce", "active"),
            ("c2-telemetry.darknode.example", "domain", "Botnet C2 Domain", "high", 0.88, "Simulated DNS Sinkhole", "Periodic encrypted beacon destination associated with lab malware simulation.", "c2,dns-tunnel", "blocked"),
            ("203.0.113.0/24", "cidr", "Reconnaissance Range", "medium", 0.82, "Simulated Threat Feed", "Frequent low-volume TCP SYN reconnaissance sweeps across public ports.", "portscan,recon", "monitoring"),
            ("e3b0c44298fc1c149afbf4c8996fb924", "hash", "Dropper Payload Hash", "high", 0.91, "Internal Malware Lab", "SHA/MD5 artifact signature matched in isolated sandbox replay.", "malware,payload", "active"),
        ]
        for val, itype, ttype, sev, conf, src, desc, tags, st in iocs_seed:
            db.add(
                ThreatIntelIndicator(
                    indicator_value=val,
                    indicator_type=itype,
                    threat_type=ttype,
                    severity=sev,
                    confidence=conf,
                    source=src,
                    description=desc,
                    tags=tags,
                    status=st,
                    is_demo=True,
                )
            )
        db.commit()

    # 7. Default System Settings
    if db.query(SystemSetting).count() == 0:
        defaults = {
            "controller": {
                "controller_url": "http://10.0.0.1:8080",
                "protocol": "OpenFlow 1.3",
                "simulation_mode": True,
                "polling_interval_sec": 5,
            },
            "automation": {
                "auto_mitigation_enabled": True,
                "confidence_threshold": 0.85,
                "default_action": "DROP",
                "quarantine_duration_min": 30,
            },
            "notifications": {
                "critical_alerts": True,
                "high_alerts": True,
                "daily_digest": False,
                "email_recipient": "analyst@netsentinel.ai",
            },
            "appearance": {
                "default_theme": "light",
                "palette": "Neon Tropics + Aurora",
                "compact_tables": False,
            },
        }
        for k, v in defaults.items():
            db.add(SystemSetting(key=k, value_json=json.dumps(v)))
        db.commit()

    # 8. Initial trained ML Model Run (real scikit-learn Random Forest!)
    if db.query(MLModelRun).count() == 0:
        metrics = train_and_evaluate(algorithm="random_forest", sample_size=1200)
        db.add(
            MLModelRun(
                model_name="NetSentinel RF Baseline",
                algorithm=metrics["algorithm"],
                version="v1.0",
                accuracy=metrics["accuracy"],
                precision_score=metrics["precision_score"],
                recall_score=metrics["recall_score"],
                f1_score=metrics["f1_score"],
                false_positive_rate=metrics["false_positive_rate"],
                training_samples=metrics["training_samples"],
                features_used=metrics["features_used"],
                confusion_matrix_json=json.dumps(metrics["confusion_matrix"]),
                multiclass_cm_json=json.dumps(metrics["multiclass_confusion_matrix"]),
                classification_report_json=json.dumps(metrics["classification_report"]),
                class_labels_json=json.dumps(metrics["class_labels"]),
                preprocessing_summary_json=json.dumps(metrics["preprocessing_summary"]),
                feature_importance_json=json.dumps(metrics["feature_importance"]),
                artifact_filename=metrics["artifact_filename"],
                model_checksum=metrics["model_checksum"],
                dataset_name="Synthetic SDN Baseline",
                data_source="synthetic_sample",
                training_status="completed",
                supports_probability=metrics["supports_probability"],
                is_active=True,
                notes="Initial scikit-learn Random Forest Pipeline trained on synthetic SDN flow dataset",
            )
        )
        db.commit()

    # 9. Initial Generated Report
    if db.query(GeneratedReport).count() == 0:
        db.add(
            GeneratedReport(
                title="Weekly SDN Posture & Intrusion Digest",
                report_type="executive_summary",
                summary_text="Demo baseline report summarizing 220 analyzed SDN flow records, active OpenFlow mitigation policies, and Random Forest intrusion detection accuracy.",
                metrics_json=json.dumps(
                    {
                        "total_flows": 220,
                        "open_alerts": 4,
                        "active_rules": 4,
                        "model_accuracy": 0.98,
                    }
                ),
                created_by="analyst@netsentinel.ai",
            )
        )
        db.commit()
