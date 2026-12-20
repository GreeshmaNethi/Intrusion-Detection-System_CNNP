import ipaddress
import json
from sqlalchemy.orm import Session

from app.models import SystemSetting

DEFAULT_SEVERITY_RULES = {
    "description": (
        "Configurable application-level severity assessment rules. "
        "Severity reflects configured risk heuristics, not a guaranteed measure of real-world attack impact."
    ),
    "escalation_confidence_threshold": 0.90,
    "category_severity": {
        "DDoS": "critical",
        "DDoS Flood": "critical",
        "DoS": "high",
        "DoS Attack": "high",
        "Infiltration": "critical",
        "Web Attacks": "high",
        "Web Attack": "high",
        "SQL Injection": "critical",
        "Botnet": "high",
        "Botnet C2": "high",
        "Brute Force": "high",
        "Port Scanning": "medium",
        "Port Scan": "medium",
        "Other malicious traffic": "medium",
        "Malicious": "medium",
        "Normal Traffic": "low",
        "Benign": "low",
    },
    "recommended_responses": {
        "DDoS": "Generate Cisco IOS ACL deny rule for flooding source IP and apply upstream rate-limiting after operator verification.",
        "DDoS Flood": "Generate Cisco IOS ACL deny rule for flooding source IP and apply upstream rate-limiting after operator verification.",
        "DoS": "Verify single-source DoS pattern, then generate Cisco IOS ACL block rule and inspect interface utilization.",
        "DoS Attack": "Verify single-source DoS pattern, then generate Cisco IOS ACL block rule and inspect interface utilization.",
        "Port Scanning": "Investigate reconnaissance intent; consider temporary ACL throttle or logging rule on perimeter router.",
        "Port Scan": "Investigate reconnaissance intent; consider temporary ACL throttle or logging rule on perimeter router.",
        "Brute Force": "Confirm repeated auth failures; generate targeted ACL rule blocking source IP to SSH/RDP/FTP service port.",
        "Botnet": "Isolate suspected internal host manually, inspect DNS/egress logs, and block C2 destination via router ACL.",
        "Botnet C2": "Isolate suspected internal host manually, inspect DNS/egress logs, and block C2 destination via router ACL.",
        "Infiltration": "Escalate immediately for manual incident response, segment affected VLAN, and capture forensic logs.",
        "Web Attacks": "Verify web server logs for exploit payloads; block offending source IP on TCP/80 or TCP/443 via ACL.",
        "Web Attack": "Verify web server logs for exploit payloads; block offending source IP on TCP/80 or TCP/443 via ACL.",
        "SQL Injection": "Verify web server logs for SQLi payloads; block offending source IP on HTTP/HTTPS service port.",
        "Other malicious traffic": "Review packet headers and flow volume before applying manual containment.",
        "Normal Traffic": "No mitigation required; continue passive monitoring.",
        "Benign": "No mitigation required; continue passive monitoring.",
    },
}

SEVERITY_ORDER = ["low", "medium", "high", "critical"]


def get_severity_rules(db: Session) -> dict:
    row = db.query(SystemSetting).filter(SystemSetting.key == "severity_rules").first()
    if not row:
        return json.loads(json.dumps(DEFAULT_SEVERITY_RULES))
    try:
        stored = json.loads(row.value_json)
        merged = json.loads(json.dumps(DEFAULT_SEVERITY_RULES))
        merged["escalation_confidence_threshold"] = float(
            stored.get("escalation_confidence_threshold", merged["escalation_confidence_threshold"])
        )
        if isinstance(stored.get("category_severity"), dict):
            merged["category_severity"].update(stored["category_severity"])
        if isinstance(stored.get("recommended_responses"), dict):
            merged["recommended_responses"].update(stored["recommended_responses"])
        return merged
    except Exception:
        return json.loads(json.dumps(DEFAULT_SEVERITY_RULES))


def save_severity_rules(db: Session, updates: dict) -> dict:
    current = get_severity_rules(db)
    if "escalation_confidence_threshold" in updates:
        val = float(updates["escalation_confidence_threshold"])
        current["escalation_confidence_threshold"] = max(0.5, min(0.99, val))
    if isinstance(updates.get("category_severity"), dict):
        for k, v in updates["category_severity"].items():
            if str(v).lower() in SEVERITY_ORDER:
                current["category_severity"][str(k)] = str(v).lower()
    if isinstance(updates.get("recommended_responses"), dict):
        for k, v in updates["recommended_responses"].items():
            current["recommended_responses"][str(k)] = str(v)[:300]

    row = db.query(SystemSetting).filter(SystemSetting.key == "severity_rules").first()
    if row:
        row.value_json = json.dumps(current)
    else:
        db.add(SystemSetting(key="severity_rules", value_json=json.dumps(current)))
    db.commit()
    return current


def classify_severity(db: Session, attack_category: str, confidence: float | None = None) -> tuple[str, str]:
    rules = get_severity_rules(db)
    cat = (attack_category or "Other malicious traffic").strip()
    cat_map = rules["category_severity"]

    base_sev = cat_map.get(cat)
    if not base_sev:
        low_cat = cat.lower()
        for key, val in cat_map.items():
            if key.lower() in low_cat or low_cat in key.lower():
                base_sev = val
                break
    if not base_sev:
        base_sev = "medium"

    threshold = rules["escalation_confidence_threshold"]
    final_sev = base_sev
    if (
        confidence is not None
        and confidence >= threshold
        and base_sev in ("medium", "high")
        and cat.lower() not in ("normal traffic", "benign", "port scan", "port scanning")
    ):
        idx = min(len(SEVERITY_ORDER) - 1, SEVERITY_ORDER.index(base_sev) + 1)
        final_sev = SEVERITY_ORDER[idx]

    rec = rules["recommended_responses"].get(
        cat,
        rules["recommended_responses"].get(
            "Other malicious traffic",
            "Review traffic details manually before applying any ACL mitigation.",
        ),
    )
    return final_sev, rec


def _validate_ipv4(ip_str: str) -> str:
    ip_clean = str(ip_str or "").strip()
    addr = ipaddress.IPv4Address(ip_clean)
    return str(addr)


def generate_cisco_ios_acl(
    *,
    acl_number: int = 101,
    src_ip: str,
    dst_ip: str | None = None,
    protocol: str = "ip",
    dst_port: int | None = None,
    scope: str = "src_to_any",  # src_to_any | src_to_dst | src_to_dst_port
    router_interface: str | None = None,
    acl_direction: str | None = None,
    add_log: bool = True,
) -> dict:
    """Generate Cisco IOS extended ACL commands strictly from actual alert IPs (never hardcoded)."""
    src_valid = _validate_ipv4(src_ip)
    dst_valid = None
    if dst_ip and dst_ip.strip():
        try:
            dst_valid = _validate_ipv4(dst_ip)
        except ValueError:
            dst_valid = None

    proto = str(protocol or "ip").strip().lower()
    if proto in ("http", "https", "tls", "ssh", "ftp", "tcp"):
        ios_proto = "tcp"
    elif proto in ("dns", "udp"):
        ios_proto = "udp"
    elif proto == "icmp":
        ios_proto = "icmp"
    else:
        ios_proto = "ip"

    if scope == "src_to_dst_port" and dst_valid and dst_port and ios_proto in ("tcp", "udp"):
        deny_line = f"access-list {acl_number} deny {ios_proto} host {src_valid} host {dst_valid} eq {int(dst_port)}"
    elif scope == "src_to_dst" and dst_valid:
        deny_line = f"access-list {acl_number} deny {ios_proto} host {src_valid} host {dst_valid}"
    else:
        deny_line = f"access-list {acl_number} deny ip host {src_valid} any"

    if add_log:
        deny_line += " log"

    permit_line = f"access-list {acl_number} permit ip any any"

    acl_commands = [deny_line, permit_line]

    interface_confirmed = bool(router_interface and router_interface.strip() and acl_direction in ("in", "out"))
    interface_commands = []
    if interface_confirmed:
        iface = router_interface.strip()
        interface_commands = [
            "configure terminal",
            *acl_commands,
            f"interface {iface}",
            f" ip access-group {acl_number} {acl_direction}",
            " end",
            "write memory",
        ]
    else:
        interface_commands = [
            "! Operator confirmation required: select the exact Router Interface and Direction (in/out) before applying.",
            "configure terminal",
            *acl_commands,
            "! interface <SELECT_INTERFACE_e.g._GigabitEthernet0/0>",
            f"!  ip access-group {acl_number} <in|out>",
            "end",
        ]

    rollback_commands = [
        "configure terminal",
        f"interface {router_interface.strip() if interface_confirmed else '<SELECTED_INTERFACE>'}",
        f" no ip access-group {acl_number} {acl_direction if interface_confirmed else '<in|out>'}",
        f"no access-list {acl_number}",
        "end",
    ]

    full_config_text = "\n".join(interface_commands)

    target_desc = dst_valid or "<affected_destination_ip>"
    testing_guide = [
        f"1. BEFORE applying the ACL (Cisco Packet Tracer): from host {src_valid}, run `ping {target_desc}` (or browse `http://{target_desc}` if testing web traffic) and confirm packets succeed.",
        f"2. Open the router CLI in Packet Tracer and paste the generated commands ONLY after verifying the interface facing the traffic path ({router_interface or 'confirm interface'}) and direction ({acl_direction or 'in/out'}).",
        f"3. Run `show access-lists {acl_number}` on the router to confirm the deny/permit entries exist with 0 initial matches.",
        f"4. AFTER applying the ACL: repeat `ping {target_desc}` (or HTTP test) from {src_valid}. Confirm the packets are blocked ('Destination host unreachable' / request timeout).",
        f"5. Verify legitimate traffic from an authorized host still reaches {target_desc} normally (allowed by `permit ip any any`).",
        f"6. Run `show access-lists {acl_number}` again and confirm the `deny` entry match counter incremented, then record the outcome in NetSentinel AI.",
    ]

    return {
        "acl_number": acl_number,
        "acl_rules": acl_commands,
        "interface_confirmed": interface_confirmed,
        "router_interface": router_interface.strip() if router_interface else None,
        "acl_direction": acl_direction if acl_direction in ("in", "out") else None,
        "full_config_text": full_config_text,
        "rollback_text": "\n".join(rollback_commands),
        "testing_guide": testing_guide,
        "safety_notice": (
            "Manual deployment only: NetSentinel AI does NOT push commands to live network hardware. "
            "Review carefully and test in Cisco Packet Tracer before marking as manually applied."
        ),
    }
