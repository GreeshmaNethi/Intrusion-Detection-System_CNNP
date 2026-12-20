from datetime import datetime, timezone
from fpdf import FPDF, XPos, YPos


def _latin_safe(text: str) -> str:
    """Sanitize Unicode characters into latin-1 compatible text for built-in PDF fonts."""
    return (
        str(text or "")
        .replace("→", "->")
        .replace("—", "-")
        .replace("–", "-")
        .replace("·", "|")
        .replace("≥", ">=")
        .replace("≤", "<=")
        .encode("latin-1", "replace")
        .decode("latin-1")
    )


def build_security_report_pdf(report_data: dict) -> bytes:
    """Generate a clean, structured multi-section PDF report from live database metrics."""
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    full_w = pdf.epw

    # Header Banner
    pdf.set_fill_color(42, 35, 56)
    pdf.rect(0, 0, 210, 30, style="F")
    pdf.set_text_color(255, 244, 232)
    pdf.set_font("Helvetica", "B", 16)
    pdf.set_xy(12, 8)
    pdf.cell(full_w, 8, _latin_safe("NetSentinel AI - Security & SDN Report"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_x(12)
    pdf.cell(
        full_w,
        6,
        _latin_safe(
            f"Title: {report_data['title']}  |  Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}"
        ),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )

    pdf.set_xy(pdf.l_margin, 36)
    pdf.set_text_color(42, 35, 56)

    # Filter & Scope Info
    filters = report_data.get("filters") or {}
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(full_w, 7, "1. Report Scope & Applied Filters", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_x(pdf.l_margin)
    scope_line = (
        f"Report Type: {report_data.get('report_type', 'executive_summary')}  |  "
        f"Created By: {report_data.get('created_by', 'analyst')}  |  "
        f"Date Range: {filters.get('date_from') or 'All'} to {filters.get('date_to') or 'Present'}  |  "
        f"Attack Filter: {filters.get('attack_category') or 'All'}"
    )
    pdf.multi_cell(full_w, 5, _latin_safe(scope_line), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(3)

    # Summary Paragraph
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(full_w, 7, "2. Detection Summary & Traffic Overview", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(full_w, 5, _latin_safe(report_data.get("summary_text", "")), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(2)

    m = report_data.get("metrics") or {}
    kpi_rows = [
        ("Total Records Analyzed", str(m.get("total_flows", 0))),
        ("Normal Traffic Count", str(m.get("normal_flows", 0))),
        ("Malicious Traffic Count", str(m.get("malicious_flows", 0))),
        ("Threat Rate (%)", f"{m.get('threat_rate_pct', 0)}%"),
        ("Total Alerts", str(m.get("total_alerts", 0))),
        ("Open / Investigating Alerts", str(m.get("open_alerts", 0))),
        ("ACL Mitigation Actions", str(m.get("acl_actions_total", 0))),
        ("Active Simulated OpenFlow Rules", str(m.get("active_rules", 0))),
    ]
    for k, v in kpi_rows:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 9)
        pdf.cell(75, 6, _latin_safe(k), border=1)
        pdf.set_font("Helvetica", "", 9)
        pdf.cell(full_w - 75, 6, _latin_safe(v), border=1, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(4)

    # Attack Category Distribution
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(full_w, 7, "3. Attack Category Distribution", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    cats = report_data.get("attack_distribution") or []
    if not cats:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "", 9)
        pdf.cell(full_w, 6, "No malicious attack categories recorded within filter.", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    else:
        for item in cats[:12]:
            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "", 9)
            pdf.cell(90, 6, _latin_safe(item["category"]), border=1)
            pdf.cell(full_w - 90, 6, f"{item['count']} records", border=1, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(4)

    # Active ML Model Metrics
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(full_w, 7, "4. Active ML Model Evaluation Metrics", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    model = report_data.get("model_metrics") or {}
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "", 9)
    pdf.multi_cell(
        full_w,
        5,
        _latin_safe(
            f"Model: {model.get('model_name', 'N/A')} ({model.get('algorithm', 'N/A')} {model.get('version', '')}) | "
            f"Dataset: {model.get('dataset_name', 'N/A')} ({model.get('data_source', 'N/A')})\n"
            f"Accuracy: {model.get('accuracy', 0) * 100:.2f}% | "
            f"Precision: {model.get('precision_score', 0) * 100:.2f}% | "
            f"Recall: {model.get('recall_score', 0) * 100:.2f}% | "
            f"F1-Score: {model.get('f1_score', 0) * 100:.2f}%"
        ),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.ln(3)

    # Recent Alerts
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(full_w, 7, "5. Alert History (Latest Entries)", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    alerts = report_data.get("alert_history") or []
    if not alerts:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "", 9)
        pdf.cell(full_w, 6, "No alerts recorded in the selected scope.", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    else:
        for a in alerts[:15]:
            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "", 8)
            line = (
                f"[{a.get('alert_code')}] {a.get('severity', '').upper()} | "
                f"{a.get('attack_category')} | {a.get('src_ip')} -> {a.get('dst_ip')} | "
                f"Status: {a.get('status')}"
            )
            pdf.cell(full_w, 5, _latin_safe(line), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(3)

    # Mitigation History
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(full_w, 7, "6. Mitigation History (Cisco IOS ACLs)", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    mitigations = report_data.get("mitigation_history") or []
    if not mitigations:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "", 9)
        pdf.cell(full_w, 6, "No Cisco IOS ACL mitigation records logged yet.", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    else:
        for mit in mitigations[:15]:
            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "", 8)
            line = (
                f"ACL {mit.get('acl_number')} | {mit.get('attack_category')} | "
                f"Source: {mit.get('src_ip')} -> {mit.get('dst_ip') or 'any'} | "
                f"Status: {mit.get('status')} | Notes: {mit.get('outcome_notes') or 'None'}"
            )
            pdf.multi_cell(full_w, 5, _latin_safe(line), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    raw = pdf.output()
    return bytes(raw)
