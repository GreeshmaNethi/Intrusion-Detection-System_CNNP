"""Initial NetSentinel AI schema

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-19 21:25:00
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "0001_initial_schema"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing = set(inspector.get_table_names())

    if "users" not in existing:
        op.create_table(
            "users",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("full_name", sa.String(120), nullable=False),
            sa.Column("email", sa.String(255), nullable=False, unique=True),
            sa.Column("hashed_password", sa.String(255), nullable=False),
            sa.Column("role", sa.String(40), nullable=False),
            sa.Column("organization", sa.String(120), nullable=False),
            sa.Column("is_active", sa.Boolean(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )

    if "network_topologies" not in existing:
        op.create_table(
            "network_topologies",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("name", sa.String(120), nullable=False),
            sa.Column("description", sa.Text(), nullable=True),
            sa.Column("is_simulated", sa.Boolean(), nullable=False),
            sa.Column("is_demo", sa.Boolean(), nullable=False),
            sa.Column("owner_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("created_by", sa.String(120), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )

    if "network_devices" not in existing:
        op.create_table(
            "network_devices",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("topology_id", sa.Integer(), sa.ForeignKey("network_topologies.id", ondelete="CASCADE"), nullable=True),
            sa.Column("name", sa.String(80), nullable=False),
            sa.Column("device_type", sa.String(30), nullable=False),
            sa.Column("ip_address", sa.String(45), nullable=False),
            sa.Column("mac_address", sa.String(32), nullable=True),
            sa.Column("status", sa.String(20), nullable=False),
            sa.Column("location", sa.String(80), nullable=False),
            sa.Column("pos_x", sa.Float(), nullable=False),
            sa.Column("pos_y", sa.Float(), nullable=False),
            sa.Column("cpu_usage", sa.Float(), nullable=False),
            sa.Column("throughput_mbps", sa.Float(), nullable=False),
            sa.Column("description", sa.String(255), nullable=True),
            sa.Column("is_simulated", sa.Boolean(), nullable=False),
            sa.Column("owner_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )

    if "network_links" not in existing:
        op.create_table(
            "network_links",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("topology_id", sa.Integer(), sa.ForeignKey("network_topologies.id", ondelete="CASCADE"), nullable=True),
            sa.Column("source_device_id", sa.Integer(), sa.ForeignKey("network_devices.id", ondelete="CASCADE"), nullable=False),
            sa.Column("target_device_id", sa.Integer(), sa.ForeignKey("network_devices.id", ondelete="CASCADE"), nullable=False),
            sa.Column("bandwidth_mbps", sa.Integer(), nullable=False),
            sa.Column("latency_ms", sa.Float(), nullable=False),
            sa.Column("status", sa.String(20), nullable=False),
            sa.Column("link_type", sa.String(30), nullable=False),
        )

    if "traffic_records" not in existing:
        op.create_table(
            "traffic_records",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
            sa.Column("src_ip", sa.String(45), nullable=False),
            sa.Column("dst_ip", sa.String(45), nullable=False),
            sa.Column("src_port", sa.Integer(), nullable=False),
            sa.Column("dst_port", sa.Integer(), nullable=False),
            sa.Column("protocol", sa.String(16), nullable=False),
            sa.Column("packet_count", sa.Integer(), nullable=False),
            sa.Column("byte_count", sa.Integer(), nullable=False),
            sa.Column("duration_sec", sa.Float(), nullable=False),
            sa.Column("avg_packet_size", sa.Float(), nullable=False),
            sa.Column("flow_rate_pps", sa.Float(), nullable=False),
            sa.Column("flag_syn_count", sa.Integer(), nullable=False),
            sa.Column("label", sa.String(30), nullable=False),
            sa.Column("attack_category", sa.String(50), nullable=False),
            sa.Column("confidence", sa.Float(), nullable=False),
            sa.Column("is_malicious", sa.Boolean(), nullable=False),
            sa.Column("switch_id", sa.String(40), nullable=False),
            sa.Column("is_demo", sa.Boolean(), nullable=False),
        )

    if "datasets" not in existing:
        op.create_table(
            "datasets",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("original_filename", sa.String(255), nullable=False),
            sa.Column("stored_filename", sa.String(255), nullable=False, unique=True),
            sa.Column("file_size_bytes", sa.Integer(), nullable=False),
            sa.Column("row_count", sa.Integer(), nullable=False),
            sa.Column("column_count", sa.Integer(), nullable=False),
            sa.Column("columns_json", sa.Text(), nullable=False),
            sa.Column("missing_values_json", sa.Text(), nullable=False),
            sa.Column("inf_values_count", sa.Integer(), nullable=False),
            sa.Column("duplicate_rows_count", sa.Integer(), nullable=False),
            sa.Column("target_column", sa.String(120), nullable=True),
            sa.Column("selected_features_json", sa.Text(), nullable=True),
            sa.Column("label_mapping_json", sa.Text(), nullable=True),
            sa.Column("column_mapping_json", sa.Text(), nullable=True),
            sa.Column("class_distribution_json", sa.Text(), nullable=True),
            sa.Column("normal_count", sa.Integer(), nullable=False),
            sa.Column("malicious_count", sa.Integer(), nullable=False),
            sa.Column("is_cleaned", sa.Boolean(), nullable=False),
            sa.Column("is_sample", sa.Boolean(), nullable=False),
            sa.Column("uploaded_by", sa.String(120), nullable=False),
            sa.Column("owner_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )

    if "ml_model_runs" not in existing:
        op.create_table(
            "ml_model_runs",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("model_name", sa.String(100), nullable=False),
            sa.Column("algorithm", sa.String(60), nullable=False),
            sa.Column("version", sa.String(20), nullable=False),
            sa.Column("accuracy", sa.Float(), nullable=False),
            sa.Column("precision_score", sa.Float(), nullable=False),
            sa.Column("recall_score", sa.Float(), nullable=False),
            sa.Column("f1_score", sa.Float(), nullable=False),
            sa.Column("false_positive_rate", sa.Float(), nullable=False),
            sa.Column("training_samples", sa.Integer(), nullable=False),
            sa.Column("features_used", sa.String(255), nullable=False),
            sa.Column("confusion_matrix_json", sa.Text(), nullable=False),
            sa.Column("feature_importance_json", sa.Text(), nullable=False),
            sa.Column("is_active", sa.Boolean(), nullable=False),
            sa.Column("trained_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("notes", sa.String(255), nullable=True),
            sa.Column("artifact_filename", sa.String(180), nullable=True),
            sa.Column("model_checksum", sa.String(80), nullable=True),
            sa.Column("dataset_id", sa.Integer(), sa.ForeignKey("datasets.id", ondelete="SET NULL"), nullable=True),
            sa.Column("dataset_name", sa.String(180), nullable=True),
            sa.Column("data_source", sa.String(30), nullable=True),
            sa.Column("training_status", sa.String(30), nullable=True),
            sa.Column("supports_probability", sa.Boolean(), nullable=True),
            sa.Column("classification_report_json", sa.Text(), nullable=True),
            sa.Column("multiclass_cm_json", sa.Text(), nullable=True),
            sa.Column("class_labels_json", sa.Text(), nullable=True),
            sa.Column("preprocessing_summary_json", sa.Text(), nullable=True),
        )

    if "security_alerts" not in existing:
        op.create_table(
            "security_alerts",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
            sa.Column("title", sa.String(140), nullable=False),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("severity", sa.String(20), nullable=False),
            sa.Column("status", sa.String(25), nullable=False),
            sa.Column("attack_category", sa.String(50), nullable=False),
            sa.Column("src_ip", sa.String(45), nullable=False),
            sa.Column("dst_ip", sa.String(45), nullable=False),
            sa.Column("confidence", sa.Float(), nullable=True),
            sa.Column("affected_device", sa.String(80), nullable=False),
            sa.Column("recommended_action", sa.String(120), nullable=False),
            sa.Column("is_demo", sa.Boolean(), nullable=False),
            sa.Column("alert_code", sa.String(40), nullable=True),
            sa.Column("src_port", sa.Integer(), nullable=True),
            sa.Column("dst_port", sa.Integer(), nullable=True),
            sa.Column("protocol", sa.String(20), nullable=True),
            sa.Column("investigation_notes", sa.Text(), nullable=True),
            sa.Column("prediction_id", sa.Integer(), nullable=True),
            sa.Column("probability_supported", sa.Boolean(), nullable=True),
            sa.Column("owner_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        )

    if "mitigation_actions" not in existing:
        op.create_table(
            "mitigation_actions",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("alert_id", sa.Integer(), sa.ForeignKey("security_alerts.id", ondelete="SET NULL"), nullable=True),
            sa.Column("alert_code", sa.String(40), nullable=True),
            sa.Column("attack_category", sa.String(60), nullable=False),
            sa.Column("src_ip", sa.String(45), nullable=False),
            sa.Column("dst_ip", sa.String(45), nullable=True),
            sa.Column("dst_port", sa.Integer(), nullable=True),
            sa.Column("protocol", sa.String(20), nullable=False),
            sa.Column("acl_number", sa.Integer(), nullable=False),
            sa.Column("scope", sa.String(30), nullable=False),
            sa.Column("router_interface", sa.String(60), nullable=True),
            sa.Column("acl_direction", sa.String(10), nullable=True),
            sa.Column("recommended_response", sa.Text(), nullable=False),
            sa.Column("acl_config_text", sa.Text(), nullable=False),
            sa.Column("rollback_text", sa.Text(), nullable=True),
            sa.Column("status", sa.String(30), nullable=False),
            sa.Column("outcome_notes", sa.Text(), nullable=True),
            sa.Column("created_by", sa.String(120), nullable=False),
            sa.Column("owner_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("applied_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )

    if "mitigation_rules" not in existing:
        op.create_table(
            "mitigation_rules",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("rule_name", sa.String(120), nullable=False),
            sa.Column("action", sa.String(30), nullable=False),
            sa.Column("target_ip", sa.String(45), nullable=False),
            sa.Column("target_port", sa.Integer(), nullable=True),
            sa.Column("protocol", sa.String(16), nullable=False),
            sa.Column("switch_name", sa.String(80), nullable=False),
            sa.Column("priority", sa.Integer(), nullable=False),
            sa.Column("status", sa.String(20), nullable=False),
            sa.Column("auto_triggered", sa.Boolean(), nullable=False),
            sa.Column("hit_count", sa.Integer(), nullable=False),
            sa.Column("reason", sa.String(255), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("is_demo", sa.Boolean(), nullable=False),
        )

    if "threat_intel_indicators" not in existing:
        op.create_table(
            "threat_intel_indicators",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("indicator_value", sa.String(180), nullable=False, unique=True),
            sa.Column("indicator_type", sa.String(20), nullable=False),
            sa.Column("threat_type", sa.String(60), nullable=False),
            sa.Column("severity", sa.String(20), nullable=False),
            sa.Column("confidence", sa.Float(), nullable=False),
            sa.Column("source", sa.String(80), nullable=False),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("tags", sa.String(255), nullable=True),
            sa.Column("status", sa.String(20), nullable=False),
            sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
            sa.Column("is_demo", sa.Boolean(), nullable=False),
        )

    if "prediction_batches" not in existing:
        op.create_table(
            "prediction_batches",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("source_type", sa.String(40), nullable=False),
            sa.Column("source_name", sa.String(180), nullable=False),
            sa.Column("model_run_id", sa.Integer(), sa.ForeignKey("ml_model_runs.id", ondelete="SET NULL"), nullable=True),
            sa.Column("model_name", sa.String(120), nullable=False),
            sa.Column("algorithm", sa.String(60), nullable=False),
            sa.Column("data_origin", sa.String(40), nullable=False),
            sa.Column("total_records", sa.Integer(), nullable=False),
            sa.Column("normal_count", sa.Integer(), nullable=False),
            sa.Column("malicious_count", sa.Integer(), nullable=False),
            sa.Column("created_by", sa.String(120), nullable=False),
            sa.Column("owner_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )

    if "prediction_records" not in existing:
        op.create_table(
            "prediction_records",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("batch_id", sa.Integer(), sa.ForeignKey("prediction_batches.id", ondelete="CASCADE"), nullable=True),
            sa.Column("model_run_id", sa.Integer(), sa.ForeignKey("ml_model_runs.id", ondelete="SET NULL"), nullable=True),
            sa.Column("model_name", sa.String(120), nullable=False),
            sa.Column("predicted_label", sa.String(30), nullable=False),
            sa.Column("attack_category", sa.String(80), nullable=False),
            sa.Column("is_malicious", sa.Boolean(), nullable=False),
            sa.Column("confidence", sa.Float(), nullable=True),
            sa.Column("probability_supported", sa.Boolean(), nullable=False),
            sa.Column("class_probabilities_json", sa.Text(), nullable=True),
            sa.Column("src_ip", sa.String(45), nullable=True),
            sa.Column("dst_ip", sa.String(45), nullable=True),
            sa.Column("src_port", sa.Integer(), nullable=True),
            sa.Column("dst_port", sa.Integer(), nullable=True),
            sa.Column("protocol", sa.String(20), nullable=True),
            sa.Column("verification_status", sa.String(30), nullable=False),
            sa.Column("data_origin", sa.String(40), nullable=False),
            sa.Column("owner_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )

    if "generated_reports" not in existing:
        op.create_table(
            "generated_reports",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("title", sa.String(150), nullable=False),
            sa.Column("report_type", sa.String(50), nullable=False),
            sa.Column("summary_text", sa.Text(), nullable=False),
            sa.Column("metrics_json", sa.Text(), nullable=False),
            sa.Column("filters_json", sa.Text(), nullable=True),
            sa.Column("owner_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("created_by", sa.String(120), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )

    if "system_settings" not in existing:
        op.create_table(
            "system_settings",
            sa.Column("key", sa.String(80), primary_key=True),
            sa.Column("value_json", sa.Text(), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )


def downgrade() -> None:
    for tbl in [
        "system_settings",
        "generated_reports",
        "prediction_records",
        "prediction_batches",
        "threat_intel_indicators",
        "mitigation_rules",
        "mitigation_actions",
        "security_alerts",
        "ml_model_runs",
        "datasets",
        "traffic_records",
        "network_links",
        "network_devices",
        "network_topologies",
        "users",
    ]:
        op.drop_table(tbl)
