from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship
from app.database import Base


def utcnow():
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    full_name = Column(String(120), nullable=False)
    email = Column(String(255), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(40), nullable=False, default="analyst")
    organization = Column(String(120), nullable=False, default="NetSentinel Campus Lab")
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class NetworkTopology(Base):
    __tablename__ = "network_topologies"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(120), nullable=False)
    description = Column(Text, nullable=True)
    is_simulated = Column(Boolean, nullable=False, default=True)
    is_demo = Column(Boolean, nullable=False, default=False)
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    created_by = Column(String(120), nullable=False, default="analyst@netsentinel.ai")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class NetworkDevice(Base):
    __tablename__ = "network_devices"

    id = Column(Integer, primary_key=True, index=True)
    topology_id = Column(Integer, ForeignKey("network_topologies.id", ondelete="CASCADE"), nullable=True, index=True)
    name = Column(String(80), nullable=False)
    device_type = Column(String(30), nullable=False)  # controller, router, switch, server, host
    ip_address = Column(String(45), nullable=False)
    mac_address = Column(String(32), nullable=True)
    status = Column(String(20), nullable=False, default="online")  # online, warning, offline, quarantined
    location = Column(String(80), nullable=False, default="Core Rack")
    pos_x = Column(Float, nullable=False, default=200.0)
    pos_y = Column(Float, nullable=False, default=200.0)
    cpu_usage = Column(Float, nullable=False, default=18.0)
    throughput_mbps = Column(Float, nullable=False, default=120.0)
    description = Column(String(255), nullable=True)
    is_simulated = Column(Boolean, nullable=False, default=True)
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class NetworkLink(Base):
    __tablename__ = "network_links"

    id = Column(Integer, primary_key=True, index=True)
    topology_id = Column(Integer, ForeignKey("network_topologies.id", ondelete="CASCADE"), nullable=True, index=True)
    source_device_id = Column(Integer, ForeignKey("network_devices.id", ondelete="CASCADE"), nullable=False)
    target_device_id = Column(Integer, ForeignKey("network_devices.id", ondelete="CASCADE"), nullable=False)
    bandwidth_mbps = Column(Integer, nullable=False, default=1000)
    latency_ms = Column(Float, nullable=False, default=1.4)
    status = Column(String(20), nullable=False, default="active")  # active, congested, degraded, blocked
    link_type = Column(String(30), nullable=False, default="fiber")

    source_device = relationship("NetworkDevice", foreign_keys=[source_device_id])
    target_device = relationship("NetworkDevice", foreign_keys=[target_device_id])


class TrafficRecord(Base):
    __tablename__ = "traffic_records"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    src_ip = Column(String(45), index=True, nullable=False)
    dst_ip = Column(String(45), index=True, nullable=False)
    src_port = Column(Integer, nullable=False)
    dst_port = Column(Integer, nullable=False)
    protocol = Column(String(16), nullable=False)  # TCP, UDP, ICMP, HTTP, DNS, TLS
    packet_count = Column(Integer, nullable=False)
    byte_count = Column(Integer, nullable=False)
    duration_sec = Column(Float, nullable=False)
    avg_packet_size = Column(Float, nullable=False)
    flow_rate_pps = Column(Float, nullable=False, default=0.0)
    flag_syn_count = Column(Integer, nullable=False, default=0)
    label = Column(String(30), nullable=False)  # Normal, Malicious
    attack_category = Column(String(50), nullable=False, default="Benign")
    confidence = Column(Float, nullable=False, default=0.95)
    is_malicious = Column(Boolean, nullable=False, default=False)
    switch_id = Column(String(40), nullable=False, default="OF-SW-01")
    is_demo = Column(Boolean, nullable=False, default=True)


class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)
    title = Column(String(140), nullable=False)
    description = Column(Text, nullable=False)
    severity = Column(String(20), nullable=False, index=True)  # critical, high, medium, low
    status = Column(String(25), nullable=False, default="open")  # open, acknowledged, mitigated, resolved
    attack_category = Column(String(50), nullable=False)
    src_ip = Column(String(45), nullable=False)
    dst_ip = Column(String(45), nullable=False)
    confidence = Column(Float, nullable=False, default=0.91)
    affected_device = Column(String(80), nullable=False, default="OF-SW-01")
    recommended_action = Column(String(120), nullable=False, default="Apply OpenFlow DROP rule")
    is_demo = Column(Boolean, nullable=False, default=True)
    # Prompt 3 extended alert metadata (nullable for backwards compatibility)
    alert_code = Column(String(40), nullable=True, index=True)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, nullable=True)
    protocol = Column(String(20), nullable=True)
    investigation_notes = Column(Text, nullable=True)
    prediction_id = Column(Integer, nullable=True)
    probability_supported = Column(Boolean, nullable=True, default=True)
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=True)


class MitigationAction(Base):
    """Stores manual Cisco IOS ACL generation history, operator confirmations, and outcomes."""
    __tablename__ = "mitigation_actions"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, ForeignKey("security_alerts.id", ondelete="SET NULL"), nullable=True, index=True)
    alert_code = Column(String(40), nullable=True)
    attack_category = Column(String(60), nullable=False)
    src_ip = Column(String(45), nullable=False)
    dst_ip = Column(String(45), nullable=True)
    dst_port = Column(Integer, nullable=True)
    protocol = Column(String(20), nullable=False, default="ip")
    acl_number = Column(Integer, nullable=False, default=101)
    scope = Column(String(30), nullable=False, default="src_to_any")
    router_interface = Column(String(60), nullable=True)
    acl_direction = Column(String(10), nullable=True)  # in | out
    recommended_response = Column(Text, nullable=False)
    acl_config_text = Column(Text, nullable=False)
    rollback_text = Column(Text, nullable=True)
    status = Column(String(30), nullable=False, default="generated")  # generated | manually_applied | verified | rolled_back
    outcome_notes = Column(Text, nullable=True)
    created_by = Column(String(120), nullable=False, default="analyst@netsentinel.ai")
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    applied_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class MitigationRule(Base):
    __tablename__ = "mitigation_rules"

    id = Column(Integer, primary_key=True, index=True)
    rule_name = Column(String(120), nullable=False)
    action = Column(String(30), nullable=False)  # DROP, RATE_LIMIT, QUARANTINE, REDIRECT
    target_ip = Column(String(45), nullable=False)
    target_port = Column(Integer, nullable=True)
    protocol = Column(String(16), nullable=False, default="ANY")
    switch_name = Column(String(80), nullable=False, default="OF-SW-CORE-01")
    priority = Column(Integer, nullable=False, default=100)
    status = Column(String(20), nullable=False, default="active")  # active, paused, expired
    auto_triggered = Column(Boolean, nullable=False, default=False)
    hit_count = Column(Integer, nullable=False, default=0)
    reason = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    is_demo = Column(Boolean, nullable=False, default=True)


class ThreatIntelIndicator(Base):
    __tablename__ = "threat_intel_indicators"

    id = Column(Integer, primary_key=True, index=True)
    indicator_value = Column(String(180), unique=True, nullable=False)
    indicator_type = Column(String(20), nullable=False)  # ip, domain, cidr, hash
    threat_type = Column(String(60), nullable=False)
    severity = Column(String(20), nullable=False)
    confidence = Column(Float, nullable=False, default=0.88)
    source = Column(String(80), nullable=False)
    description = Column(Text, nullable=False)
    tags = Column(String(255), nullable=True)
    status = Column(String(20), nullable=False, default="active")  # active, blocked, monitoring
    first_seen = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    is_demo = Column(Boolean, nullable=False, default=True)


class MLModelRun(Base):
    __tablename__ = "ml_model_runs"

    id = Column(Integer, primary_key=True, index=True)
    model_name = Column(String(100), nullable=False)
    algorithm = Column(String(60), nullable=False)
    version = Column(String(20), nullable=False, default="v1.0")
    accuracy = Column(Float, nullable=False)
    precision_score = Column(Float, nullable=False)
    recall_score = Column(Float, nullable=False)
    f1_score = Column(Float, nullable=False)
    false_positive_rate = Column(Float, nullable=False)
    training_samples = Column(Integer, nullable=False)
    features_used = Column(String(255), nullable=False)
    confusion_matrix_json = Column(Text, nullable=False)
    feature_importance_json = Column(Text, nullable=False)
    is_active = Column(Boolean, nullable=False, default=False)
    trained_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    notes = Column(String(255), nullable=True)
    # Prompt 2 extended real ML pipeline metadata (all nullable for backwards compatibility)
    artifact_filename = Column(String(180), nullable=True)
    model_checksum = Column(String(80), nullable=True)
    dataset_id = Column(Integer, ForeignKey("datasets.id", ondelete="SET NULL"), nullable=True)
    dataset_name = Column(String(180), nullable=True)
    data_source = Column(String(30), nullable=True, default="synthetic_sample")  # uploaded_dataset | synthetic_sample
    training_status = Column(String(30), nullable=True, default="completed")
    supports_probability = Column(Boolean, nullable=True, default=True)
    classification_report_json = Column(Text, nullable=True)
    multiclass_cm_json = Column(Text, nullable=True)
    class_labels_json = Column(Text, nullable=True)
    preprocessing_summary_json = Column(Text, nullable=True)


class Dataset(Base):
    __tablename__ = "datasets"

    id = Column(Integer, primary_key=True, index=True)
    original_filename = Column(String(255), nullable=False)
    stored_filename = Column(String(255), unique=True, nullable=False)
    file_size_bytes = Column(Integer, nullable=False, default=0)
    row_count = Column(Integer, nullable=False, default=0)
    column_count = Column(Integer, nullable=False, default=0)
    columns_json = Column(Text, nullable=False)
    missing_values_json = Column(Text, nullable=False)
    inf_values_count = Column(Integer, nullable=False, default=0)
    duplicate_rows_count = Column(Integer, nullable=False, default=0)
    target_column = Column(String(120), nullable=True)
    selected_features_json = Column(Text, nullable=True)
    label_mapping_json = Column(Text, nullable=True)
    column_mapping_json = Column(Text, nullable=True)
    class_distribution_json = Column(Text, nullable=True)
    normal_count = Column(Integer, nullable=False, default=0)
    malicious_count = Column(Integer, nullable=False, default=0)
    is_cleaned = Column(Boolean, nullable=False, default=False)
    is_sample = Column(Boolean, nullable=False, default=False)
    uploaded_by = Column(String(120), nullable=False, default="analyst@netsentinel.ai")
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class PredictionBatch(Base):
    __tablename__ = "prediction_batches"

    id = Column(Integer, primary_key=True, index=True)
    source_type = Column(String(40), nullable=False)  # manual_flow | uploaded_csv | traffic_records
    source_name = Column(String(180), nullable=False)
    model_run_id = Column(Integer, ForeignKey("ml_model_runs.id", ondelete="SET NULL"), nullable=True)
    model_name = Column(String(120), nullable=False)
    algorithm = Column(String(60), nullable=False)
    data_origin = Column(String(40), nullable=False, default="actual_input")  # actual_input | sample_demo
    total_records = Column(Integer, nullable=False, default=0)
    normal_count = Column(Integer, nullable=False, default=0)
    malicious_count = Column(Integer, nullable=False, default=0)
    created_by = Column(String(120), nullable=False, default="analyst@netsentinel.ai")
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class PredictionRecord(Base):
    __tablename__ = "prediction_records"

    id = Column(Integer, primary_key=True, index=True)
    batch_id = Column(Integer, ForeignKey("prediction_batches.id", ondelete="CASCADE"), nullable=True, index=True)
    model_run_id = Column(Integer, ForeignKey("ml_model_runs.id", ondelete="SET NULL"), nullable=True)
    model_name = Column(String(120), nullable=False)
    predicted_label = Column(String(30), nullable=False)  # Normal | Malicious
    attack_category = Column(String(80), nullable=False)
    is_malicious = Column(Boolean, nullable=False, default=False)
    confidence = Column(Float, nullable=True)  # Null if model doesn't support probabilities
    probability_supported = Column(Boolean, nullable=False, default=True)
    class_probabilities_json = Column(Text, nullable=True)
    src_ip = Column(String(45), nullable=True)
    dst_ip = Column(String(45), nullable=True)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, nullable=True)
    protocol = Column(String(20), nullable=True)
    verification_status = Column(String(30), nullable=False, default="unverified_prediction")  # unverified_prediction | verified_attack | false_positive
    data_origin = Column(String(40), nullable=False, default="actual_input")  # actual_input | sample_demo
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, index=True, nullable=False)


class GeneratedReport(Base):
    __tablename__ = "generated_reports"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(150), nullable=False)
    report_type = Column(String(50), nullable=False)
    summary_text = Column(Text, nullable=False)
    metrics_json = Column(Text, nullable=False)
    filters_json = Column(Text, nullable=True)
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    created_by = Column(String(120), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class SystemSetting(Base):
    __tablename__ = "system_settings"

    key = Column(String(80), primary_key=True)
    value_json = Column(Text, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
