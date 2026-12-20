from datetime import datetime
from typing import Any, Optional
from pydantic import BaseModel, ConfigDict, EmailStr, Field


# ---------- Auth ----------
class UserRegister(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(..., min_length=6, max_length=128)
    organization: Optional[str] = Field(default="NetSentinel Campus Lab", max_length=120)


class UserLogin(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    full_name: str
    email: str
    role: str
    organization: str
    is_active: bool
    created_at: datetime


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class ProfileUpdateRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=120)
    organization: str = Field(..., min_length=2, max_length=120)


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(..., min_length=1)
    new_password: str = Field(..., min_length=6, max_length=128)


# ---------- Topology ----------
class NetworkTopologyCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    description: Optional[str] = Field(default=None, max_length=500)
    clone_from_topology_id: Optional[int] = None


class NetworkTopologyUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    description: Optional[str] = Field(default=None, max_length=500)


class NetworkDeviceCreate(BaseModel):
    topology_id: Optional[int] = None
    name: str = Field(..., min_length=2, max_length=80)
    device_type: str = Field(..., pattern="^(controller|router|switch|server|host)$")
    ip_address: str = Field(..., min_length=7, max_length=45)
    mac_address: Optional[str] = Field(default=None, max_length=32)
    status: str = Field(default="online", pattern="^(online|warning|offline|quarantined)$")
    location: str = Field(default="Campus Edge", max_length=80)
    pos_x: float = Field(default=320.0, ge=20.0, le=1200.0)
    pos_y: float = Field(default=240.0, ge=20.0, le=700.0)
    cpu_usage: float = Field(default=22.0, ge=0.0, le=100.0)
    throughput_mbps: float = Field(default=150.0, ge=0.0)
    description: Optional[str] = Field(default=None, max_length=255)


class NetworkDeviceUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=80)
    device_type: Optional[str] = Field(default=None, pattern="^(controller|router|switch|server|host)$")
    ip_address: Optional[str] = Field(default=None, min_length=7, max_length=45)
    mac_address: Optional[str] = Field(default=None, max_length=32)
    status: Optional[str] = Field(default=None, pattern="^(online|warning|offline|quarantined)$")
    location: Optional[str] = Field(default=None, max_length=80)
    pos_x: Optional[float] = Field(default=None, ge=20.0, le=1200.0)
    pos_y: Optional[float] = Field(default=None, ge=20.0, le=700.0)
    cpu_usage: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    throughput_mbps: Optional[float] = Field(default=None, ge=0.0)
    description: Optional[str] = Field(default=None, max_length=255)


class NetworkDeviceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    device_type: str
    ip_address: str
    mac_address: Optional[str]
    status: str
    location: str
    pos_x: float
    pos_y: float
    cpu_usage: float
    throughput_mbps: float
    description: Optional[str]
    is_simulated: bool
    created_at: datetime


class NetworkLinkCreate(BaseModel):
    topology_id: Optional[int] = None
    source_device_id: int
    target_device_id: int
    bandwidth_mbps: int = Field(default=1000, ge=10, le=100000)
    latency_ms: float = Field(default=1.5, ge=0.1, le=500.0)
    status: str = Field(default="active", pattern="^(active|congested|degraded|blocked)$")
    link_type: str = Field(default="fiber", max_length=30)


class NetworkLinkOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    source_device_id: int
    target_device_id: int
    bandwidth_mbps: int
    latency_ms: float
    status: str
    link_type: str


# ---------- Traffic & AI Detection ----------
class TrafficRecordOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    packet_count: int
    byte_count: int
    duration_sec: float
    avg_packet_size: float
    flow_rate_pps: float
    flag_syn_count: int
    label: str
    attack_category: str
    confidence: float
    is_malicious: bool
    switch_id: str
    is_demo: bool


class FlowPredictionRequest(BaseModel):
    src_ip: str = Field(..., min_length=7, max_length=45)
    dst_ip: str = Field(..., min_length=7, max_length=45)
    src_port: int = Field(..., ge=1, le=65535)
    dst_port: int = Field(..., ge=1, le=65535)
    protocol: str = Field(..., pattern="^(TCP|UDP|ICMP|HTTP|DNS|TLS)$")
    packet_count: int = Field(..., ge=1, le=10000000)
    byte_count: int = Field(..., ge=1, le=1000000000)
    duration_sec: float = Field(..., gt=0.0, le=86400.0)
    flag_syn_count: int = Field(default=0, ge=0, le=1000000)
    switch_id: str = Field(default="OF-SW-CORE-01", max_length=40)
    auto_mitigate: bool = Field(default=False)


# ---------- Alerts ----------
class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    alert_code: Optional[str] = None
    timestamp: datetime
    title: str
    description: str
    severity: str
    status: str
    attack_category: str
    src_ip: str
    dst_ip: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    confidence: Optional[float] = None
    probability_supported: Optional[bool] = True
    affected_device: str
    recommended_action: str
    investigation_notes: Optional[str] = None
    prediction_id: Optional[int] = None
    is_demo: bool


class AlertStatusUpdate(BaseModel):
    status: Optional[str] = Field(
        default=None,
        pattern="^(new|investigating|resolved|false_positive|open|acknowledged|mitigated)$",
    )
    investigation_notes: Optional[str] = Field(default=None, max_length=2000)


class SeverityRulesUpdate(BaseModel):
    escalation_confidence_threshold: Optional[float] = Field(default=None, ge=0.5, le=0.99)
    category_severity: Optional[dict[str, str]] = None
    recommended_responses: Optional[dict[str, str]] = None


class CiscoACLGenerateRequest(BaseModel):
    alert_id: Optional[int] = None
    attack_category: str = Field(default="DDoS", max_length=60)
    src_ip: str = Field(..., min_length=7, max_length=45)
    dst_ip: Optional[str] = Field(default=None, max_length=45)
    dst_port: Optional[int] = Field(default=None, ge=1, le=65535)
    protocol: str = Field(default="ip", max_length=20)
    acl_number: int = Field(default=101, ge=100, le=199)
    scope: str = Field(default="src_to_any", pattern="^(src_to_any|src_to_dst|src_to_dst_port)$")
    router_interface: Optional[str] = Field(default=None, max_length=60)
    acl_direction: Optional[str] = Field(default=None, pattern="^(in|out)$")
    add_log: bool = Field(default=True)
    save_to_history: bool = Field(default=True)


class MitigationActionStatusUpdate(BaseModel):
    status: str = Field(..., pattern="^(generated|manually_applied|verified|rolled_back)$")
    outcome_notes: Optional[str] = Field(default=None, max_length=1500)


# ---------- Mitigation ----------
class MitigationRuleCreate(BaseModel):
    rule_name: str = Field(..., min_length=3, max_length=120)
    action: str = Field(..., pattern="^(DROP|RATE_LIMIT|QUARANTINE|REDIRECT)$")
    target_ip: str = Field(..., min_length=7, max_length=45)
    target_port: Optional[int] = Field(default=None, ge=1, le=65535)
    protocol: str = Field(default="ANY", pattern="^(ANY|TCP|UDP|ICMP|HTTP|DNS|TLS)$")
    switch_name: str = Field(default="OF-SW-CORE-01", max_length=80)
    priority: int = Field(default=100, ge=1, le=65535)
    reason: Optional[str] = Field(default=None, max_length=255)


class MitigationRuleUpdate(BaseModel):
    status: str = Field(..., pattern="^(active|paused|expired)$")


class MitigationRuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    rule_name: str
    action: str
    target_ip: str
    target_port: Optional[int]
    protocol: str
    switch_name: str
    priority: int
    status: str
    auto_triggered: bool
    hit_count: int
    reason: Optional[str]
    created_at: datetime
    is_demo: bool


# ---------- Threat Intelligence ----------
class ThreatIntelCreate(BaseModel):
    indicator_value: str = Field(..., min_length=3, max_length=180)
    indicator_type: str = Field(..., pattern="^(ip|domain|cidr|hash)$")
    threat_type: str = Field(..., min_length=2, max_length=60)
    severity: str = Field(..., pattern="^(critical|high|medium|low)$")
    confidence: float = Field(default=0.85, ge=0.1, le=1.0)
    source: str = Field(default="Manual Analyst Entry", max_length=80)
    description: str = Field(..., min_length=5, max_length=500)
    tags: Optional[str] = Field(default=None, max_length=255)


class ThreatIntelUpdate(BaseModel):
    status: str = Field(..., pattern="^(active|blocked|monitoring)$")


class ThreatIntelOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    indicator_value: str
    indicator_type: str
    threat_type: str
    severity: str
    confidence: float
    source: str
    description: str
    tags: Optional[str]
    status: str
    first_seen: datetime
    is_demo: bool


# ---------- ML Lab ----------
class MLTrainRequest(BaseModel):
    algorithm: str = Field(
        default="random_forest",
        pattern="^(random_forest|extra_trees|decision_tree|logistic_regression)$",
    )
    model_name: Optional[str] = Field(default=None, max_length=100)
    sample_size: int = Field(default=1200, ge=300, le=5000)
    dataset_id: Optional[int] = None
    target_column: Optional[str] = Field(default=None, max_length=120)
    selected_features: Optional[list[str]] = None
    label_mapping: Optional[dict[str, str]] = None
    test_size: float = Field(default=0.25, ge=0.1, le=0.4)
    missing_strategy: str = Field(default="median", pattern="^(median|mean|most_frequent|drop)$")
    drop_duplicates: bool = Field(default=True)
    handle_infinite: bool = Field(default=True)
    use_scaling: Optional[bool] = None
    max_rows: int = Field(default=25000, ge=200, le=50000)
    binary_only: bool = Field(default=False)


# ---------- Datasets ----------
class DatasetConfigureRequest(BaseModel):
    target_column: str = Field(..., min_length=1, max_length=120)
    selected_features: Optional[list[str]] = None
    column_mapping: Optional[dict[str, str]] = None
    label_mapping: Optional[dict[str, str]] = None


class DatasetCleanRequest(BaseModel):
    remove_duplicates: bool = Field(default=True)
    handle_infinite: bool = Field(default=True)
    missing_strategy: str = Field(default="median", pattern="^(median|mean|zero|drop)$")


class PredictionVerificationUpdate(BaseModel):
    verification_status: str = Field(
        ..., pattern="^(unverified_prediction|verified_attack|false_positive)$"
    )


# ---------- Reports ----------
class ReportCreateRequest(BaseModel):
    title: str = Field(..., min_length=4, max_length=150)
    report_type: str = Field(
        default="executive_summary",
        pattern="^(executive_summary|incident_digest|ml_performance|sdn_mitigation)$",
    )
    date_from: Optional[str] = Field(default=None, max_length=32)
    date_to: Optional[str] = Field(default=None, max_length=32)
    attack_category: Optional[str] = Field(default=None, max_length=80)


# ---------- Settings ----------
class SettingsUpdate(BaseModel):
    values: dict[str, Any]
