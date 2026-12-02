
from __future__ import annotations
from backend.baseline import BaselineRule
from backend.detection import DetectionRule, RuleCondition

def seed_default_rules(orchestrator) -> None:
    if len(orchestrator.detection_store.list()) == 0:
        orchestrator.detection_store.create(DetectionRule(name="Failed Login Attempts", event_type="Any", conditions=[RuleCondition("failed_login_count", "greater_than", 2)], severity="low", time_window_minutes=20, enabled=True))
        orchestrator.detection_store.create(DetectionRule(name="Network Scan Detected", event_type="Any", conditions=[RuleCondition("action", "equal_to", "network_scan")], severity="low", time_window_minutes=20, enabled=True))
        orchestrator.detection_store.create(DetectionRule(name="PowerShell Execution Rule", event_type="Any", conditions=[RuleCondition("process_name", "contains", "powershell")], severity="medium", time_window_minutes=20, enabled=True))
        orchestrator.detection_store.create(DetectionRule(name="Suspicious File Access", event_type="Any", conditions=[RuleCondition("action", "equal_to", "sensitive_file_access")], severity="medium", time_window_minutes=20, enabled=True))
        orchestrator.detection_store.create(DetectionRule(name="Brute Force Detection", event_type="Any", logic="AND", conditions=[RuleCondition("failed_login_count", "greater_than", 4), RuleCondition("action", "equal_to", "login_success")], severity="high", time_window_minutes=20, enabled=True))
        orchestrator.detection_store.create(DetectionRule(name="Privilege Escalation Attempt", event_type="Any", conditions=[RuleCondition("action", "equal_to", "privilege_escalation")], severity="high", time_window_minutes=20, enabled=True))
        orchestrator.detection_store.create(DetectionRule(name="Malicious IP Attack", event_type="Any", conditions=[RuleCondition("source_ip", "starts_with", "185.220.101")], severity="critical", time_window_minutes=20, enabled=True))
        orchestrator.detection_store.create(DetectionRule(name="Data Exfiltration Pattern", event_type="Any", conditions=[RuleCondition("action", "equal_to", "data_exfiltration")], severity="critical", time_window_minutes=20, enabled=True))
        orchestrator.detection_store.create(DetectionRule(name="Ransomware Activity", event_type="Any", conditions=[RuleCondition("action", "equal_to", "mass_file_encryption")], severity="critical", time_window_minutes=20, enabled=True))

    if len(orchestrator.baseline_store.list()) == 0:
        orchestrator.baseline_store.create(BaselineRule(name="Normal Failed Logins", baseline_type="failed_login_count", event_type="Authentication", normal_min=0, normal_max=2, alert_threshold=4, severity="medium", window_minutes=20, enabled=True))
        orchestrator.baseline_store.create(BaselineRule(name="No Executable Activity", baseline_type="executable_activity", event_type="Any", normal_max=0, alert_threshold=0, severity="high", window_minutes=20, enabled=True))
