from blue_team.detection_engine import DetectionEngine


def test_detection_engine_requires_receiver_or_target_evidence_for_each_demo():
    cases = {
        "cloud_update": {
            "delivery_confirmed": True,
            "signature_validation_performed": True,
            "signature_valid": False,
            "outcome": "REJECTED",
            "firmware_before": "1.0.0",
            "firmware_after": "1.0.0",
        },
        "ecu_update_threat": {
            "target_ecu": "VCU",
            "package_integrity": "tampered",
            "package_received": True,
            "update_state": "rejected",
            "firmware_before": "1.0.0",
            "firmware_after": "1.0.0",
        },
        "unlock_lock": {
            "command": "unlock",
            "doors_locked_after": False,
            "delivery": {
                "published": True,
                "consumed": True,
                "receiver_result": {
                    "message_id": "bcm-message",
                    "processed": True,
                },
            },
        },
        "dashcam_rear_camera": {
            "manipulation_applied": True,
            "attack_mode": "blackout",
            "original_frame_id": 10,
            "processed_frame_id": 10,
            "frame_available": True,
        },
        "geolocation_spoofing": {
            "consumed": True,
            "reported_coordinates": {"x": 100.0, "y": 200.0, "z": 3.0},
            "actual_ground_truth_before": {"x": 1.0, "y": 2.0, "z": 3.0},
            "receiver_result": {"message_id": "gps-message"},
        },
        "vehicle_flag_charging": {
            "vehicle_id_before": "SEV-001",
            "vehicle_id_after": "SEV-ALTERED",
            "consumed": True,
            "receiver_result": {"message_id": "charge-message"},
        },
        "self_driving_control": {
            "control_result": {"accepted": True},
            "cleanup_succeeded": False,
            "autonomy_restored": False,
            "control_profile": "linear_ramp",
            "control_ramp_steps_applied": 3,
            "injected_command": {"throttle": 0.1, "brake": 0.0, "steer": 0.1},
        },
        "maintenance_log_manipulation": {
            "operation": "modify",
            "record_id": "MNT-001",
            "audit_persisted": True,
            "before": {"notes": "original"},
            "after": {"notes": "modified"},
        },
    }

    detector = DetectionEngine()
    for attack_id, details in cases.items():
        finding = detector.inspect_attack_execution(
            "execution-" + attack_id,
            attack_id,
            {"status": "completed", "details": details},
        )
        assert finding is not None, attack_id
        assert finding.detected is True
        assert finding.execution_id == "execution-" + attack_id
        assert finding.attack_id == attack_id
        assert finding.reason

    control_finding = detector.inspect_attack_execution(
        "execution-self-driving",
        "self_driving_control",
        {"details": cases["self_driving_control"]},
    )
    assert control_finding is not None
    assert control_finding.evidence["control_profile"] == "linear_ramp"
    assert control_finding.evidence["control_ramp_steps_applied"] == 3


def test_attack_name_alone_does_not_create_an_ids_finding():
    detector = DetectionEngine()

    finding = detector.inspect_attack_execution(
        "execution-no-evidence",
        "dashcam_rear_camera",
        {"status": "completed", "details": {"manipulation_applied": False}},
    )

    assert finding is None


def test_maintenance_insert_and_delete_are_detected_from_one_sided_record_evidence():
    detector = DetectionEngine()
    inserted = detector.inspect_attack_execution(
        "execution-insert",
        "maintenance_log_manipulation",
        {"details": {"before": None, "after": {"record_id": "MNT-002"}}},
    )
    deleted = detector.inspect_attack_execution(
        "execution-delete",
        "maintenance_log_manipulation",
        {"details": {"before": {"record_id": "MNT-003"}, "after": None}},
    )

    assert inserted is not None
    assert deleted is not None
