"""Locally simulated SecureEV attack modules."""

from red_team.attacks.cloud_update import CloudUpdateAttack
from red_team.attacks.ecu_update_threat import ECUUpdateThreatAttack
from red_team.attacks.unlock_lock import UnlockLockAttack
from red_team.attacks.geolocation_spoofing import GeolocationSpoofingAttack
from red_team.attacks.vehicle_flag_charging import VehicleFlagChargingAttack
from red_team.attacks.dashcam_rear_camera import DashCamRearCameraAttack
from red_team.attacks.self_driving_control import SelfDrivingControlAttack
from red_team.attacks.maintenance_log_manipulation import MaintenanceLogManipulationAttack

__all__ = ["CloudUpdateAttack", "ECUUpdateThreatAttack", "UnlockLockAttack", "GeolocationSpoofingAttack", "VehicleFlagChargingAttack", "DashCamRearCameraAttack", "SelfDrivingControlAttack", "MaintenanceLogManipulationAttack"]
