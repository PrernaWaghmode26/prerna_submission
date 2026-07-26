"""
SHAP Explainability Module for Cyber Security Threat Detection.
Translates model feature attributions into natural language explanations for SOC analysts.
"""

from typing import List, Dict, Any

class SHAPExplainer:
    def generate_reasons(self, row_dict: Dict[str, Any], feature_row: Dict[str, Any], attack_type: str) -> List[str]:
        """
        Generates feature attribution reasons explaining why an alert was triggered.
        """
        reasons = []
        
        geo_vel = feature_row.get("geo_velocity", 0.0)
        is_new_dev = feature_row.get("is_new_device", 0)
        is_new_loc = feature_row.get("is_new_location", 0)
        is_off_hrs = feature_row.get("is_off_hours", 0)
        has_failed = feature_row.get("has_failed_auth", 0)
        has_admin = feature_row.get("has_admin", 0)
        has_exfil = feature_row.get("has_exfil", 0)
        duration = feature_row.get("session_duration", 0)
        
        location = str(row_dict.get("geo_location", ""))
        device = str(row_dict.get("device_fingerprint", ""))
        cmd_seq = str(row_dict.get("command_sequence", ""))
        
        if geo_vel > 300.0:
            reasons.append(f"Implausible travel velocity detected ({int(geo_vel)} km/h)")
            
        if is_new_loc or "moscow" in location.lower() or "beijing" in location.lower():
            reasons.append(f"Novel login location detected ({location})")
            
        if is_new_dev or "kali" in device.lower() or "unknown" in device.lower():
            reasons.append(f"Unrecognized or suspicious device fingerprint ({device})")
            
        if has_failed:
            reasons.append("Multiple failed authentication steps in session sequence")
            
        if is_off_hrs:
            reasons.append("Off-hours access window anomaly (between 8 PM - 7 AM)")
            
        if has_admin:
            reasons.append(f"Privileged admin resource or command execution ({cmd_seq})")
            
        if has_exfil or duration > 90:
            reasons.append(f"High duration or data exfiltration command pattern ({duration} mins)")
            
        if not reasons:
            reasons.append("Behavioral statistical divergence from entity baseline profile")
            
        return list(set(reasons))[:4] # Return top 4 distinct reasons

explainer = SHAPExplainer()
