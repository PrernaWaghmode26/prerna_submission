"""
Feature Engineering Module for Cyber AI Threat Detection.
Extracts spatial, temporal, velocity, device, and behavioral features from raw LogRow data.
"""

import math
import datetime
import numpy as np
import pandas as pd
from typing import Dict, List, Any

# Coordinate estimates for known locations for geo-velocity calculations
CITY_COORDINATES = {
    "pune, in": (18.5204, 73.8567),
    "mumbai, in": (19.0760, 72.8777),
    "bengaluru, in": (12.9716, 77.5946),
    "new york, us": (40.7128, -74.0060),
    "san francisco, us": (37.7749, -122.4194),
    "london, uk": (51.5074, -0.1278),
    "tokyo, jp": (35.6762, 139.6503),
    "moscow, ru": (55.7558, 37.6173),
    "beijing, cn": (39.9042, 116.4074),
}

AUTH_WEIGHTS = {
    "Password": 0.8,
    "MFA": 0.2,
    "SSO": 0.3,
    "Certificate": 0.1
}

def haversine_distance(coord1: tuple, coord2: tuple) -> float:
    """Calculate distance in kilometers between two lat/lon coordinates."""
    lat1, lon1 = coord1
    lat2, lon2 = coord2
    R = 6371.0 # Earth radius in km
    
    dlat = math.radians(lat2 - lat1)
    dlon = math.radians(lon2 - lon1)
    
    a = math.sin(dlat / 2)**2 + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(dlon / 2)**2
    c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))
    return R * c

class FeatureExtractor:
    def __init__(self):
        # Cache entity baseline stats (last location, last timestamp, usual devices)
        self.entity_history: Dict[str, List[Dict[str, Any]]] = {}

    def get_coordinates(self, location_str: str) -> tuple:
        loc_clean = str(location_str).strip().lower()
        for city, coords in CITY_COORDINATES.items():
            if city in loc_clean:
                return coords
        return (20.0, 78.0) # Default fallback

    def extract_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Transform a DataFrame of raw LogRows into numerical ML features."""
        features_list = []
        
        # Ensure timestamp is datetime
        df["dt"] = pd.to_datetime(df["timestamp"])
        
        for idx, row in df.iterrows():
            entity_id = row["entity_id"]
            dt = row["dt"]
            loc = row["geo_location"]
            device = row["device_fingerprint"]
            auth = row["auth_method"]
            duration = float(row.get("session_duration", 15))
            cmd_seq = str(row.get("command_sequence", ""))
            resource = str(row.get("resource_accessed", ""))
            
            # Temporal features
            hour = dt.hour
            day_of_week = dt.weekday()
            is_off_hours = 1 if (hour < 7 or hour > 20) else 0
            
            # Auth risk score
            auth_risk = AUTH_WEIGHTS.get(auth, 0.5)
            
            # Command sequence features
            cmd_count = len(cmd_seq.split("->"))
            has_failed_auth = 1 if "failed" in cmd_seq.lower() else 0
            has_admin = 1 if any(k in cmd_seq.lower() or k in resource.lower() for k in ["admin", "db_query", "privilege", "dump"]) else 0
            has_exfil = 1 if any(k in cmd_seq.lower() for k in ["download", "fetch_all", "exfil"]) else 0
            
            # Entity history lookups for geo-velocity & device anomaly
            history = self.entity_history.get(entity_id, [])
            
            geo_velocity = 0.0
            is_new_device = 0
            is_new_location = 0
            
            if history:
                last_event = history[-1]
                time_diff_hours = (dt - last_event["dt"]).total_seconds() / 3600.0
                
                # Geo velocity calculation
                curr_coords = self.get_coordinates(loc)
                last_coords = self.get_coordinates(last_event["geo_location"])
                dist_km = haversine_distance(curr_coords, last_coords)
                
                if time_diff_hours > 0.001:
                    geo_velocity = dist_km / time_diff_hours
                else:
                    geo_velocity = dist_km * 60.0 # High penalty if zero time gap
                    
                known_devices = {h["device_fingerprint"] for h in history}
                known_locations = {h["geo_location"] for h in history}
                
                if device not in known_devices:
                    is_new_device = 1
                if loc not in known_locations:
                    is_new_location = 1
            else:
                # Cold start default checks
                if "unknown" in device.lower() or "script" in device.lower():
                    is_new_device = 1
                if any(foreign in loc.lower() for foreign in ["moscow", "beijing", "russia", "china"]):
                    is_new_location = 1

            # Update entity history
            if entity_id not in self.entity_history:
                self.entity_history[entity_id] = []
            self.entity_history[entity_id].append({
                "dt": dt,
                "geo_location": loc,
                "device_fingerprint": device
            })
            
            features_list.append({
                "hour": hour,
                "day_of_week": day_of_week,
                "is_off_hours": is_off_hours,
                "session_duration": duration,
                "auth_risk": auth_risk,
                "cmd_count": cmd_count,
                "has_failed_auth": has_failed_auth,
                "has_admin": has_admin,
                "has_exfil": has_exfil,
                "geo_velocity": min(geo_velocity, 2000.0), # cap at max airplane speed
                "is_new_device": is_new_device,
                "is_new_location": is_new_location
            })
            
        feature_df = pd.DataFrame(features_list)
        return feature_df

# Global feature extractor instance
feature_extractor = FeatureExtractor()
