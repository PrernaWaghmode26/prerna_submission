"""
Synthetic Access Log Generator for Cyber AI Threat Detection.
Generates realistic access logs with injected attack taxonomy for training and evaluation.
"""

import os
import random
import datetime
import pandas as pd
from faker import Faker

fake = Faker()
Faker.seed(42)
random.seed(42)

# Locations and IPs reference maps
LOCATIONS = [
    ("Pune, IN", "103.21.124."),
    ("Mumbai, IN", "115.240.90."),
    ("Bengaluru, IN", "49.207.50."),
    ("New York, US", "198.51.100."),
    ("San Francisco, US", "192.0.2."),
    ("London, UK", "185.86.151."),
    ("Tokyo, JP", "210.140.10."),
    ("Moscow, RU", "95.173.136."),
    ("Beijing, CN", "123.125.71.")
]

RESOURCES = ["HR", "Payroll", "Finance", "GitHub", "Database", "POS_Terminal", "Admin_Panel", "PLC_Gateway", "Telemetry"]
DEVICES = ["Windows-Chrome", "Mac-Safari", "Linux-Firefox", "iOS-App", "Ubuntu-Gateway", "Android-App"]
AUTH_METHODS = ["Password", "MFA", "SSO", "Certificate"]

COMMAND_SEQUENCES = {
    "normal_user": ["login->view->logout", "login->hr->payroll->logout", "login->github->push->logout", "login->view->edit->logout"],
    "service_account": ["connect->fetch_telemetry->disconnect", "auth->sync_db->logout"],
    "edge_device": ["connect->ping->send_metrics->disconnect"],
    "malicious_sequence": [
        "login->admin->db_query->download->logout",
        "login->elevate_privileges->dump_hashes->exfil",
        "connect->scan_ports->pivot->exec->logout"
    ]
}

def generate_entity_profiles(num_users=100, num_service_accounts=20, num_edge_devices=20):
    profiles = {}
    
    # User Entities
    for i in range(1, num_users + 1):
        entity_id = f"U{i:03d}"
        home_loc = random.choice(LOCATIONS[:3]) # Default India locations
        profiles[entity_id] = {
            "entity_type": "user",
            "home_location": home_loc,
            "usual_device": random.choice(DEVICES[:3]),
            "usual_auth": random.choice(["SSO", "MFA", "Password"]),
            "allowed_resources": random.sample(RESOURCES[:5], k=random.randint(2, 4)),
            "active_hours": (8, 19) # 8 AM to 7 PM
        }
        
    # Service Accounts
    for i in range(1, num_service_accounts + 1):
        entity_id = f"SA{i:02d}"
        profiles[entity_id] = {
            "entity_type": "service_account",
            "home_location": LOCATIONS[0],
            "usual_device": "Linux-Server",
            "usual_auth": "Certificate",
            "allowed_resources": ["Database", "Telemetry", "Admin_Panel"],
            "active_hours": (0, 23)
        }
        
    # Edge Devices
    for i in range(1, num_edge_devices + 1):
        entity_id = f"ED{i:02d}"
        profiles[entity_id] = {
            "entity_type": "edge_device",
            "home_location": random.choice(LOCATIONS[:3]),
            "usual_device": "Ubuntu-Gateway",
            "usual_auth": "Certificate",
            "allowed_resources": ["PLC_Gateway", "Telemetry", "POS_Terminal"],
            "active_hours": (0, 23)
        }
        
    return profiles

def generate_logs(num_samples=10000, anomaly_rate=0.04, output_excel="logs.xlsx"):
    profiles = generate_entity_profiles()
    entity_ids = list(profiles.keys())
    
    start_time = datetime.datetime.now() - datetime.timedelta(days=14)
    logs = []
    
    num_anomalies = int(num_samples * anomaly_rate)
    anomaly_indices = set(random.sample(range(num_samples), num_anomalies))
    
    attack_types = [
        "Brute Force",
        "Impossible Travel",
        "Device Spoofing",
        "Credential Stuffing",
        "Lateral Movement",
        "Low-and-Slow Exfiltration",
        "Insider Drift"
    ]
    
    for i in range(num_samples):
        entity_id = random.choice(entity_ids)
        profile = profiles[entity_id]
        
        # Base timestamp
        timestamp = start_time + datetime.timedelta(minutes=random.randint(1, 14 * 24 * 60))
        
        if i not in anomaly_indices:
            # Normal log generation
            loc_name, ip_prefix = profile["home_location"]
            ip = f"{ip_prefix}{random.randint(1, 254)}"
            resource = random.choice(profile["allowed_resources"])
            auth = profile["usual_auth"]
            device = profile["usual_device"]
            duration = random.randint(5, 60)
            
            if profile["entity_type"] == "user":
                cmd_seq = random.choice(COMMAND_SEQUENCES["normal_user"])
            elif profile["entity_type"] == "service_account":
                cmd_seq = random.choice(COMMAND_SEQUENCES["service_account"])
            else:
                cmd_seq = random.choice(COMMAND_SEQUENCES["edge_device"])
                
            label = "normal"
        else:
            # Inject Attack Anomaly
            attack = random.choice(attack_types)
            label = attack
            
            if attack == "Brute Force":
                loc_name, ip_prefix = profile["home_location"]
                ip = f"{ip_prefix}{random.randint(1, 254)}"
                resource = "Admin_Panel"
                auth = "Password"
                device = profile["usual_device"]
                duration = random.randint(1, 3)
                cmd_seq = "login_failed->login_failed->login_failed->logout"
                
            elif attack == "Impossible Travel":
                # Foreign location (e.g. Russia/China)
                loc_name, ip_prefix = random.choice(LOCATIONS[7:])
                ip = f"{ip_prefix}{random.randint(1, 254)}"
                resource = random.choice(profile["allowed_resources"])
                auth = profile["usual_auth"]
                device = profile["usual_device"]
                duration = random.randint(10, 45)
                cmd_seq = random.choice(COMMAND_SEQUENCES["normal_user"])
                
            elif attack == "Device Spoofing":
                loc_name, ip_prefix = profile["home_location"]
                ip = f"{ip_prefix}{random.randint(1, 254)}"
                resource = random.choice(profile["allowed_resources"])
                auth = "Password"
                device = "Unknown-KaliLinux"  # Mismatched fingerprint
                duration = random.randint(15, 90)
                cmd_seq = random.choice(COMMAND_SEQUENCES["normal_user"])
                
            elif attack == "Credential Stuffing":
                loc_name, ip_prefix = LOCATIONS[7] # Single malicious IP block
                ip = f"95.173.136.{random.randint(1, 10)}"
                resource = "HR"
                auth = "Password"
                device = "Automated-Python-Script"
                duration = 1
                cmd_seq = "login_failed->exit"
                
            elif attack == "Lateral Movement":
                loc_name, ip_prefix = profile["home_location"]
                ip = f"{ip_prefix}{random.randint(1, 254)}"
                resource = "Database" # Resource never accessed before
                auth = profile["usual_auth"]
                device = profile["usual_device"]
                duration = random.randint(45, 180)
                cmd_seq = random.choice(COMMAND_SEQUENCES["malicious_sequence"])
                
            elif attack == "Low-and-Slow Exfiltration":
                loc_name, ip_prefix = profile["home_location"]
                ip = f"{ip_prefix}{random.randint(1, 254)}"
                resource = "Finance"
                auth = profile["usual_auth"]
                device = profile["usual_device"]
                duration = random.randint(120, 300) # Long session
                # Off-hours timestamp (2 AM)
                timestamp = timestamp.replace(hour=2, minute=random.randint(0, 59))
                cmd_seq = "login->fetch_all->download_chunk->logout"
                
            elif attack == "Insider Drift":
                loc_name, ip_prefix = profile["home_location"]
                ip = f"{ip_prefix}{random.randint(1, 254)}"
                resource = "Admin_Panel"
                auth = "Password"
                device = profile["usual_device"]
                duration = random.randint(60, 120)
                cmd_seq = "login->view->edit_privileges->logout"

        logs.append({
            "entity_id": entity_id,
            "entity_type": profile["entity_type"],
            "timestamp": timestamp.isoformat(),
            "source_ip": ip,
            "geo_location": loc_name,
            "resource_accessed": resource,
            "auth_method": auth,
            "session_duration": duration,
            "command_sequence": cmd_seq,
            "device_fingerprint": device,
            "label": label
        })
        
    df = pd.DataFrame(logs)
    
    # Sort chronologically
    df = df.sort_values(by="timestamp").reset_index(drop=True)
    
    # Save to Excel
    os.makedirs(os.path.dirname(output_excel) if os.path.dirname(output_excel) else ".", exist_ok=True)
    df.to_excel(output_excel, index=False)
    print(f"[+] Successfully generated {len(df)} synthetic logs in '{output_excel}'.")
    print(f"[+] Total attack anomalies injected: {num_anomalies}")
    print(df['label'].value_counts())
    return df

if __name__ == "__main__":
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    target_excel = os.path.join(base_dir, "data", "logs.xlsx")
    generate_logs(num_samples=5000, anomaly_rate=0.05, output_excel=target_excel)

