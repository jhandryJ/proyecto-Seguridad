import os
import json
import time
import subprocess
import sys
from datetime import datetime
from app import app, db, SecurityAlert

# Paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(BASE_DIR, 'logs', 'traffic_logs.jsonl')
GUARDIA_MAIN = os.path.join(BASE_DIR, 'guardia-net', 'main.py')

def run_integration_test():
    print("="*50)
    print("INTEGRATION TEST: Middleware -> Log -> Detector -> DB")
    print("="*50)

    # 1. Clean previous alerts (optional, or just count them)
    with app.app_context():
        initial_count = SecurityAlert.query.count()
        print(f"[*] Initial alert count: {initial_count}")

    # 2. Start GuardiaNet in background
    print(f"[*] Launching GuardiaNet: {GUARDIA_MAIN}")
    # Using python from current env
    process = subprocess.Popen([sys.executable, "-u", GUARDIA_MAIN], 
                               stdout=subprocess.PIPE, 
                               stderr=subprocess.PIPE,
                               cwd=os.path.dirname(GUARDIA_MAIN))
    
    print("[*] GuardiaNet running in background...")
    time.sleep(5) # Wait for init

    # 3. Simulate specific attack log
    attack_log = {
        "timestamp": datetime.now().isoformat(),
        "src_ip": "10.0.0.99",
        "dest_url": "/admin/login?u=' OR '1'='1",
        "method": "POST",
        "status_code": 200,
        "user_agent": "IntegrationTestBot/1.0",
        "username": "attacker"
    }

    print(f"[*] Writing malicious log to: {LOG_FILE}")
    with open(LOG_FILE, 'a', encoding='utf-8') as f:
        f.write(json.dumps(attack_log) + "\n")

    # 4. Wait for processing
    print("[*] Waiting for detection (10s)...")
    time.sleep(10)

    # 5. Check DB
    print("[*] Checking Database for new alert...")
    success = False
    with app.app_context():
        # Look for our specific IP
        alert = SecurityAlert.query.filter_by(src_ip="10.0.0.99", status='PENDING').order_by(SecurityAlert.id.desc()).first()
        
        if alert:
            print(f"[OK] ALERT FOUND! ID: {alert.id}")
            print(f"    Type: {repr(alert.threat_type)}")
            print(f"    Severity: {repr(alert.severity)}")
            success = True
            
            # Clean up
            db.session.delete(alert)
            db.session.commit()
            print("[OK] Test alert cleaned up")
        else:
            print("[!] Alert NOT found in DB.")
            final_count = SecurityAlert.query.count()
            print(f"    Final count: {final_count} (Diff: {final_count - initial_count})")

    # ...
    # 6. Stop GuardiaNet
    print("[*] Stopping GuardiaNet...")
    process.terminate()
    try:
        outs, errs = process.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        outs, errs = process.communicate()
    
    with open("integration_log.txt", "w", encoding="utf-8") as f:
        f.write("--- GuardiaNet STDOUT ---\n")
        if outs: f.write(outs.decode(errors='replace'))
        f.write("\n--- GuardiaNet STDERR ---\n")
        if errs: f.write(errs.decode(errors='replace'))

    if success:
        print("\n[OK] INTEGRATION TEST PASSED")
    else:
        print("\n[FAIL] INTEGRATION TEST FAILED. See integration_log.txt")
        exit(1)

if __name__ == "__main__":
    run_integration_test()
