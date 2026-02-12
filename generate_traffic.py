import requests
import time
import random

BASE_URL = "http://127.0.0.1:5000"

def login(session, username, password):
    url = f"{BASE_URL}/login"
    data = {'username': username, 'password': password}
    try:
        response = session.post(url, data=data)
        print(f"[*] Login attempt {username}: {response.status_code}")
        return response
    except requests.exceptions.ConnectionError:
        print("[!] Connection failed. Is the server running?")
        return None

def normal_traffic():
    session = requests.Session()
    # Attempt login with some plausible credentials
    # Note: These might fail if users don't exist, which is fine for generating 401/302 traffic
    users = [("admin", "admin"), ("test", "test"), ("user1", "password")]
    u, p = random.choice(users)
    
    login(session, u, p)
    
    # Access some pages
    pages = ["/", "/attendance", "/attendance/hours"]
    for page in pages:
        try:
            res = session.get(f"{BASE_URL}{page}")
            print(f"[*] Visited {page}: {res.status_code}")
            time.sleep(random.uniform(0.5, 1.5))
        except:
            pass

def suspicious_traffic():
    # SQL Injection attempt
    payloads = ["' OR '1'='1", "admin' --", "UNION SELECT 1,2,3--"]
    for p in payloads:
        try:
            res = requests.post(f"{BASE_URL}/login", data={'username': p, 'password': 'password'})
            print(f"[!] SQL Injection attempted: {res.status_code}")
        except:
            pass
    
    # Scanning for sensitive files
    scan_paths = ["/admin/config", "/.env", "/backup.sql", "/shell.php", "/wp-admin"]
    for path in scan_paths:
        try:
            res = requests.get(f"{BASE_URL}{path}")
            print(f"[!] Scanning {path}: {res.status_code}")
        except:
            pass

if __name__ == "__main__":
    print(f"Starting traffic generation to {BASE_URL}...")
    print("Ensure the Flask app is running on another terminal.")
    print("Press Ctrl+C to stop.")
    try:
        while True:
            # 70% normal, 30% suspicious
            if random.random() < 0.7:
                normal_traffic()
            else:
                suspicious_traffic()
            time.sleep(2)
    except KeyboardInterrupt:
        print("\nStopped.")
