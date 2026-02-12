from app import app, db, SecurityAlert
from datetime import datetime

def check_db():
    print("[*] Checking database connection...")
    with app.app_context():
        # Create tables if they don't exist
        db.create_all()
        print("[✓] db.create_all() executed")
        
        # Check if table exists by trying to query
        try:
            count = SecurityAlert.query.count()
            print(f"[✓] SecurityAlert table exists. Current count: {count}")
            
            # Create a test alert
            alert = SecurityAlert(
                timestamp=datetime.now(),
                src_ip="127.0.0.1",
                threat_type="TEST_VERIFICATION",
                severity="INFO",
                url="/test",
                status="PENDING"
            )
            db.session.add(alert)
            db.session.commit()
            print(f"[✓] Test alert created successfully (ID: {alert.id})")
            
            # Clean up
            db.session.delete(alert)
            db.session.commit()
            print("[✓] Test cleanup completed")
            return True
            
        except Exception as e:
            print(f"[!] Error verifying database: {e}")
            return False

if __name__ == "__main__":
    check_db()
