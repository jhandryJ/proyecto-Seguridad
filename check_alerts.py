from app import app, db, SecurityAlert

def list_alerts():
    print("Consultando alertas en la base de datos...")
    with app.app_context():
        alerts = SecurityAlert.query.all()
        print(f"Total alertas encontradas: {len(alerts)}")
        for a in alerts:
            print(f"ID: {a.id} | IP: {a.src_ip} | Tipo: {a.threat_type} | Estado: {a.status} | Fecha: {a.timestamp}")

if __name__ == "__main__":
    list_alerts()
