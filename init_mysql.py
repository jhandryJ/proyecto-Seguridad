from app import app, db

def init_db():
    print("Inicializando tablas en MySQL...")
    with app.app_context():
        try:
            db.create_all()
            print("✅ Tablas creadas exitosamente en MySQL.")
        except Exception as e:
            print(f"❌ Error al crear tablas: {e}")

if __name__ == "__main__":
    init_db()
