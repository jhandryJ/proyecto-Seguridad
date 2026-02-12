from app import app, db, User

def create_or_reset_admin():
    print("Iniciando gestión de usuario administrador...")
    with app.app_context():
        # Buscar usuario admin
        admin = User.query.filter_by(username='admin').first()
        
        if admin:
            print("Usuario 'admin' encontrado. Reseteando contraseña...")
            admin.set_password('admin123')
            admin.role = 'admin' # Asegurar rol
            db.session.commit()
            print("✅ Contraseña reseteada a: admin123")
        else:
            print("Usuario 'admin' NO encontrado. Creando...")
            admin = User(username='admin', name='Administrador', role='admin')
            admin.set_password('admin123')
            db.session.add(admin)
            db.session.commit()
            print("✅ Usuario creado exitosamente.")
            print("Usuario: admin")
            print("Contraseña: admin123")

if __name__ == "__main__":
    create_or_reset_admin()
