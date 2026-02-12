import requests
import time
import random

BASE_URL = "http://127.0.0.1:5000"

def attack_sql_injection_get():
    """
    Envía payloads de SQL Injection en los parámetros de la URL.
    Al ir en la URL (GET), estos quedarán registrados claramente en el campo 'dest_url' del log,
    facilitando que el analizador detecte caracteres sospechosos como comillas simples (').
    """
    payloads = [
        "/?search=' OR '1'='1",
        "/login?redirect=' UNION SELECT null, username, password FROM users--",
        "/attendance?date=2024-01-01'; DROP TABLE users;--"
    ]
    for p in payloads:
        try:
            url = f"{BASE_URL}{p}"
            print(f"[⚡] Lanzando SQL Injection (GET): {p}")
            requests.get(url)
            time.sleep(0.5)
        except requests.exceptions.RequestException:
            pass

def attack_scanning():
    """
    Simula un escaneo de vulnerabilidades buscando archivos sensibles.
    Esto generará múltiples errores 404 (Not Found), lo cual es una señal clara de reconocimiento.
    """
    paths = [
        "/wp-admin",
        "/phpmyadmin",
        "/shell.php",
        "/backup.zip",
        "/.git/config",
        "/api/v1/users"
    ]
    for p in paths:
        try:
            url = f"{BASE_URL}{p}"
            print(f"[🔍] Escaneando ruta sensible: {p}")
            requests.get(url)
            time.sleep(0.5)
        except requests.exceptions.RequestException:
            pass

if __name__ == "__main__":
    print(f"⚠️  INICIANDO SIMULACIÓN DE ATAQUE CONTRA {BASE_URL} ⚠️")
    print("Asegúrate de estar viendo la terminal de 'GuardiaNet' para ver las alertas.")
    print("Presiona Ctrl+C para detener.")
    time.sleep(2)
    
    try:
        while True:
            attack_scanning()
            attack_sql_injection_get()
            print("\n--- ⏳ Esperando ciclo... ---\n")
            time.sleep(3)
    except KeyboardInterrupt:
        print("\n[🛑] Ataque detenido.")
