# Vidas en Acción - Sistema de Gestión de Tutores y Seguridad (GuardiaNet)

Este proyecto es una plataforma integral para la gestión de asistencia de tutores, con un módulo de seguridad avanzado llamado **GuardiaNet** que monitorea el tráfico, detecta amenazas y expone herramientas mediante MCP (Model Context Protocol).

## 🚀 Características Principales

### 1. Gestión de Tutores (Web App)
- **Registro e Inicio de Sesión**: Sistema de autenticación seguro.
- **Control de Asistencia**: Registro de entrada y salida con validación de horarios.
- **Panel de Administración**: Gestión de usuarios, visualización de asistencia, edición de registros.
- **Reportes**: Generación de reportes PDF de asistencia por fechas y usuarios.

### 2. GuardiaNet (Seguridad)
- **Detección de Amenazas**: Análisis heurístico de tráfico HTTP para detectar:
  - SQL Injection
  - XSS (Cross-Site Scripting)
  - Path Traversal
  - Escaneo de Vulnerabilidades
  - Ataques de Fuerza Bruta
  - DDoS (Rate Limiting)
- **Análisis con LLM**: Integración con modelos de lenguaje para validar y explicar ataques complejos.
- **Dashboard de Seguridad**: Visualización de alertas en tiempo real, bloqueo de IPs y resolución de incidentes.

### 3. Servidor MCP
- Exposición de herramientas de seguridad para agentes de IA (listar alertas, ver detalles, estadísticas).

---

## 🛠️ Requisitos Previo

- Python 3.8+
- MySQL Server (Local o Remoto)
- [Recomendado] Entorno virtual (venv)

## 📦 Instalación

1. **Clonar el repositorio**
   ```bash
   git clone https://github.com/jhandryJ/proyecto-Seguridad.git
   
   cd proyecto_tutores/proyecto_tutores
   ```

2. **Crear y activar entorno virtual**
   ```bash
   # Windows
   python -m venv .venv
   .venv\Scripts\activate

   # Linux/Mac
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. **Instalar dependencias**
   ```bash
   pip install -r requirements.txt
   ```

4. **Configurar Variables de Entorno**
   Crea un archivo `.env` en la raíz del proyecto (junto a `app.py`) con el siguiente contenido:
   ```env
   SECRET_KEY=tu_clave_secreta_segura
   SQLALCHEMY_DATABASE_URI=mysql+pymysql://root:root@localhost/tutores
   FLASK_APP=app.py
   FLASK_ENV=development
   LLM_MODE=demo  # Opciones: demo, openai (requiere OPENAI_API_KEY)
   # OPENAI_API_KEY=sk-... (si usas modo openai)
   ```
   *Nota: Ajusta `SQLALCHEMY_DATABASE_URI` con tus credenciales de MySQL.*

5. **Inicializar Base de Datos**
   ```bash
   python init_mysql.py
   ```

6. **Crear Usuario Administrador**
   ```bash
   python create_admin_v2.py
   ```
   Esto creará o reseteara el usuario:
   - **Usuario:** `admin`
   - **Contraseña:** `admin123`

---

## ▶️ Ejecución

El sistema consta de tres componentes que pueden correr simultáneamente.

### 1. Aplicación Web (Panel de Tutores)
Es el núcleo del sistema.
```bash
python app.py
# O usando flask:
# flask run
```
Accede a: `http://127.0.0.1:5000`

### 2. GuardiaNet (Monitor de Seguridad)
Analiza los logs de tráfico en tiempo real y genera alertas.
```bash
python guardia-net/main.py
```
*Debe ejecutarse en una terminal separada.*

### 3. Servidor MCP (Opcional)
Para integración con asistentes de IA.
```bash
python guardia-net/mcp_server.py
```

---

## 🧪 Pruebas y Simulación

Puedes generar tráfico y simular ataques para probar **GuardiaNet**.

1. **Generar Tráfico Normal y Sospechoso (Aleatorio)**
   ```bash
   python generate_traffic.py
   ```

2. **Simular Ataques Específicos**
   ```bash
   python attack_simulation.py
   ```
   Esto lanzará pruebas de SQL Injection y escaneo de vulnerabilidades que deberían ser detectadas inmediatamente por GuardiaNet y aparecer en el Dashboard de Seguridad (`/admin/security`).

3. **Verificar Alertas en Consola**
   ```bash
   python check_alerts.py
   ```

---

## 📂 Estructura del Proyecto

```
proyecto_tutores/
├── app.py                 # Aplicación Flask principal
├── init_mysql.py          # Script de inicialización de DB
├── create_admin_v2.py     # Script para gestionar admin
├── requirements.txt       # Dependencias
├── templates/             # Plantillas HTML (Jinja2)
├── static/                # Archivos estáticos (CSS, JS)
├── logs/                  # Logs de tráfico (traffic_logs.jsonl)
│
└── guardia-net/           # Módulo de Seguridad
    ├── main.py            # Servicio principal de monitoreo
    ├── mcp_server.py      # Servidor MCP
    ├── detector/          # Lógica de detección (threat_detector.py)
    ├── llm/               # Integración con LLM
    └── alerts/            # Gestor de alertas
```

## 🛡️ Notas de Seguridad

- Este proyecto es educativo y demostrativo.
- Las credenciales de base de datos no deben estar hardcodeadas en producción.
- `SECRET_KEY` debe ser única y secreta.
