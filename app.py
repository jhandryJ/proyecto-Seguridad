from flask import Flask, render_template, request, redirect, url_for, flash, send_file, abort
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, date, timedelta
from functools import wraps
from io import BytesIO
from flask_migrate import Migrate
from datetime import date
from datetime import date
from datetime import datetime, date
import json
import os
import logging
import time
from dotenv import load_dotenv

load_dotenv()

try:


    from zoneinfo import ZoneInfo  # Python 3.9+
except ImportError:
    from pytz import timezone as ZoneInfo

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch

app = Flask(__name__)
app.config['SECRET_KEY'] = 'cambia_esto_por_una_clave_segura'
basedir = os.path.abspath(os.path.dirname(__file__))
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('SQLALCHEMY_DATABASE_URI', 'sqlite:///' + os.path.join(basedir, 'tutores.db'))
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
migrate = Migrate(app, db)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

# Configuración de Logging
LOG_DIR = 'logs'
if not os.path.exists(LOG_DIR):
    os.makedirs(LOG_DIR)

LOG_FILE = os.path.join(LOG_DIR, 'traffic_logs.jsonl')

# Logger personalizado que solo escribe en el archivo sin formato extra
request_logger = logging.getLogger('traffic_logger')
request_logger.setLevel(logging.INFO)
handler = logging.FileHandler(LOG_FILE)
handler.setFormatter(logging.Formatter('%(message)s'))
request_logger.addHandler(handler)

@app.after_request
def log_request(response):
    if request.path.startswith('/static'):
        return response

    log_entry = {
        "timestamp": datetime.now().isoformat(),
        "src_ip": request.remote_addr,
        "dest_url": request.url,
        "method": request.method,
        "status_code": response.status_code,
        "user_agent": request.headers.get('User-Agent'),
        # "body": request.get_data(as_text=True)  # Cuidado con datos sensibles
    }
    request_logger.info(json.dumps(log_entry))
    return response


# Secciones de la base de datos (modelos)
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    name = db.Column(db.String(200))
    password_hash = db.Column(db.String(200), nullable=False)
    role = db.Column(db.String(20), default='user')  # "user" o "admin"
    attendances = db.relationship('Attendance', backref='user', lazy=True)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    @property
    def is_admin(self):
        return self.role == 'admin'



class Attendance(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    date = db.Column(db.Date, nullable=False)
    entry_time = db.Column(db.DateTime, nullable=True)
    exit_time = db.Column(db.DateTime, nullable=True)
    status = db.Column(db.String(50), default="")
    admin_notes = db.Column(db.Text, nullable=True)


class SecurityAlert(db.Model):
    """Modelo para almacenar alertas de seguridad detectadas por GuardiaNet"""
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, nullable=False)
    src_ip = db.Column(db.String(50), nullable=False)
    threat_type = db.Column(db.String(100), nullable=False)
    severity = db.Column(db.String(20), nullable=False)  # CRÍTICO/ALTO/MEDIO/BAJO
    url = db.Column(db.Text, nullable=False)
    method = db.Column(db.String(10), nullable=True)
    status_code = db.Column(db.Integer, nullable=True)
    user_agent = db.Column(db.Text, nullable=True)
    llm_analysis = db.Column(db.Text, nullable=True)  # JSON con análisis completo
    status = db.Column(db.String(20), default='PENDING')  # PENDING/REVIEWED/RESOLVED
    reviewed_by = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    reviewer = db.relationship('User', backref='reviewed_alerts', lazy=True)
    notes = db.Column(db.Text, nullable=True)
    blocked = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.now)
    



# Cargador de usuario de Flask-Login
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


# Decorador personalizado para requerir rol de administrador
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != 'admin':
            
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function


# Función de ayuda para la zona horaria
def now_guayaquil_naive():
    try:
        tz = ZoneInfo('America/Guayaquil')
        return datetime.now(tz).replace(tzinfo=None)
    except Exception:
        return datetime.now()


# Rutas de autenticación
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        name = request.form.get('name', '').strip()
        password = request.form['password']
        
        if request.form['codigo'].strip() != "MVIDAS2025":
            flash("Código de registro incorrecto.", "danger")
            return redirect(url_for('register'))

        if User.query.filter_by(username=username).first():
            flash('El nombre de usuario ya existe.', 'danger')
            return redirect(url_for('register'))

        new_user = User(username=username, name=name, role="user")
        new_user.set_password(password)
        db.session.add(new_user)
        db.session.commit()
        flash('Registrado correctamente. Inicia sesión.', 'success')
        return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            login_user(user)
            return redirect(url_for('index'))
        else:
            flash('Usuario o contraseña inválida.', 'danger')
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('Sesión cerrada.', 'info')
    return redirect(url_for('login'))


# Rutas de asistencia de tutor
@app.route('/')
@login_required
def index():
    if current_user.role == "admin":
        return redirect(url_for('admin_panel'))
    return redirect(url_for('attendance'))

@app.route('/attendance')
@login_required
def attendance():
    today = now_guayaquil_naive().date()
    
    # Obtenemos **todos los registros de hoy**
    todays_records = Attendance.query.filter_by(user_id=current_user.id, date=today).order_by(Attendance.entry_time).all()
    
    # Para la tabla de registros anteriores
    my_records = Attendance.query.filter_by(user_id=current_user.id).order_by(Attendance.date.desc(), Attendance.entry_time.desc()).all()
    
    return render_template('attendance.html', today=today, todays_records=todays_records, my_records=my_records)


@app.route('/record_entry', methods=['POST'])
@login_required
def record_entry():
    now = now_guayaquil_naive()
    today = now.date()

    # Buscamos si hay un registro abierto (ingreso sin salida)
    open_att = Attendance.query.filter_by(user_id=current_user.id, date=today, exit_time=None).first()
    if open_att:
        flash("Tienes un ingreso pendiente sin registrar salida.", "warning")
        return redirect(url_for('attendance'))

    # Crear un nuevo registro
    att = Attendance(user_id=current_user.id, date=today, entry_time=now)
    limite = now.replace(hour=9, minute=30, second=0, microsecond=0)
    if now > limite:
        att.status = "Llamado de atención por atraso"
        flash("Ingreso registrado. ¡Recuerda llegar a tiempo!", "warning")
    else:
        flash("Ingreso registrado.", "success")

    db.session.add(att)
    db.session.commit()
    return redirect(url_for('attendance'))


@app.route('/record_exit', methods=['POST'])
@login_required
def record_exit():
    now = now_guayaquil_naive()
    today = now.date()

    # Buscamos el último registro del día que no tenga salida
    att = Attendance.query.filter_by(user_id=current_user.id, date=today, exit_time=None).order_by(Attendance.entry_time.desc()).first()
    
    if not att:
        flash("No hay un ingreso pendiente para registrar salida.", "danger")
        return redirect(url_for('attendance'))

    att.exit_time = now
    db.session.commit()
    flash("Salida registrada.", "success")
    return redirect(url_for('attendance'))




# Rutas del panel de administrador
@app.route('/admin')
@admin_required
def admin_panel():
    date_str = request.args.get('date')
    selected_date = datetime.strptime(date_str, "%Y-%m-%d").date() if date_str else date.today()
    selected_user_id = request.args.get('user_id', type=int)

    usuarios = User.query.order_by(User.name).all()
    
    attendances_query = Attendance.query.join(User).filter(Attendance.date == selected_date).order_by(User.name)
    if selected_user_id:
        attendances_query = attendances_query.filter(Attendance.user_id == selected_user_id)
    
    attendances = attendances_query.all()
    
    return render_template(
        'admin.html',
        usuarios=usuarios,
        attendances=attendances,
        selected_date=selected_date,
        selected_user_id=selected_user_id
    )

@app.route('/attendance/edit/<int:id>', methods=['GET', 'POST'])
@login_required
def edit_attendance(id):
    registro = Attendance.query.get_or_404(id)
    
    # Seguridad: Solo admin o el propio dueño pueden editar
    if not current_user.is_admin and registro.user_id != current_user.id:
        abort(403)

    if request.method == 'POST':
        registro.date = datetime.strptime(request.form['date'], "%Y-%m-%d").date()
        entry_time_str = request.form['entry_time']
        exit_time_str = request.form['exit_time']
        
        registro.entry_time = datetime.strptime(f"{registro.date} {entry_time_str}", "%Y-%m-%d %H:%M") if entry_time_str else None
        registro.exit_time = datetime.strptime(f"{registro.date} {exit_time_str}", "%Y-%m-%d %H:%M") if exit_time_str else None
        
        # Solo admin puede cambiar estado y notas de admin
        if current_user.is_admin:
            registro.status = request.form['status']
            registro.admin_notes = request.form.get('admin_notes', '')
        
        db.session.commit()
        flash("Registro actualizado correctamente.", "success")
        
        # Redirección inteligente
        if current_user.is_admin:
            return redirect(url_for('admin_panel', date=registro.date.isoformat(), user_id=registro.user_id))
        else:
            return redirect(url_for('attendance'))
        
    return render_template('edit_attendance.html', registro=registro)

@app.route('/attendance/delete/<int:id>', methods=['POST'])
@admin_required
def delete_attendance(id):
    """Elimina un registro de asistencia por su ID."""
    registro = Attendance.query.get_or_404(id)
    db.session.delete(registro)
    db.session.commit()
    flash('Registro eliminado correctamente.', 'success')
    return redirect(url_for('admin_panel', date=registro.date.isoformat()))

@app.route('/admin/pdf')
@admin_required
def admin_pdf():
    # 🔹 Filtros de usuario y fecha
    user_ids_str = request.args.get("user_ids", "")  # IDs separados por coma
    start_date_str = request.args.get("start_date")
    end_date_str = request.args.get("end_date")

    # Convertimos fechas
    start_date = datetime.strptime(start_date_str, "%Y-%m-%d").date() if start_date_str else date.today()
    end_date = datetime.strptime(end_date_str, "%Y-%m-%d").date() if end_date_str else start_date

    # Convertimos IDs a lista de enteros
    user_ids = [int(uid) for uid in user_ids_str.split(",") if uid] if user_ids_str else []

    # Query base
    query = Attendance.query.filter(Attendance.date >= start_date, Attendance.date <= end_date)
    if user_ids:
        query = query.filter(Attendance.user_id.in_(user_ids))
    registros = query.order_by(Attendance.date).all()

    # 🔹 Crear PDF
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter)
    elements = []

    styles = getSampleStyleSheet()
    title_style = styles['Title']
    title_style.alignment = 1
    elements.append(Paragraph("Comedor Vidas en Accion", title_style))

    subtitle_style = styles['Heading2']
    subtitle_style.alignment = 1
    elements.append(Paragraph(f"Reporte de Asistencia: {start_date} a {end_date}", subtitle_style))
    elements.append(Paragraph("<br/>", styles['Normal']))

    cell_text_style = styles['Normal']
    cell_text_style.alignment = 1

    # Tabla de registros detallada
    data = [["Tutor", "Fecha", "Ingreso", "Salida", "Horas", "Estado", "Notas"]]

    horas_totales_por_usuario = {}

    for r in registros:
        entry = r.entry_time.strftime('%H:%M') if r.entry_time else "-"
        exit_ = r.exit_time.strftime('%H:%M') if r.exit_time else "-"
        hours_worked = ((r.exit_time - r.entry_time).total_seconds()/3600) if r.entry_time and r.exit_time else 0

        user_name = r.user.name or r.user.username
        horas_totales_por_usuario[user_name] = horas_totales_por_usuario.get(user_name, 0) + hours_worked

        data.append([
            user_name,
            r.date.strftime("%Y-%m-%d"),
            entry,
            exit_,
            f"{hours_worked:.2f}",
            Paragraph(r.status or "", cell_text_style),
            Paragraph(r.admin_notes or "", cell_text_style)
        ])

    table_col_widths = [1.2*inch, 0.8*inch, 0.6*inch, 0.6*inch, 0.6*inch, 1*inch, 1.5*inch]

    table_style = TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#343a40")),
        ('TEXTCOLOR', (0,0), (-1,0), colors.whitesmoke),
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('GRID', (0,0), (-1,-1), 1, colors.black),
        ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
        ('BOTTOMPADDING', (0,0), (-1,0), 12),
        ('BACKGROUND', (0,1), (-1,-1), colors.white),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
    ])

    table = Table(data, colWidths=table_col_widths)
    table.setStyle(table_style)
    elements.append(table)

    elements.append(Spacer(1, 0.25*inch))

    # Tabla resumen de horas
    elements.append(Paragraph("Resumen de Horas Trabajadas", styles['Heading3']))

    resumen_data = [["Tutor", "Horas Totales"]]
    for user, total_hours in horas_totales_por_usuario.items():
        resumen_data.append([user, f"{total_hours:.2f}"])

    resumen_table = Table(resumen_data)
    resumen_style = TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#343a40")),
        ('TEXTCOLOR', (0,0), (-1,0), colors.whitesmoke),
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('GRID', (0,0), (-1,-1), 1, colors.black),
        ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
        ('BOTTOMPADDING', (0,0), (-1,0), 12),
        ('BACKGROUND', (0,1), (-1,-1), colors.white),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
    ])
    resumen_table.setStyle(resumen_style)
    elements.append(resumen_table)

    # 🔹 Espacio antes de firmas
    elements.append(Spacer(1, 0.5*inch))

    # 🔹 Firmas al final
    firma_data = [
        ["_________________________", "_________________________"],
        ["Firma Director Adrian Gutierres", "Firma Pastor Rodrigo Matailo"]
    ]

    firma_table = Table(firma_data, colWidths=[3*inch, 3*inch], hAlign='CENTER')
    firma_style = TableStyle([
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('FONTNAME', (0,1), (-1,1), 'Helvetica-Bold'),
        ('TOPPADDING', (0,0), (-1,-1), 12),
        ('BOTTOMPADDING', (0,0), (-1,-1), 12),
    ])
    firma_table.setStyle(firma_style)
    elements.append(firma_table)

    # Construir PDF
    doc.build(elements)
    buffer.seek(0)

    return send_file(buffer, as_attachment=True,
                     download_name=f"asistencia_{start_date}_{end_date}.pdf",
                     mimetype="application/pdf")


@app.route('/admin/users')
@login_required
def admin_users():
    if not current_user.is_admin:
        abort(403)
    usuarios = User.query.all()
    return render_template('admin_users.html', usuarios=usuarios, active_tab='users')

@app.route('/admin/users/<int:user_id>/edit', methods=['GET', 'POST'])
@login_required
def edit_user(user_id):
    if not current_user.is_admin:
        abort(403)
        
    user = User.query.get_or_404(user_id)
    
    if request.method == 'POST':
        user.username = request.form['username'].strip()
        user.name = request.form['name'].strip()
        user.role = request.form['role']
        
        password = request.form.get('password')
        if password:
            user.set_password(password)
            
        try:
            db.session.commit()
            flash('Usuario actualizado correctamente', 'success')
            return redirect(url_for('admin_users'))
        except Exception as e:
            db.session.rollback()
            flash(f'Error actualizando usuario: {e}', 'danger')
            
    return render_template('edit_user.html', user=user)


@app.route('/admin/users/new', methods=['GET', 'POST'])
@login_required
def create_user():
    if not current_user.is_admin:
        abort(403)
    
    if request.method == 'POST':
        username = request.form['username'].strip()
        name = request.form['name'].strip()
        password = request.form['password']
        role = request.form['role']
        
        if User.query.filter_by(username=username).first():
            flash('El nombre de usuario ya existe.', 'danger')
            return redirect(url_for('create_user'))
            
        new_user = User(username=username, name=name, role=role)
        new_user.set_password(password)
        
        db.session.add(new_user)
        db.session.commit()
        
        flash('Usuario creado correctamente.', 'success')
        return redirect(url_for('admin_users'))
        
    return render_template('add_user.html')




@app.route('/admin/users/<int:id>/delete', methods=['POST'])
@login_required
def delete_user(id):
    if current_user.role != 'admin':
        flash("No tienes permisos para esta acción.", "danger")
        return redirect(url_for('admin_users'))

    user = User.query.get_or_404(id)

    # Eliminar asistencias asociadas primero
    Attendance.query.filter_by(user_id=user.id).delete()

    db.session.delete(user)
    db.session.commit()
    flash('Usuario y sus asistencias eliminadas correctamente', 'success')
    return redirect(url_for('admin_users'))

  # ajusta a tus imports reales

@app.route('/admin/attendance', methods=['GET'])
@login_required
def admin_attendance():
    if not current_user.is_admin:
        abort(403)

    # ---- Filtros ----
    selected_date = request.args.get('date')
    selected_user_id = request.args.get('user_id', type=int)

    # Traer todos los usuarios
    usuarios = User.query.order_by(User.name).all()

    # Query base
    query = Attendance.query

    # Si se seleccionó fecha, filtramos
    if selected_date:
        try:
            fecha = datetime.strptime(selected_date, '%Y-%m-%d').date()
            query = query.filter(Attendance.date == fecha)
        except ValueError:
            fecha = None
    else:
        fecha = None

    # Si se seleccionó usuario
    if selected_user_id:
        query = query.filter(Attendance.user_id == selected_user_id)

    attendances = query.order_by(Attendance.date.desc()).all()

    return render_template(
        'admin_attendance.html',
        attendances=attendances,
        usuarios=usuarios,
        selected_date=fecha,
        selected_user_id=selected_user_id,
        today=date.today(),          # por si necesitas la fecha de hoy
        active_tab='attendance'
    )




@app.route('/attendance/new', methods=['GET', 'POST'])
@login_required
def new_attendance():
    # Trae usuarios solo si es admin
    usuarios = User.query.order_by(User.name).all() if current_user.is_admin else []
    
    if request.method == 'POST':
        try:
            # Si es admin toma el ID del form, si es user usa su propio ID
            if current_user.is_admin:
                user_id = int(request.form['user_id'])
            else:
                user_id = current_user.id
                
            fecha_str = request.form['date']
            fecha = datetime.strptime(fecha_str, '%Y-%m-%d').date()

            entry_time_str = request.form.get('entry_time')
            exit_time_str = request.form.get('exit_time')
            
            # Campos admin
            status = request.form.get('status') if current_user.is_admin else ""
            notes = request.form.get('admin_notes') if current_user.is_admin else ""

            entry_time = datetime.combine(fecha, datetime.strptime(entry_time_str, '%H:%M').time()) if entry_time_str else None
            exit_time = datetime.combine(fecha, datetime.strptime(exit_time_str, '%H:%M').time()) if exit_time_str else None

            asistencia = Attendance(
                user_id=user_id,
                date=fecha,
                entry_time=entry_time,
                exit_time=exit_time,
                status=status,
                admin_notes=notes
            )

            db.session.add(asistencia)
            db.session.commit()
            flash("Asistencia registrada correctamente.", "success")
            
            if current_user.is_admin:
                return redirect(url_for('admin_panel', date=fecha.isoformat(), selected_user_id=user_id))
            else:
                return redirect(url_for('attendance'))
        
        except Exception as e:
            flash(f"Error al registrar asistencia: {str(e)}", "danger")
            return redirect(url_for('new_attendance'))

    # GET: Formulario
    return render_template('add_attendance.html', usuarios=usuarios, today=date.today())


@app.route('/attendance/hours')
@login_required
def attendance_hours():
    user_id = current_user.id

    today = date.today()
    # Primer día de la semana (lunes)
    start_week = today - timedelta(days=today.weekday())
    # Primer día del mes
    start_month = today.replace(day=1)

    # Horas trabajadas esta semana
    week_records = Attendance.query.filter(
        Attendance.user_id == user_id,
        Attendance.date >= start_week,
        Attendance.entry_time.isnot(None),
        Attendance.exit_time.isnot(None)
    ).all()

    total_hours_week = sum(
        (r.exit_time - r.entry_time).total_seconds()/3600 for r in week_records
    )

    # Horas trabajadas este mes
    month_records = Attendance.query.filter(
        Attendance.user_id == user_id,
        Attendance.date >= start_month,
        Attendance.entry_time.isnot(None),
        Attendance.exit_time.isnot(None)
    ).all()

    total_hours_month = sum(
        (r.exit_time - r.entry_time).total_seconds()/3600 for r in month_records
    )

    return render_template(
        'attendance_hours.html',
        total_hours_week=total_hours_week,
        total_hours_month=total_hours_month,
        week_records=week_records,
        month_records=month_records
    )

@app.route('/admin/attendance/pdf', methods=['GET', 'POST'])
@admin_required
def admin_pdf_window():
    usuarios = User.query.order_by(User.name).all()

    if request.method == 'POST':
        # Tomamos los filtros del formulario
        start_date = request.form.get('start_date')
        end_date = request.form.get('end_date')
        selected_users = request.form.getlist('user_ids')  # puede ser varios IDs

        # Redirigimos a la ruta que genera el PDF real
        return redirect(url_for('admin_pdf',
                                start_date=start_date,
                                end_date=end_date,
                                user_ids=','.join(selected_users)))

    # GET: mostramos el formulario
    return render_template('admin_pdf_window.html', usuarios=usuarios)


# Inicialización de la aplicación

# =========================
# RUTAS DE SEGURIDAD (Dashboard)
# =========================

@app.route('/admin/security')
@admin_required
def security_dashboard():
    """Dashboard de seguridad y alertas"""
    # Filtros
    status_filter = request.args.get('status', 'PENDING')
    severity_filter = request.args.get('severity')
    
    query = SecurityAlert.query
    
    if status_filter != 'ALL':
        query = query.filter(SecurityAlert.status == status_filter)
    
    if severity_filter:
        query = query.filter(SecurityAlert.severity == severity_filter)
    
    # Ordenar por fecha descendente
    alerts = query.order_by(SecurityAlert.timestamp.desc()).all()
    
    # Estadísticas básicas
    stats = {
        'total': SecurityAlert.query.count(),
        'pending': SecurityAlert.query.filter_by(status='PENDING').count(),
        'critical': SecurityAlert.query.filter_by(severity='CRÍTICO').count(),
        'blocked': SecurityAlert.query.filter_by(blocked=True).count()
    }
    
    return render_template('security_dashboard.html', alerts=alerts, stats=stats)


@app.route('/admin/security/resolve/<int:id>', methods=['POST'])
@admin_required
def resolve_alert(id):
    """Marcar alerta como resuelta"""
    alert = SecurityAlert.query.get_or_404(id)
    alert.status = 'RESOLVED'
    alert.reviewed_by = current_user.id
    alert.notes = request.form.get('notes', 'Resuelto desde dashboard')
    
    db.session.commit()
    flash('Alerta marcada como resuelta.', 'success')
    return redirect(url_for('security_dashboard'))


@app.route('/admin/security/block_ip/<int:id>', methods=['POST'])
@admin_required
def block_ip_from_alert(id):
    """Simular bloqueo de IP (marcar en alerta)"""
    alert = SecurityAlert.query.get_or_404(id)
    alert.blocked = True
    alert.notes = (alert.notes or "") + " [IP BLOQUEADA]"
    
    # Aquí se podría agregar lógica real de firewall o bloqueo
    
    db.session.commit()
    flash(f'IP {alert.src_ip} bloqueada correctamente.', 'warning')
    return redirect(url_for('security_dashboard'))


@app.route('/admin/security/simulate_attack', methods=['POST'])
@admin_required
def simulate_attack_web():
    """Genera tráfico malicioso para probar detección"""
    try:
        # Importar generador localmente para evitar problemas de path
        import random
        # Simular escritura en log
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "src_ip": "192.168.1.666",
            "dest_url": "/login?user=admin'--",
            "method": "POST",
            "status_code": 200,
            "user_agent": "EvilScanner/1.0",
            "username": "hacker"
        }
        request_logger.info(json.dumps(log_entry))
        
        flash('Ataque simulado generado (SQL Injection). Revisa el dashboard en unos segundos.', 'info')
    except Exception as e:
        flash(f'Error simulando ataque: {e}', 'danger')
        
    return redirect(url_for('security_dashboard'))


# Inicialización de la aplicación
if __name__ == '__main__':
    # Creación de tablas de la base de datos (solo la primera vez)
    with app.app_context():
        db.create_all()
        # Puedes crear el usuario admin aquí la primera vez si lo necesitas
        # admin_user = User.query.filter_by(role='admin').first()
        # if not admin_user:
        #     admin = User(username='admin', name='Administrador', role='admin')
        #     admin.set_password('tu_contraseña_admin_segura')
        #     db.session.add(admin)
        #     db.session.commit()
        #     print("Usuario administrador creado.")
    app.run(debug=True)