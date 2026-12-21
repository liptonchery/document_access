import os
import uuid
from datetime import datetime
from functools import wraps

import pandas as pd
from flask import Flask, render_template, redirect, url_for, request, flash, send_from_directory, abort, Response
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "replace-this-key-before-real-deployment")
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + os.path.join(BASE_DIR, "system.db")
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024
app.config["UPLOAD_FOLDER"] = UPLOAD_DIR

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Для доступа необходимо войти в систему."

ROLES = {
    "admin": "Администратор",
    "manager": "Руководитель",
    "approver": "Согласующий сотрудник",
    "user": "Обычный пользователь",
}
STATUSES = {
    "draft": "Черновик",
    "pending": "Отправлен на согласование",
    "review": "На рассмотрении",
    "approved": "Согласован",
    "rejected": "Отклонён",
    "revision": "Возвращён на доработку",
}
LEVELS = {
    "internal": "Для внутреннего использования",
    "confidential": "Конфиденциально",
    "secret": "Строго конфиденциально",
}
ALLOWED_EXTENSIONS = {"pdf", "doc", "docx", "xls", "xlsx", "txt", "csv"}


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    full_name = db.Column(db.String(150), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="user")
    active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class Document(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, default="")
    category = db.Column(db.String(100), default="Общие")
    confidentiality = db.Column(db.String(30), nullable=False, default="internal")
    stored_name = db.Column(db.String(255), nullable=False)
    original_name = db.Column(db.String(255), nullable=False)
    author_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    status = db.Column(db.String(30), nullable=False, default="draft")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    author = db.relationship("User", foreign_keys=[author_id])
    approvals = db.relationship("Approval", backref="document", cascade="all, delete-orphan")
    grants = db.relationship("DocumentGrant", backref="document", cascade="all, delete-orphan")


class Approval(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    document_id = db.Column(db.Integer, db.ForeignKey("document.id"), nullable=False)
    approver_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    decision = db.Column(db.String(20), nullable=False, default="waiting")
    comment = db.Column(db.Text, default="")
    assigned_at = db.Column(db.DateTime, default=datetime.utcnow)
    decided_at = db.Column(db.DateTime)
    approver = db.relationship("User")


class DocumentGrant(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    document_id = db.Column(db.Integer, db.ForeignKey("document.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    can_view = db.Column(db.Boolean, default=True)
    can_download = db.Column(db.Boolean, default=False)
    user = db.relationship("User")


class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    action = db.Column(db.String(100), nullable=False)
    details = db.Column(db.Text, default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    user = db.relationship("User")


# порождающий паттерн Factory Method
class DocumentFactory:
    @staticmethod
    def create(**data):
        return Document(**data, status="draft")


# структурный паттерн Facade: единый интерфейс проверки полномочий
class DocumentAccessFacade:
    @staticmethod
    def can_view(document, user):
        if user.role in ("admin", "manager") or document.author_id == user.id:
            return True
        if Approval.query.filter_by(document_id=document.id, approver_id=user.id).first():
            return True
        return bool(DocumentGrant.query.filter_by(
            document_id=document.id, user_id=user.id, can_view=True).first())

    @staticmethod
    def can_download(document, user):
        if user.role in ("admin", "manager") or document.author_id == user.id:
            return True
        if Approval.query.filter_by(document_id=document.id, approver_id=user.id).first():
            return True
        return bool(DocumentGrant.query.filter_by(
            document_id=document.id, user_id=user.id,
            can_view=True, can_download=True).first())


# поведенческий паттерн Observer: событие аудита обрабатывает наблюдатель
class AuditObserver:
    @staticmethod
    def update(action, details=""):
        db.session.add(AuditLog(
            user_id=current_user.id if current_user.is_authenticated else None,
            action=action, details=details))
        db.session.commit()


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


def audit(action, details=""):
    AuditObserver.update(action, details)


def roles_required(*roles):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if current_user.role not in roles:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


def can_view_document(document):
    return DocumentAccessFacade.can_view(document, current_user)


def can_download_document(document):
    return DocumentAccessFacade.can_download(document, current_user)


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def visible_documents_query():
    if current_user.role in ("admin", "manager"):
        return Document.query
    from sqlalchemy import or_
    approval_ids = db.session.query(Approval.document_id).filter_by(approver_id=current_user.id)
    grant_ids = db.session.query(DocumentGrant.document_id).filter_by(user_id=current_user.id, can_view=True)
    return Document.query.filter(or_(
        Document.author_id == current_user.id,
        Document.id.in_(approval_ids),
        Document.id.in_(grant_ids)
    ))


@app.context_processor
def inject_globals():
    return {
        "ROLES": ROLES,
        "STATUSES": STATUSES,
        "LEVELS": LEVELS,
        "can_download_document": can_download_document,
    }


@app.route("/")
@login_required
def dashboard():
    docs = visible_documents_query().all()
    stats = {
        "total": len(docs),
        "pending": sum(d.status in ("pending", "review") for d in docs),
        "approved": sum(d.status == "approved" for d in docs),
        "rejected": sum(d.status == "rejected" for d in docs),
    }
    waiting = Approval.query.filter_by(approver_id=current_user.id, decision="waiting").count()
    recent = AuditLog.query.order_by(AuditLog.created_at.desc()).limit(8).all() if current_user.role in ("admin", "manager") else []
    return render_template("dashboard.html", stats=stats, waiting=waiting, recent=recent, documents=docs[:8])


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = User.query.filter_by(username=username, active=True).first()
        if user and user.check_password(password):
            login_user(user)
            audit("Вход в систему", f"Пользователь {user.username} авторизовался")
            return redirect(url_for("dashboard"))
        flash("Неверный логин или пароль.", "danger")
    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    audit("Выход из системы", f"Пользователь {current_user.username} завершил сеанс")
    logout_user()
    return redirect(url_for("login"))


@app.route("/documents")
@login_required
def documents():
    query = visible_documents_query()
    search = request.args.get("q", "").strip()
    status = request.args.get("status", "")
    category = request.args.get("category", "")
    if search:
        query = query.filter(Document.title.ilike(f"%{search}%"))
    if status:
        query = query.filter_by(status=status)
    if category:
        query = query.filter_by(category=category)
    docs = query.order_by(Document.created_at.desc()).all()
    categories = [row[0] for row in db.session.query(Document.category).distinct().all()]
    return render_template("documents.html", documents=docs, search=search,
                           selected_status=status, selected_category=category, categories=categories)


@app.route("/documents/upload", methods=["GET", "POST"])
@login_required
def upload_document():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        category = request.form.get("category", "Общие").strip() or "Общие"
        confidentiality = request.form.get("confidentiality", "internal")
        file = request.files.get("file")
        if not title or not file or file.filename == "":
            flash("Укажите название и выберите файл.", "danger")
            return redirect(url_for("upload_document"))
        if confidentiality not in LEVELS:
            abort(400)
        if not allowed_file(file.filename):
            flash("Недопустимый формат файла. Разрешены PDF, DOC/DOCX, XLS/XLSX, TXT и CSV.", "danger")
            return redirect(url_for("upload_document"))
        original = secure_filename(file.filename)
        stored = f"{uuid.uuid4().hex}_{original}"
        file.save(os.path.join(app.config["UPLOAD_FOLDER"], stored))
        doc = DocumentFactory.create(
            title=title, description=description, category=category,
            confidentiality=confidentiality, stored_name=stored,
            original_name=original, author_id=current_user.id
        )
        db.session.add(doc)
        db.session.commit()
        audit("Загрузка документа", f"Документ #{doc.id}: {doc.title}")
        flash("Документ успешно загружен.", "success")
        return redirect(url_for("document_detail", document_id=doc.id))
    return render_template("upload.html")


@app.route("/documents/<int:document_id>")
@login_required
def document_detail(document_id):
    doc = db.get_or_404(Document, document_id)
    if not can_view_document(doc):
        abort(403)
    approvals = Approval.query.filter_by(document_id=doc.id).order_by(Approval.assigned_at).all()
    grants = DocumentGrant.query.filter_by(document_id=doc.id).all()
    my_approval = Approval.query.filter_by(document_id=doc.id, approver_id=current_user.id).first()
    approvers = User.query.filter_by(role="approver", active=True).all()
    grant_users = User.query.filter_by(active=True).all()
    return render_template("document_detail.html", doc=doc, approvals=approvals, grants=grants,
                           my_approval=my_approval, approvers=approvers, grant_users=grant_users)


@app.route("/documents/<int:document_id>/download")
@login_required
def download_document(document_id):
    doc = db.get_or_404(Document, document_id)
    if not can_download_document(doc):
        abort(403)
    audit("Скачивание документа", f"Документ #{doc.id}: {doc.title}")
    return send_from_directory(app.config["UPLOAD_FOLDER"], doc.stored_name,
                               as_attachment=True, download_name=doc.original_name)


@app.route("/documents/<int:document_id>/submit", methods=["POST"])
@login_required
def submit_document(document_id):
    doc = db.get_or_404(Document, document_id)
    if doc.author_id != current_user.id and current_user.role != "admin":
        abort(403)
    ids = []
    for value in request.form.getlist("approver_ids"):
        try:
            ids.append(int(value))
        except ValueError:
            pass
    valid = User.query.filter(User.id.in_(set(ids)), User.role == "approver", User.active.is_(True)).all()
    if not valid:
        flash("Выберите хотя бы одного действующего согласующего сотрудника.", "warning")
        return redirect(url_for("document_detail", document_id=doc.id))
    Approval.query.filter_by(document_id=doc.id).delete()
    for person in valid:
        db.session.add(Approval(document_id=doc.id, approver_id=person.id))
    doc.status = "pending"
    db.session.commit()
    audit("Отправка на согласование", f"Документ #{doc.id}; назначено согласующих: {len(valid)}")
    flash("Документ отправлен на согласование.", "success")
    return redirect(url_for("document_detail", document_id=doc.id))


@app.route("/documents/<int:document_id>/decision", methods=["POST"])
@login_required
def decision(document_id):
    doc = db.get_or_404(Document, document_id)
    approval = Approval.query.filter_by(document_id=doc.id, approver_id=current_user.id).first()
    if not approval or approval.decision != "waiting":
        abort(403)
    choice = request.form.get("decision")
    comment = request.form.get("comment", "").strip()
    if choice not in ("approved", "rejected", "revision"):
        abort(400)
    approval.decision = choice
    approval.comment = comment
    approval.decided_at = datetime.utcnow()
    all_approvals = Approval.query.filter_by(document_id=doc.id).all()
    if choice in ("rejected", "revision"):
        doc.status = choice
    elif all(a.decision == "approved" for a in all_approvals):
        doc.status = "approved"
    else:
        doc.status = "review"
    db.session.commit()
    audit("Решение по документу", f"Документ #{doc.id}: {STATUSES[choice]}; {comment}")
    flash("Решение сохранено.", "success")
    return redirect(url_for("document_detail", document_id=doc.id))


@app.route("/documents/<int:document_id>/grant", methods=["POST"])
@roles_required("admin", "manager")
def grant_access(document_id):
    doc = db.get_or_404(Document, document_id)
    try:
        user_id = int(request.form.get("user_id"))
    except (TypeError, ValueError):
        abort(400)
    user = db.get_or_404(User, user_id)
    grant = DocumentGrant.query.filter_by(document_id=doc.id, user_id=user.id).first()
    if not grant:
        grant = DocumentGrant(document_id=doc.id, user_id=user.id)
        db.session.add(grant)
    grant.can_view = True
    grant.can_download = request.form.get("can_download") == "yes"
    db.session.commit()
    audit("Предоставление доступа", f"Документ #{doc.id}; пользователь {user.username}")
    flash("Доступ предоставлен.", "success")
    return redirect(url_for("document_detail", document_id=doc.id))


@app.route("/documents/<int:document_id>/revoke/<int:grant_id>", methods=["POST"])
@roles_required("admin", "manager")
def revoke_access(document_id, grant_id):
    grant = db.get_or_404(DocumentGrant, grant_id)
    if grant.document_id != document_id:
        abort(404)
    user_id = grant.user_id
    db.session.delete(grant)
    db.session.commit()
    audit("Отзыв доступа", f"Документ #{document_id}; пользователь ID {user_id}")
    flash("Дополнительный доступ отозван.", "success")
    return redirect(url_for("document_detail", document_id=document_id))


@app.route("/admin/users", methods=["GET", "POST"])
@roles_required("admin")
def admin_users():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        full_name = request.form.get("full_name", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "user")
        if not username or not full_name or len(password) < 8 or role not in ROLES:
            flash("Проверьте поля. Пароль должен содержать не менее 8 символов.", "danger")
        elif User.query.filter_by(username=username).first():
            flash("Пользователь с таким логином уже существует.", "danger")
        else:
            user = User(username=username, full_name=full_name, role=role)
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            audit("Создание пользователя", f"{username}; роль: {ROLES[role]}")
            flash("Пользователь создан.", "success")
        return redirect(url_for("admin_users"))
    users = User.query.order_by(User.id).all()
    return render_template("users.html", users=users)


@app.route("/admin/users/<int:user_id>/role", methods=["POST"])
@roles_required("admin")
def change_role(user_id):
    user = db.get_or_404(User, user_id)
    role = request.form.get("role")
    if role not in ROLES:
        abort(400)
    if user.id == current_user.id and role != "admin":
        flash("Нельзя снять роль администратора с собственной учётной записи.", "warning")
    else:
        old_role = user.role
        user.role = role
        db.session.commit()
        audit("Изменение роли", f"{user.username}: {ROLES[old_role]} → {ROLES[role]}")
        flash("Роль пользователя изменена.", "success")
    return redirect(url_for("admin_users"))


@app.route("/admin/users/<int:user_id>/toggle", methods=["POST"])
@roles_required("admin")
def toggle_user(user_id):
    user = db.get_or_404(User, user_id)
    if user.id == current_user.id:
        flash("Нельзя отключить собственную учётную запись.", "warning")
    else:
        user.active = not user.active
        db.session.commit()
        audit("Изменение активности пользователя", f"{user.username}: active={user.active}")
        flash("Статус учётной записи изменён.", "success")
    return redirect(url_for("admin_users"))


@app.route("/audit")
@roles_required("admin", "manager")
def audit_page():
    logs = AuditLog.query.order_by(AuditLog.created_at.desc()).limit(500).all()
    return render_template("audit.html", logs=logs)


@app.route("/reports")
@roles_required("admin", "manager")
def reports():
    logs = AuditLog.query.order_by(AuditLog.created_at.desc()).all()
    # библиотека Pandas используется для подготовки и анализа данных журнала аудита
    rows = [{
        "Дата и время": log.created_at.strftime("%Y-%m-%d %H:%M:%S"),
        "Пользователь": log.user.username if log.user else "Система",
        "Действие": log.action,
        "Подробности": log.details
    } for log in logs]
    df = pd.DataFrame(rows, columns=["Дата и время", "Пользователь", "Действие", "Подробности"])
    action_counts = df["Действие"].value_counts().to_dict() if not df.empty else {}
    user_counts = df["Пользователь"].value_counts().to_dict() if not df.empty else {}
    return render_template("reports.html", total=len(df), action_counts=action_counts,
                           user_counts=user_counts, dataframe=df.head(20).to_dict("records"))


@app.route("/reports/export")
@roles_required("admin", "manager")
def export_report():
    logs = AuditLog.query.order_by(AuditLog.created_at.desc()).all()
    rows = [{
        "Дата и время": log.created_at.strftime("%Y-%m-%d %H:%M:%S"),
        "Пользователь": log.user.username if log.user else "Система",
        "Действие": log.action,
        "Подробности": log.details
    } for log in logs]
    # Валидация входных данных и обработка пустого набора.
    try:
        df = pd.DataFrame(rows, columns=["Дата и время", "Пользователь", "Действие", "Подробности"])
        if df.empty:
            df = pd.DataFrame(columns=["Дата и время", "Пользователь", "Действие", "Подробности"])
        output = df.to_csv(index=False, sep=";", encoding="utf-8-sig")
    except (ValueError, TypeError) as exc:
        abort(500, description=f"Ошибка формирования отчёта: {exc}")
    response = Response(output, mimetype="text/csv; charset=utf-8")
    response.headers["Content-Disposition"] = "attachment; filename=audit_report.csv"
    audit("Экспорт отчёта Pandas", f"Выгружено записей: {len(df)}")
    return response
# REST API: JSON-интерфейс использует ту же авторизацию и модель полномочий
@app.route("/api/documents", methods=["GET"])
@login_required
def api_documents():
    docs = visible_documents_query().order_by(Document.created_at.desc()).all()
    return {"count": len(docs), "items": [{
        "id": d.id, "title": d.title, "category": d.category,
        "confidentiality": d.confidentiality, "status": d.status,
        "author": d.author.username, "created_at": d.created_at.isoformat()
    } for d in docs]}


@app.route("/api/documents/<int:document_id>", methods=["GET"])
@login_required
def api_document_detail(document_id):
    doc = db.get_or_404(Document, document_id)
    if not can_view_document(doc):
        abort(403)
    return {
        "id": doc.id, "title": doc.title, "description": doc.description,
        "category": doc.category, "confidentiality": doc.confidentiality,
        "status": doc.status, "author": doc.author.username,
        "approvals": [{"approver": a.approver.username,
                       "decision": a.decision, "comment": a.comment}
                      for a in doc.approvals]
    }

@app.errorhandler(400)
def bad_request(_error):
    return render_template("error.html", code=400,
                           message="Некорректный запрос или входные данные."), 400

@app.errorhandler(413)
def too_large(_error):
    return render_template("error.html", code=413,
                           message="Размер загружаемого файла превышает 16 МБ."), 413

@app.errorhandler(500)
def server_error(_error):
    db.session.rollback()
    return render_template("error.html", code=500,
                           message="Внутренняя ошибка сервера. Операция отменена."), 500

@app.errorhandler(403)
def forbidden(_error):
    return render_template("error.html", code=403, message="Недостаточно полномочий для выполнения операции."), 403


@app.errorhandler(404)
def not_found(_error):
    return render_template("error.html", code=404, message="Запрашиваемый объект не найден."), 404

def init_database():
    with app.app_context():
        db.create_all()
        if not User.query.filter_by(username="admin").first():
            admin = User(username="admin", full_name="Системный администратор", role="admin")
            admin.set_password("admin12345")
            db.session.add(admin)
            db.session.commit()

if __name__ == "__main__":
    init_database()
    app.run(debug=True)
