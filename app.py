import os
import re
import sqlparse
from flask import Flask, render_template, request, redirect, url_for, flash, session
from werkzeug.utils import secure_filename
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from sqlalchemy.orm import relationship

app = Flask(__name__)
app.secret_key = "your_secret_key"
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///main.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["UPLOAD_FOLDER"] = "uploads"
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

db = SQLAlchemy(app)


# Models with relationships and cascading deletes
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True)
    password = db.Column(db.String(200))
    folders = relationship("Folder", backref="user", cascade="all, delete-orphan")
    files = relationship("SQLFiles", backref="user", cascade="all, delete-orphan")


class Folder(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    files = relationship("SQLFiles", backref="folder", cascade="all, delete-orphan")


class SQLFiles(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(200))
    filetype = db.Column(db.String(20))  # schema or data
    content = db.Column(db.Text)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    folder_id = db.Column(db.Integer, db.ForeignKey("folder.id"), nullable=False)


with app.app_context():
    db.create_all()


def login_required(f):
    @wraps(f)
    def wrap(*args, **kwargs):
        if "user_id" not in session:
            flash("Please login.", "danger")
            return redirect(url_for("login"))
        return f(*args, **kwargs)

    return wrap


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() == "sql"


# Improved SQL parser function: robust INSERT matching, extra debugging
def parse_tables_and_inserts(schema_sql, data_sql):
    tables = {}
    warnings = []
    try:
        sql_script = (schema_sql or "") + "\n" + (data_sql or "")
        statements = sqlparse.split(sql_script)
    except Exception as e:
        warnings.append(f"Failed to parse SQL: {e}")
        return {}, warnings

    create_table_re = re.compile(
        r'CREATE\s+TABLE\s+[`"\[]?(?P<name>\w+)[`"\]]?\s*\((?P<cols>.*?)\)\s*[;)]',
        re.IGNORECASE | re.DOTALL,
    )
    # Even more flexible, allows ; or EOF after VALUES
    insert_into_re = re.compile(
        r'INSERT\s+INTO\s+[`"\[]?(?P<name>\w+)[`"\]]?(?:\s*\((?P<fields>[^)]*)\))?\s*VALUES\s*(?P<values>.*?)(?:;|$)',
        re.IGNORECASE | re.DOTALL,
    )

    def split_multi_values(values_str):
        rows, cur, level, in_quote, quote_char, i = [], "", 0, False, "", 0
        while i < len(values_str):
            c = values_str[i]
            if c in ('"', "'"):
                if not in_quote:
                    in_quote, quote_char = True, c
                elif c == quote_char and values_str[i - 1] != "\\":
                    in_quote = False
            if not in_quote:
                if c == "(":
                    if level == 0:
                        cur = ""
                    level += 1
                elif c == ")":
                    level -= 1
                    if level == 0:
                        rows.append(cur.strip())
                if level > 0 and (c != "(" or len(cur) > 0):
                    cur += c
            else:
                if level > 0:
                    cur += c
            i += 1
        return rows

    def split_row_vals(row):
        vals, cur, in_quote, quote_char, esc = [], "", False, "", False
        for c in row:
            if esc:
                cur += c
                esc = False
            elif c == "\\":
                cur += c
                esc = True
            elif c in ("'", '"'):
                cur += c
                if not in_quote:
                    in_quote, quote_char = True, c
                elif c == quote_char:
                    in_quote = False
            elif c == "," and not in_quote:
                vals.append(cur.strip())
                cur = ""
            else:
                cur += c
        if cur.strip():
            vals.append(cur.strip())
        return vals

    print("STATEMENTS TO PARSE:")
    for s in statements:
        print("---\n", s)

    for stmt in statements:
        stmt = stmt.strip().rstrip(";")
        if not stmt:
            continue
        m = create_table_re.search(stmt)
        if m:
            name = m.group("name")
            cols_raw = m.group("cols")
            cols = []
            for line in cols_raw.splitlines():
                line = line.strip().rstrip(",")
                if not line or line.upper().startswith(
                    ("PRIMARY ", "UNIQUE ", "KEY ", "CONSTRAINT ", "FOREIGN ")
                ):
                    continue
                col_match = re.match(r'[`"\[]?(\w+)[`"\]]?\s+', line)
                if col_match:
                    cols.append(col_match.group(1))
            tables[name] = {"columns": cols, "inserts": []}
            continue
        found_insert = False
        for m in insert_into_re.finditer(stmt):
            found_insert = True
            print(
                "MATCHED INSERT:", m.group(0)
            )  # Debug: show the matched insert statement
            name = m.group("name")
            values_raw = m.group("values").strip()
            row_blobs = split_multi_values(values_raw)
            parsed_rows = [split_row_vals(blob) for blob in row_blobs]
            if name not in tables:
                tables[name] = {"columns": [], "inserts": []}
            tables[name]["inserts"].extend(parsed_rows)
        if not found_insert:
            warn_stmt = stmt.split("\n")[0][:60]
            warnings.append(f"Skipped or unsupported statement: {warn_stmt}...")
    print("FINAL PARSED TABLES:", tables)  # Final debug output
    return tables, warnings


# Routes
@app.route("/")
def home():
    return render_template("home.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        if not username or not password:
            flash("Username and password required.", "danger")
            return redirect(url_for("register"))
        if User.query.filter_by(username=username).first():
            flash("Username exists!", "danger")
            return redirect(url_for("register"))
        hashed = generate_password_hash(password)
        user = User(username=username, password=hashed)
        db.session.add(user)
        db.session.commit()
        flash("Registered! Please log in.", "success")
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        user = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password, password):
            session["user_id"] = user.id
            flash("Logged in!", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid login.", "danger")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out.", "info")
    return redirect(url_for("home"))


@app.route("/dashboard")
@login_required
def dashboard():
    folders = Folder.query.filter_by(user_id=session["user_id"]).all()
    return render_template("dashboard.html", folders=folders)


@app.route("/create_folder", methods=["GET", "POST"])
@login_required
def create_folder():
    if request.method == "POST":
        name = request.form["name"]
        desc = request.form.get("description", "")
        folder = Folder(name=name, description=desc, user_id=session["user_id"])
        db.session.add(folder)
        db.session.commit()
        flash("Folder created!", "success")
        return redirect(url_for("dashboard"))
    return render_template("create_folder.html")


@app.route("/folder/<int:folder_id>")
@login_required
def view_folder(folder_id):
    folder = Folder.query.get_or_404(folder_id)
    if folder.user_id != session["user_id"]:
        flash("Unauthorized", "danger")
        return redirect(url_for("dashboard"))
    schema = SQLFiles.query.filter_by(folder_id=folder.id, filetype="schema").first()
    data = SQLFiles.query.filter_by(folder_id=folder.id, filetype="data").first()
    return render_template("folder_view.html", folder=folder, schema=schema, data=data)


@app.route("/folder/<int:folder_id>/upload", methods=["GET", "POST"])
@login_required
def upload_in_folder(folder_id):
    folder = Folder.query.get_or_404(folder_id)
    if folder.user_id != session["user_id"]:
        flash("Unauthorized", "danger")
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        file = request.files.get("sql_file")
        filetype = request.form.get("filetype")
        if not file or not filetype or not allowed_file(file.filename):
            flash("Must upload .sql file and select type.", "danger")
            return redirect(url_for("upload_in_folder", folder_id=folder_id))
        filename = secure_filename(file.filename)
        content = file.read().decode("utf-8", errors="ignore")
        existing = SQLFiles.query.filter_by(
            user_id=session["user_id"], folder_id=folder_id, filetype=filetype
        ).first()
        if existing:
            existing.filename = filename
            existing.content = content
        else:
            db.session.add(
                SQLFiles(
                    filename=filename,
                    filetype=filetype,
                    content=content,
                    user_id=session["user_id"],
                    folder_id=folder_id,
                )
            )
        db.session.commit()
        flash(f"{filetype.title()} file uploaded.", "success")
        return redirect(url_for("view_folder", folder_id=folder_id))
    schema = SQLFiles.query.filter_by(folder_id=folder.id, filetype="schema").first()
    data = SQLFiles.query.filter_by(folder_id=folder.id, filetype="data").first()
    return render_template("upload.html", folder=folder, schema=schema, data=data)


@app.route("/folder/<int:folder_id>/analyze")
@login_required
def analyze_folder(folder_id):
    folder = Folder.query.get_or_404(folder_id)
    if folder.user_id != session["user_id"]:
        flash("Unauthorized", "danger")
        return redirect(url_for("dashboard"))
    schema = SQLFiles.query.filter_by(folder_id=folder.id, filetype="schema").first()
    data = SQLFiles.query.filter_by(folder_id=folder.id, filetype="data").first()
    print("Schema file content:", schema.content[:300] if schema else "None")
    print("Data file content:", data.content[:300] if data else "None")
    tabledata, warnings = parse_tables_and_inserts(
        schema.content if schema else "", data.content if data else ""
    )
    print("PARSED TABLEDATA:", tabledata)
    print("PARSER WARNINGS:", warnings)
    error = None
    if not tabledata:
        error = "No tables parsed. Check file compatibility."
    return render_template(
        "analyze.html",
        folder=folder,
        schema=schema,
        data=data,
        tabledata=tabledata,
        warnings=warnings,
        error=error,
    )


@app.route("/folder/<int:folder_id>/view_schema")
@login_required
def view_schema_folder(folder_id):
    folder = Folder.query.get_or_404(folder_id)
    if folder.user_id != session["user_id"]:
        flash("Unauthorized", "danger")
        return redirect(url_for("dashboard"))
    schema = SQLFiles.query.filter_by(folder_id=folder.id, filetype="schema").first()
    tabledata, warnings = parse_tables_and_inserts(schema.content if schema else "", "")
    structure = {k: v["columns"] for k, v in tabledata.items()}
    return render_template(
        "view_schema.html",
        folder=folder,
        schema=schema,
        structure=structure,
        warnings=warnings,
    )


@app.route("/folder/<int:folder_id>/delete", methods=["POST"])
@login_required
def delete_folder(folder_id):
    folder = Folder.query.get_or_404(folder_id)
    if folder.user_id != session["user_id"]:
        flash("Unauthorized", "danger")
        return redirect(url_for("dashboard"))
    db.session.delete(folder)
    db.session.commit()
    flash("Folder and files deleted.", "info")
    return redirect(url_for("dashboard"))


@app.route("/file/<int:file_id>/delete", methods=["POST"])
@login_required
def delete_file(file_id):
    file = SQLFiles.query.get_or_404(file_id)
    if file.user_id != session["user_id"]:
        flash("Unauthorized", "danger")
        return redirect(url_for("dashboard"))
    folder_id = file.folder_id
    db.session.delete(file)
    db.session.commit()
    flash(f"File {file.filename} deleted.", "info")
    return redirect(url_for("view_folder", folder_id=folder_id))


@app.route("/contact")
def contact():
    return render_template("contact.html")


if __name__ == "__main__":
    app.run(debug=True)
