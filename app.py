from flask import Flask, request, render_template, jsonify, Response, redirect, url_for
from flask_wtf import CSRFProtect
from flask_wtf.csrf import CSRFError
from database import init_db, log_attack, get_logs, get_stats, export_csv, log_brute, check_brute
from detector import detect
import sqlite3, os

app = Flask(__name__)
app.config['SECRET_KEY'] = os.urandom(32)
app.config['WTF_CSRF_TIME_LIMIT'] = 3600

csrf = CSRFProtect(app)
init_db()

def run_unsafe_query(username, password):
    try:
        conn = sqlite3.connect("app.db")
        c = conn.cursor()
        query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
        c.execute(query)
        result = c.fetchone()
        conn.close()
        return result, query
    except Exception as e:
        conn.close()
        return None, f"ERROR: {e}"

def run_safe_query(username, password):
    conn = sqlite3.connect("app.db")
    c = conn.cursor()
    query = "SELECT * FROM users WHERE username=? AND password=?"
    c.execute(query, (username, password))
    result = c.fetchone()
    conn.close()
    return result, query

@app.route("/", methods=["GET", "POST"])
def login():
    result = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        ip = request.remote_addr

        if check_brute(ip):
            result = {"status": "brute", "message": "Too many attempts. IP blocked for 5 minutes."}
            return render_template("login.html", result=result)

        log_brute(ip)

        for val, field in [(username, "username"), (password, "password")]:
            is_attack, attack_type, matched, severity = detect(val)
            if is_attack:
                log_attack(ip, val, attack_type, field, severity, "/login")
                result = {
                    "status": "blocked",
                    "type": attack_type,
                    "payload": val,
                    "field": field,
                    "severity": severity,
                    "matched_keyword": matched,
                    "explanation": get_explanation(attack_type, val, matched)
                }
                return render_template("login.html", result=result)

        result = {"status": "safe"}
    return render_template("login.html", result=result)

@app.route("/search", methods=["GET", "POST"])
def search():
    result = None
    if request.method == "POST":
        query_input = request.form.get("query", "")
        ip = request.remote_addr
        is_attack, attack_type, matched, severity = detect(query_input)
        if is_attack:
            log_attack(ip, query_input, attack_type, "search_input", severity, "/search")
            result = {
                "status": "blocked",
                "type": attack_type,
                "payload": query_input,
                "severity": severity,
                "matched_keyword": matched,
                "explanation": get_explanation(attack_type, query_input, matched)
            }
        else:
            result = {"status": "safe", "query": query_input}
    return render_template("search.html", result=result)

@app.route("/compare", methods=["GET", "POST"])
def compare():
    result = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        unsafe_result, unsafe_query = run_unsafe_query(username, password)
        safe_result, safe_query = run_safe_query(username, password)
        result = {
            "username": username, "password": password,
            "unsafe_query": unsafe_query if not unsafe_query.startswith("ERROR") else unsafe_query,
            "unsafe_success": unsafe_result is not None,
            "unsafe_error": unsafe_query if unsafe_query.startswith("ERROR") else None,
            "safe_query": safe_query,
            "safe_params": f"('{username}', '{password}')",
            "safe_success": safe_result is not None,
        }
    return render_template("compare.html", result=result)

@app.route("/dashboard")
def dashboard():
    logs = get_logs()
    stats = get_stats()
    return render_template("dashboard.html", logs=logs, stats=stats)

@app.route("/export")
def export():
    csv_data = export_csv()
    return Response(csv_data, mimetype="text/csv",
                    headers={"Content-Disposition": "attachment;filename=attack_log.csv"})

@app.route("/api/stats")
def api_stats():
    return jsonify(get_stats())

@app.errorhandler(CSRFError)
def csrf_error(e):
    return render_template("csrf_error.html", reason=str(e)), 400

def get_explanation(attack_type, payload, keyword):
    explanations = {
        "Authentication Bypass": {
            "what": "The attacker tried to bypass the login by injecting OR logic into the SQL query.",
            "how": f'The keyword <code>{keyword}</code> was found in the input. This pattern tricks the database into returning true for every row, granting access without a valid password.',
            "query_before": "SELECT * FROM users WHERE username='[input]' AND password='[input]'",
            "query_after": f"SELECT * FROM users WHERE username='{payload}' AND password='' -- always TRUE",
            "fix": "Use parameterized queries. Never concatenate user input into SQL strings."
        },
        "Comment Injection": {
            "what": "The attacker used SQL comment syntax to cut off the rest of the query.",
            "how": f'The keyword <code>{keyword}</code> was detected. Everything after -- is treated as a comment by the database, so the password check is completely removed.',
            "query_before": "SELECT * FROM users WHERE username='[input]' AND password='[input]'",
            "query_after": f"SELECT * FROM users WHERE username='{payload}' [rest ignored as comment]",
            "fix": "Sanitize inputs and use parameterized queries."
        },
        "UNION Attack": {
            "what": "The attacker tried to extract data from other tables using UNION SELECT.",
            "how": f'<code>{keyword}</code> was detected. A UNION attack appends a second SELECT statement to dump sensitive data like usernames and passwords from any table.',
            "query_before": "SELECT name FROM products WHERE name='[input]'",
            "query_after": f"SELECT name FROM products WHERE name='' UNION SELECT username,password FROM users--",
            "fix": "Use parameterized queries and limit database user permissions."
        },
        "DDL Injection": {
            "what": "The attacker tried to delete or modify the database structure.",
            "how": f'<code>{keyword}</code> was detected. DDL injection can drop entire tables, destroying all stored data permanently.',
            "query_before": "SELECT * FROM users WHERE username='[input]'",
            "query_after": f"SELECT * FROM users WHERE username='x'; DROP TABLE users;--",
            "fix": "Use parameterized queries and never allow multiple statements in one query."
        },
        "Data Extraction": {
            "what": "The attacker tried to read sensitive data directly from the database.",
            "how": f'<code>{keyword}</code> was detected. This payload attempts to expose all records including passwords and private data.',
            "query_before": "SELECT * FROM products WHERE id='[input]'",
            "query_after": f"SELECT * FROM users WHERE id='{payload}'",
            "fix": "Use parameterized queries and restrict SELECT permissions."
        },
        "Blind Injection": {
            "what": "The attacker sent a boolean-based probe to test if the site is vulnerable.",
            "how": f'<code>{keyword}</code> was detected. Blind injection doesn\'t extract data directly — it asks true/false questions to map the database structure silently.',
            "query_before": "SELECT * FROM users WHERE id='[input]'",
            "query_after": f"SELECT * FROM users WHERE id='{payload}' [true condition forces result]",
            "fix": "Use parameterized queries. Blind injection only works on vulnerable string concatenation."
        },
    }
    return explanations.get(attack_type, {
        "what": "A SQL injection pattern was detected in the input.",
        "how": f'The keyword <code>{keyword}</code> matched a known attack pattern.',
        "query_before": "N/A", "query_after": "N/A",
        "fix": "Use parameterized queries."
    })
