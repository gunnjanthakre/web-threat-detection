import sqlite3, csv, io

DB = "app.db"

def init_db():
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY, username TEXT, password TEXT)""")
    c.execute("""CREATE TABLE IF NOT EXISTS attack_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT, payload TEXT, attack_type TEXT, field TEXT, severity TEXT, page TEXT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP)""")
    c.execute("""CREATE TABLE IF NOT EXISTS brute_force (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT, timestamp DATETIME DEFAULT CURRENT_TIMESTAMP)""")
    c.execute("INSERT OR IGNORE INTO users VALUES (1,'admin','admin123')")
    c.execute("INSERT OR IGNORE INTO users VALUES (2,'john','pass456')")
    conn.commit(); conn.close()

def log_attack(ip, payload, attack_type, field, severity, page="/"):
    conn = sqlite3.connect(DB)
    conn.execute("INSERT INTO attack_log (ip,payload,attack_type,field,severity,page) VALUES (?,?,?,?,?,?)",
                 (ip, payload, attack_type, field, severity, page))
    conn.commit(); conn.close()

def log_brute(ip):
    conn = sqlite3.connect(DB)
    conn.execute("INSERT INTO brute_force (ip) VALUES (?)", (ip,))
    conn.commit(); conn.close()

def check_brute(ip):
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM brute_force WHERE ip=? AND timestamp > datetime('now','-5 minutes')", (ip,))
    count = c.fetchone()[0]; conn.close()
    return count >= 5

def get_logs():
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("SELECT id,ip,payload,attack_type,field,severity,page,timestamp FROM attack_log ORDER BY id DESC LIMIT 100")
    rows = c.fetchall(); conn.close()
    return rows

def get_stats():
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM attack_log")
    total = c.fetchone()[0]
    c.execute("SELECT attack_type, COUNT(*) FROM attack_log GROUP BY attack_type")
    by_type = c.fetchall()
    c.execute("SELECT ip, COUNT(*) as cnt FROM attack_log GROUP BY ip ORDER BY cnt DESC LIMIT 5")
    top_ips = c.fetchall()
    c.execute("SELECT severity, COUNT(*) FROM attack_log GROUP BY severity")
    by_severity = c.fetchall()
    c.execute("SELECT page, COUNT(*) FROM attack_log GROUP BY page")
    by_page = c.fetchall()
    c.execute("SELECT COUNT(DISTINCT ip) FROM brute_force")
    brute_count = c.fetchone()[0]
    conn.close()
    return {"total": total, "by_type": by_type, "top_ips": top_ips,
            "by_severity": by_severity, "by_page": by_page, "brute_count": brute_count}

def export_csv():
    logs = get_logs()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID","IP","Payload","Attack Type","Field","Severity","Page","Timestamp"])
    writer.writerows(logs)
    return output.getvalue()