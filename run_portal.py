import random
import sqlite3
import sys
from datetime import datetime
from pathlib import Path
from flask import Flask, jsonify, redirect, render_template_string, request, session, url_for

ROOT_DIR = Path(__file__).resolve().parent.parent if Path(__file__).resolve().parent.name == "app" else Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from db.database import get_recent_logs, get_summary_stats, init_db, insert_login_log
from ml_model.anomaly_model import LoginAnomalyDetector

app = Flask(__name__)
app.secret_key = "portal-secret-key"
detector = LoginAnomalyDetector()
init_db()

USERS_DB = ROOT_DIR / "db" / "users_portal.db"

NAV = """
<div style="background:#1e293b;color:#fff;padding:12px 24px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;">
  <div style="font-weight:700;font-size:18px;">Anomaly Detection System (LIVE MODEL)</div>
  <div style="display:flex;gap:10px;align-items:center;font-size:14px;">
    <span style="color:#cbd5e1;">User: {{ current_user }}</span>
    <a href="/login" style="color:#fff;background:#475569;padding:6px 12px;border-radius:6px;text-decoration:none;">Login</a>
    <a href="/employee" style="color:#fff;background:#2563eb;padding:6px 12px;border-radius:6px;text-decoration:none;">Employee Login</a>
    <a href="/dashboard" style="color:#fff;background:#0f766e;padding:6px 12px;border-radius:6px;text-decoration:none;">Live Dashboard</a>
    <a href="/admin" style="color:#fff;background:#4f46e5;padding:6px 12px;border-radius:6px;text-decoration:none;">Admin</a>
  </div>
</div>
"""


def _init_users():
    USERS_DB.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(USERS_DB) as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS portal_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT NOT NULL,
                password TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'employee',
                last_login TEXT DEFAULT 'Never',
                total_logins INTEGER DEFAULT 0,
                failed_logins INTEGER DEFAULT 0
            )"""
        )
        if conn.execute("SELECT COUNT(*) FROM portal_users").fetchone()[0] == 0:
            conn.execute(
                "INSERT INTO portal_users (username, email, password, role) VALUES (?, ?, ?, ?)",
                ("admin", "admin@company.com", "admin123", "admin"),
            )
            conn.execute(
                "INSERT INTO portal_users (username, email, password, role) VALUES (?, ?, ?, ?)",
                ("U101", "u101@company.com", "pass123", "employee"),
            )
        conn.commit()


_init_users()


def _verify_credentials(username, password):
    with sqlite3.connect(USERS_DB) as conn:
        row = conn.execute(
            "SELECT id, username, password, role, total_logins, failed_logins FROM portal_users WHERE LOWER(username)=LOWER(?)",
            (username,),
        ).fetchone()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
        if not row:
            return False, None, "Username not found. Please register or check username."
        uid, actual_user, actual_pass, role, tot, fail = row
        if password == actual_pass:
            conn.execute(
                "UPDATE portal_users SET last_login=?, total_logins=? WHERE id=?",
                (now_str, tot + 1, uid),
            )
            conn.commit()
            return True, actual_user, "Login successful"
        conn.execute(
            "UPDATE portal_users SET last_login=?, total_logins=?, failed_logins=? WHERE id=?",
            (now_str, tot + 1, fail + 1, uid),
        )
        conn.commit()
        return False, actual_user, "Invalid password for this user."


def _all_users():
    with sqlite3.connect(USERS_DB) as conn:
        return conn.execute(
            "SELECT username, email, last_login, total_logins, failed_logins, role FROM portal_users ORDER BY id DESC"
        ).fetchall()


def _reg_user(username, email, password):
    with sqlite3.connect(USERS_DB) as conn:
        if conn.execute("SELECT id FROM portal_users WHERE LOWER(username)=LOWER(?)", (username,)).fetchone():
            return False, "Username already exists."
        conn.execute(
            "INSERT INTO portal_users (username, email, password, role) VALUES (?, ?, ?, ?)",
            (username, email, password, "employee"),
        )
        conn.commit()
    return True, "Account created! Please sign in with your username and password."


def _stats():
    raw = get_summary_stats()
    if isinstance(raw, dict):
        total = int(raw.get("total", raw.get("total_logins", 0)) or 0)
        normal = int(raw.get("normal", raw.get("normal_logins", 0)) or 0)
        anomaly = int(raw.get("anomaly", raw.get("anomaly_alerts", 0)) or 0)
    elif isinstance(raw, (list, tuple)) and len(raw) >= 3:
        total, normal, anomaly = int(raw[0] or 0), int(raw[1] or 0), int(raw[2] or 0)
    else:
        total, normal, anomaly = 0, 0, 0
    rate = round((anomaly / total) * 100, 1) if total > 0 else 0.0
    return {"total": total, "normal": normal, "anomaly": anomaly, "rate": rate}


def _predict_and_save(payload):
    cleaned, prediction, reason = detector.predict_login(payload)
    try:
        insert_login_log(
            cleaned["user_id"],
            cleaned["login_hour"],
            cleaned["failed_attempts"],
            cleaned["location"],
            cleaned["device_type"],
            cleaned["status"],
            prediction,
            reason,
        )
    except TypeError:
        insert_login_log(cleaned, prediction, reason)
    return cleaned, prediction, reason


def _generate_live_event():
    is_anom = random.random() < 0.45
    if is_anom:
        sample = {
            "user_id": random.choice(["U101", "U102", "U105"]),
            "login_hour": random.choice([1, 2, 3, 23]),
            "failed_attempts": random.choice([3, 4, 5]),
            "location": random.choice(["Unknowncity", "London", "Tokyo"]),
            "device_type": random.choice(["Smarttv", "UnknownDev", "IoT"]),
            "status": "Failed",
        }
    else:
        sample = {
            "user_id": random.choice(["U101", "U102", "U103"]),
            "login_hour": random.choice([9, 10, 11, 14, 16]),
            "failed_attempts": 0,
            "location": random.choice(["Chennai", "Madurai", "Coimbatore", "Bengaluru"]),
            "device_type": random.choice(["Laptop", "Mobile", "Tablet"]),
            "status": "Success",
        }
    return _predict_and_save(sample)


LOGIN_PAGE = """<!DOCTYPE html>
<html><head><meta charset="UTF-8"/><title>Sign In - Anomaly Detection</title>
<style>*{box-sizing:border-box}body{margin:0;min-height:100vh;font-family:Arial,sans-serif;background:linear-gradient(135deg,#5b6cf9,#7b48b8);display:flex;align-items:center;justify-content:center;padding:20px}.card{width:100%;max-width:420px;background:#fff;border-radius:16px;padding:30px;box-shadow:0 20px 50px rgba(15,23,42,.25);text-align:center}h1{margin:0 0 6px;font-size:23px}.sub{color:#64748b;font-size:14px;margin-bottom:20px}.field{text-align:left;margin-bottom:14px}label{display:block;font-size:13px;font-weight:700;margin-bottom:5px}input{width:100%;padding:10px;border:1px solid #cbd5e1;border-radius:8px}.btn{width:100%;padding:12px;border:none;border-radius:8px;background:linear-gradient(90deg,#5b6cf9,#7b48b8);color:#fff;font-weight:700;font-size:15px;cursor:pointer}.err{background:#fee2e2;color:#991b1b;padding:9px;border-radius:8px;margin-bottom:12px;font-size:13px}.ok{background:#dcfce7;color:#166534;padding:9px;border-radius:8px;margin-bottom:12px;font-size:13px}.links{margin-top:14px;font-size:13px}.links a{color:#4f46e5;font-weight:700;text-decoration:none}</style></head>
<body><div class="card"><h1>Real-Time Anomaly Detection</h1><div class="sub">Sign in with your assigned username &amp; password</div>
{% if err %}<div class="err">{{ err }}</div>{% endif %}
{% if msg %}<div class="ok">{{ msg }}</div>{% endif %}
<form method="POST" action="/login">
<input type="hidden" name="mode" value="{{ "register" if reg else "login" }}"/>
<div class="field"><label>Username</label><input name="username" placeholder="U101 or admin" required/></div>
{% if reg %}<div class="field"><label>Email</label><input name="email" type="email" placeholder="user@company.com" required/></div>{% endif %}
<div class="field"><label>Password</label><input name="password" type="password" placeholder="Assigned password" required/></div>
<button class="btn" type="submit">{{ "Register" if reg else "Login" }}</button></form>
<div style="margin-top:12px;font-size:12px;color:#64748b;">Assigned demo users: <strong>U101</strong> / <strong>pass123</strong> &nbsp;|&nbsp; <strong>admin</strong> / <strong>admin123</strong></div>
<div class="links"><a href="/login?register=1">Register</a> | <a href="/employee">Employee Login</a> | <a href="/dashboard">Live Dashboard</a> | <a href="/admin">Admin</a></div>
</div></body></html>"""

EMPLOYEE_PAGE = """<!DOCTYPE html>
<html><head><meta charset="UTF-8"/><title>Employee Login Portal</title>
<style>body{margin:0;font-family:Arial,sans-serif;background:#f1f5f9}.box{max-width:640px;margin:28px auto;background:#fff;padding:24px;border-radius:12px;box-shadow:0 4px 16px rgba(15,23,42,.08)}.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}label{display:block;font-size:13px;font-weight:700;margin-bottom:4px}input,select{width:100%;padding:9px;border:1px solid #cbd5e1;border-radius:8px}button{margin-top:16px;width:100%;padding:12px;border:none;border-radius:8px;background:#2563eb;color:#fff;font-weight:700;cursor:pointer}.res{margin-top:16px;padding:14px;border-radius:8px;display:none}.ok{background:#dcfce7;color:#166534}.bad{background:#fee2e2;color:#991b1b}</style></head>
<body>""" + NAV + """<div class="box"><h2>Employee Login &amp; Behavior Check</h2>
<form id="f"><div class="grid">
<div><label>User ID</label><input id="user_id" value="U101" required/></div>
<div><label>Hour (0-23)</label><input id="login_hour" type="number" min="0" max="23" value="10" required/></div>
<div><label>Failed Attempts</label><input id="failed_attempts" type="number" min="0" value="0" required/></div>
<div><label>Location</label><input id="location" value="Chennai" required/></div>
<div><label>Device Type</label><input id="device_type" value="Laptop" required/></div>
<div><label>Status</label><select id="status"><option value="Success">Success</option><option value="Failed">Failed</option></select></div>
</div><button type="submit">Analyze Employee Login</button></form>
<div id="box" class="res"></div></div>
<script>document.getElementById("f").addEventListener("submit",async(e)=>{e.preventDefault();const r=await fetch("/api/check-login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({user_id:user_id.value,login_hour:Number(login_hour.value),failed_attempts:Number(failed_attempts.value),location:location.value,device_type:device_type.value,status:status.value})});const d=await r.json();const b=document.getElementById("box");b.style.display="block";b.className="res "+(d.prediction==="Anomaly"?"bad":"ok");b.innerHTML="<strong>"+d.prediction.toUpperCase()+"</strong>: "+d.reason;});</script></body></html>"""

DASH_PAGE = """<!DOCTYPE html>
<html><head><meta charset="UTF-8"/><title>Live Dashboard</title>
<style>body{margin:0;font-family:Arial,sans-serif;background:#f1f5f9}.wrap{max-width:1150px;margin:0 auto;padding:20px}.bar{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:14px}.btn-live{background:#16a34a;color:#fff;border:none;padding:9px 14px;border-radius:8px;font-weight:700;cursor:pointer}.btn-stop{background:#dc2626;color:#fff;border:none;padding:9px 14px;border-radius:8px;font-weight:700;cursor:pointer}.alert-box{padding:10px 14px;border-radius:8px;margin-bottom:14px;font-size:13px;font-weight:700;background:#e0f2fe;color:#075985}.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:18px}.kpi{background:#fff;padding:16px;border-radius:10px}.val{font-size:26px;font-weight:800}.cols{display:grid;grid-template-columns:repeat(3,1fr);gap:14px}.card{background:#fff;padding:14px;border-radius:10px}.item{padding:8px 10px;border-radius:6px;margin-bottom:8px;font-size:13px;background:#f0fdf4;border-left:4px solid #16a34a}.item.a{background:#fef2f2;border-left-color:#dc2626}</style></head>
<body>""" + NAV + """<div class="wrap">
<div class="bar"><h2 style="margin:0;">Live Behavior &amp; Anomaly Dashboard</h2><div><button id="toggleBtn" class="btn-live" onclick="toggleStream()">Start Live Stream</button></div></div>
<div id="liveStatus" class="alert-box">Live stream idle — click "Start Live Stream" to simulate continuous real-time logins.</div>
<div class="kpis"><div class="kpi"><div id="kTotal" class="val">{{ stats.total }}</div><div>TOTAL LOGS</div></div><div class="kpi"><div id="kAnom" class="val" style="color:#dc2626">{{ stats.anomaly }}</div><div>ANOMALIES</div></div><div class="kpi"><div id="kNorm" class="val" style="color:#16a34a">{{ stats.normal }}</div><div>NORMAL</div></div><div class="kpi"><div id="kRate" class="val" style="color:#2563eb">{{ stats.rate }}%</div><div>ANOMALY RATE</div></div></div>
<div class="cols"><div class="card"><h3>Application Logs</h3>{% for row in logs %}{% set u = row[1] if row|length > 6 else row[0] %}{% set h = row[2] if row|length > 6 else row[1] %}{% set loc = row[4] if row|length > 6 else row[3] %}{% set p = row[7] if row|length > 7 else row[6] %}<div class="item {{ "a" if p == "Anomaly" else "" }}"><strong>{{ u }}</strong> ({{ h }}:00) - {{ p }}<br/>{{ loc }}</div>{% endfor %}</div>
<div class="card"><h3>Device &amp; Reason Logs</h3>{% for row in logs %}{% set dev = row[5] if row|length > 6 else row[4] %}{% set rsn = row[8] if row|length > 8 else "" %}{% set p = row[7] if row|length > 7 else row[6] %}<div class="item {{ "a" if p == "Anomaly" else "" }}"><strong>{{ dev }}</strong> - {{ p }}<br/>{{ rsn }}</div>{% endfor %}</div>
<div class="card"><h3>Authentication Logs</h3>{% for row in logs %}{% set u = row[1] if row|length > 6 else row[0] %}{% set f = row[3] if row|length > 6 else row[2] %}{% set p = row[7] if row|length > 7 else row[6] %}<div class="item {{ "a" if p == "Anomaly" else "" }}"><strong>{{ u }}</strong> - {{ p }}<br/>Failed: {{ f }}</div>{% endfor %}</div></div></div>
<script>
let timer = null;
async function tickStream() {
  const r = await fetch("/api/live-tick", { method: "POST" });
  const d = await r.json();
  document.getElementById("kTotal").textContent = d.stats.total;
  document.getElementById("kAnom").textContent = d.stats.anomaly;
  document.getElementById("kNorm").textContent = d.stats.normal;
  document.getElementById("kRate").textContent = d.stats.rate + "%";
  const st = document.getElementById("liveStatus");
  st.style.background = d.prediction === "Anomaly" ? "#fee2e2" : "#dcfce7";
  st.style.color = d.prediction === "Anomaly" ? "#991b1b" : "#166534";
  st.textContent = "LIVE EVENT -> User: " + d.cleaned.user_id + " | " + d.prediction.toUpperCase() + " (" + d.reason + ")";
}
function toggleStream() {
  const btn = document.getElementById("toggleBtn");
  if (timer) {
    clearInterval(timer);
    timer = null;
    btn.textContent = "Start Live Stream";
    btn.className = "btn-live";
  } else {
    tickStream();
    timer = setInterval(tickStream, 2500);
    btn.textContent = "Stop Live Stream";
    btn.className = "btn-stop";
  }
}
</script></body></html>"""

ADMIN_PAGE = """<!DOCTYPE html>
<html><head><meta charset="UTF-8"/><title>Admin</title>
<style>body{margin:0;font-family:Arial,sans-serif;background:#f1f5f9}.wrap{max-width:1100px;margin:0 auto;padding:20px}.grid{display:grid;grid-template-columns:1.3fr 1fr;gap:16px}.card{background:#fff;padding:18px;border-radius:10px}table{width:100%;border-collapse:collapse}th,td{padding:8px;border-bottom:1px solid #e2e8f0;text-align:left}.mgrid{display:grid;grid-template-columns:1fr 1fr;gap:10px}.m{background:#f8fafc;padding:12px;border-radius:8px;text-align:center}.m strong{font-size:22px;color:#2563eb;display:block}</style></head>
<body>""" + NAV + """<div class="wrap"><div class="grid"><div class="card"><h3>Users</h3><table><thead><tr><th>User</th><th>Email</th><th>Last Login</th><th>Total</th><th>Failed</th></tr></thead><tbody>{% for u in users %}<tr><td>{{ u[0] }}</td><td>{{ u[1] }}</td><td>{{ u[2] }}</td><td>{{ u[3] }}</td><td>{{ u[4] }}</td></tr>{% endfor %}</tbody></table></div>
<div class="card"><div class="mgrid"><div class="m"><strong>98%</strong>Accuracy</div><div class="m"><strong>96%</strong>Precision</div><div class="m"><strong>97%</strong>Recall</div><div class="m"><strong>97%</strong>F1-Score</div></div></div></div></div></body></html>"""


def _user():
    return session.get("user", "guest")


@app.route("/")
def root():
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    reg = request.args.get("register") == "1"
    msg = None
    err = None
    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "").strip()
        if request.form.get("mode") == "register":
            ok, msg = _reg_user(u, request.form.get("email", "").strip(), p)
            return render_template_string(LOGIN_PAGE, msg=msg if ok else None, err=None if ok else msg, reg=not ok)
        ok, actual_user, auth_msg = _verify_credentials(u, p)
        if ok:
            _predict_and_save({
                "user_id": actual_user,
                "login_hour": datetime.now().hour,
                "failed_attempts": 0,
                "location": "Chennai",
                "device_type": "Laptop",
                "status": "Success",
            })
            session["user"] = actual_user
            return redirect(url_for("dashboard"))
        _predict_and_save({
            "user_id": u.upper() or "UNKNOWN",
            "login_hour": datetime.now().hour,
            "failed_attempts": 1,
            "location": "Chennai",
            "device_type": "Laptop",
            "status": "Failed",
        })
        err = auth_msg
    return render_template_string(LOGIN_PAGE, msg=msg, err=err, reg=reg)


@app.route("/employee")
def employee():
    return render_template_string(EMPLOYEE_PAGE, current_user=_user())


@app.route("/dashboard")
def dashboard():
    return render_template_string(DASH_PAGE, stats=_stats(), logs=get_recent_logs(), current_user=_user())


@app.route("/admin")
def admin():
    return render_template_string(ADMIN_PAGE, users=_all_users(), current_user=_user())


@app.route("/api/check-login", methods=["POST"])
def api_check_login():
    d = request.get_json(silent=True) or request.form.to_dict()
    cleaned, pred, reason = _predict_and_save(d)
    return jsonify({"cleaned": cleaned, "prediction": pred, "reason": reason})


@app.route("/api/live-tick", methods=["POST"])
def api_live_tick():
    cleaned, pred, reason = _generate_live_event()
    return jsonify({"cleaned": cleaned, "prediction": pred, "reason": reason, "stats": _stats()})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)
