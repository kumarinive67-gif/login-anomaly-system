import sys
from pathlib import Path
from flask import Flask, jsonify, render_template_string, request

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from db.database import get_recent_logs, get_summary_stats, init_db, insert_login_log
from ml_model.anomaly_model import LoginAnomalyDetector

app = Flask(__name__)
detector = LoginAnomalyDetector()
init_db()

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>AI-Based User Login Behavior Analysis &amp; Anomaly Detection System</title>
  <style>
    body { font-family: Arial, sans-serif; background: #f8fafc; margin: 0; padding: 24px; color: #0f172a; }
    .wrap { max-width: 980px; margin: 0 auto; }
    .header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; margin-bottom: 20px; }
    .header a { text-decoration: none; background: #2563eb; color: #fff; padding: 10px 16px; border-radius: 8px; font-weight: 600; }
    .cards { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin-bottom: 22px; }
    .card { background: #fff; padding: 18px; border-radius: 12px; box-shadow: 0 2px 10px rgba(15,23,42,0.06); }
    .card h3 { margin: 0 0 8px 0; font-size: 16px; color: #334155; }
    .card .num { font-size: 26px; font-weight: 700; }
    .panel { background: #fff; padding: 20px; border-radius: 12px; box-shadow: 0 2px 10px rgba(15,23,42,0.06); margin-bottom: 22px; }
    .form-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; }
    label { display: block; font-size: 13px; font-weight: 600; margin-bottom: 4px; }
    input, select { width: 100%; box-sizing: border-box; padding: 8px 10px; border: 1px solid #cbd5e1; border-radius: 8px; }
    button { margin-top: 14px; background: #2563eb; color: #fff; border: none; padding: 10px 18px; border-radius: 8px; font-weight: 700; cursor: pointer; }
    table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 14px; }
    th, td { text-align: left; padding: 10px; border-bottom: 1px solid #e2e8f0; }
    .badge-normal { color: #065f46; background: #d1fae5; padding: 3px 8px; border-radius: 6px; font-weight: 700; }
    .badge-anomaly { color: #991b1b; background: #fee2e2; padding: 3px 8px; border-radius: 6px; font-weight: 700; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <h1>AI-Based User Login Behavior Analysis &amp; Anomaly Detection System</h1>
      <a href="/employee">Open Employee Login Portal</a>
    </div>

    <div class="cards">
      <div class="card"><h3>Total Logins:</h3><div class="num">{{ stats.total }}</div></div>
      <div class="card"><h3>Normal Logins:</h3><div class="num">{{ stats.normal }}</div></div>
      <div class="card"><h3>Anomaly Alerts:</h3><div class="num">{{ stats.anomaly }}</div></div>
    </div>

    <div class="panel">
      <h2>Simulate / Submit Live Login Attempt</h2>
      <form method="POST" action="/">
        <div class="form-grid">
          <div><label>User ID:</label><input type="text" name="user_id" value="U101" required /></div>
          <div><label>Hour (0-23):</label><input type="number" name="login_hour" min="0" max="23" value="10" required /></div>
          <div><label>Failed Attempts:</label><input type="number" name="failed_attempts" min="0" value="0" required /></div>
          <div><label>Location:</label><input type="text" name="location" value="Chennai" required /></div>
          <div><label>Device:</label><input type="text" name="device_type" value="Laptop" required /></div>
          <div>
            <label>Status:</label>
            <select name="status">
              <option value="Success">Success</option>
              <option value="Failed">Failed</option>
            </select>
          </div>
        </div>
        <button type="submit">Analyze Login</button>
      </form>
    </div>

    <div class="panel">
      <h2>Recent Login Behavior Logs</h2>
      <table>
        <thead>
          <tr>
            <th>User ID</th><th>Hour</th><th>Failed</th><th>Location</th><th>Device</th><th>Status</th><th>Result</th><th>Reason</th>
          </tr>
        </thead>
        <tbody>
          {% for row in logs %}
          <tr>
            <td>{{ row[1] if row|length > 6 else row[0] }}</td>
            <td>{{ row[2] if row|length > 6 else row[1] }}</td>
            <td>{{ row[3] if row|length > 6 else row[2] }}</td>
            <td>{{ row[4] if row|length > 6 else row[3] }}</td>
            <td>{{ row[5] if row|length > 6 else row[4] }}</td>
            <td>{{ row[6] if row|length > 6 else row[5] }}</td>
            <td>
              {% set pred = row[7] if row|length > 7 else row[6] %}
              <span class="{{ 'badge-anomaly' if pred == 'Anomaly' else 'badge-normal' }}">{{ pred }}</span>
            </td>
            <td>{{ row[8] if row|length > 8 else (row[7] if row|length > 7 else '') }}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    </div>
  </div>
</body>
</html>"""


def _normalize_stats(raw_stats):
    if isinstance(raw_stats, dict):
        return {
            "total": raw_stats.get("total", raw_stats.get("total_logins", 0)),
            "normal": raw_stats.get("normal", raw_stats.get("normal_logins", 0)),
            "anomaly": raw_stats.get("anomaly", raw_stats.get("anomaly_alerts", 0)),
        }
    if isinstance(raw_stats, (list, tuple)) and len(raw_stats) >= 3:
        return {"total": raw_stats[0], "normal": raw_stats[1], "anomaly": raw_stats[2]}
    return {"total": 0, "normal": 0, "anomaly": 0}


def _save_prediction(raw_payload):
    cleaned, prediction, reason = detector.predict_login(raw_payload)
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


@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        _save_prediction(request.form.to_dict())
    stats = _normalize_stats(get_summary_stats())
    logs = get_recent_logs()
    return render_template_string(DASHBOARD_HTML, stats=stats, logs=logs)


@app.route("/employee", methods=["GET"])
@app.route("/login", methods=["GET"])
def employee_portal():
    portal_path = ROOT_DIR / "employee_portal.html"
    return portal_path.read_text(encoding="utf-8")


@app.route("/api/check-login", methods=["POST"])
def api_check_login():
    data = request.get_json(silent=True) or request.form.to_dict()
    cleaned, prediction, reason = _save_prediction(data)
    return jsonify({
        "cleaned": cleaned,
        "prediction": prediction,
        "reason": reason,
    })


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
