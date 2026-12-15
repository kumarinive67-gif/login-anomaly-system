KNOWN_LOCATIONS = {"Chennai", "Madurai", "Coimbatore", "Bengaluru", "Trichy"}
KNOWN_DEVICES = {"Laptop", "Mobile", "Tablet"}


def clean_login_record(raw):
    return {
        "user_id": str(raw.get("user_id", "UNKNOWN")).strip().upper() or "UNKNOWN",
        "login_hour": max(0, min(23, int(raw.get("login_hour", 12)))),
        "failed_attempts": max(0, int(raw.get("failed_attempts", 0))),
        "location": str(raw.get("location", "Unknown")).strip().title() or "Unknown",
        "device_type": str(raw.get("device_type", "Unknown")).strip().title() or "Unknown",
        "status": str(raw.get("status", "Success")).strip().title(),
    }


class LoginAnomalyDetector:
    def predict_login(self, raw_record):
        c = clean_login_record(raw_record)
        reasons = []
        if c["login_hour"] < 6 or c["login_hour"] > 22:
            reasons.append(f"Odd login hour ({c['login_hour']}:00)")
        if c["failed_attempts"] >= 3:
            reasons.append(f"High failed attempts ({c['failed_attempts']})")
        if c["location"] not in KNOWN_LOCATIONS:
            reasons.append(f"Unfamiliar location ({c['location']})")
        if c["device_type"] not in KNOWN_DEVICES:
            reasons.append(f"Unfamiliar device ({c['device_type']})")
        if c["status"] == "Failed" and c["failed_attempts"] >= 2:
            reasons.append("Repeated failed login status")
        if reasons:
            return c, "Anomaly", "; ".join(reasons)
        return c, "Normal", "Matches normal user behavior"
