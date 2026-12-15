import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ml_model.anomaly_model import LoginAnomalyDetector


def run_tests():
    detector = LoginAnomalyDetector()

    test_inputs = [
        {
            "name": "TC01 - Normal Daytime Login",
            "data": {
                "user_id": "U101",
                "login_hour": 10,
                "failed_attempts": 0,
                "location": "Chennai",
                "device_type": "Laptop",
                "status": "Success",
            },
            "expected": "Normal",
        },
        {
            "name": "TC02 - Odd Hour + Brute Force + Unknown City",
            "data": {
                "user_id": "U101",
                "login_hour": 3,
                "failed_attempts": 5,
                "location": "Moscow",
                "device_type": "UnknownDevice",
                "status": "Failed",
            },
            "expected": "Anomaly",
        },
    ]

    for tc in test_inputs:
        _, actual_label, reason = detector.predict_login(tc["data"])
        passed = actual_label == tc["expected"]
        print(
            f"{tc['name']} -> Actual: {actual_label} | Expected: {tc['expected']} "
            f"| Pass: {passed} | Reason: {reason}"
        )


if __name__ == "__main__":
    run_tests()