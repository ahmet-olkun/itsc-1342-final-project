# Name: Ahmet Olkun - Final Project
import base64
import csv
import hashlib
import io
import json
import re
import urllib.request
from datetime import datetime


REPO_BASE_URL = "https://raw.githubusercontent.com/profdan-dc/final-project/main/itsc-1342-cc/"


class IncidentInvestigator:
    def __init__(self, repo_base_url, analyst_badge_id):
        self.repo_base_url = repo_base_url.rstrip("/") + "/"
        self.analyst_badge_id = str(analyst_badge_id).strip()

    def fetch_file(self, filename):
        """Download an evidence file and return its UTF-8 text."""
        url = self.repo_base_url + filename
        with urllib.request.urlopen(url, timeout=30) as response:
            return response.read().decode("utf-8")

    def stage1_find_user(self):
        # The instructor's repository uses two dots in the filename.
        capture = json.loads(self.fetch_file("network_capture..json"))
        ssh_key = re.compile(r"\bssh-rsa\s+[A-Za-z0-9+/=]+\s+([^@\s]+)@([^@\s]+)")

        for frame in capture:
            for match in ssh_key.finditer(frame["raw_stream"]):
                username, domain = match.groups()
                if domain == "sec-ops.local":
                    return username

        raise ValueError("No sec-ops.local SSH key found in the network capture")

    def stage2_decode_event(self, username):
        session_data = self.fetch_file("user_sessions.csv")
        rows = csv.DictReader(io.StringIO(session_data))
        sessions = [row for row in rows if row["acct_handle"] == username]
        if not sessions:
            raise ValueError(f"No login sessions found for {username}")

        def login_time(session):
            return datetime.strptime(session["login_ts"], "%Y-%m-%d %H:%M:%S")

        latest_session = max(sessions, key=login_time)
        return base64.b64decode(latest_session["b64_blob"], validate=True).decode("utf-8")

    def stage3_parse_log(self, event_id):
        log_data = self.fetch_file("auth_server.log")
        log_record = re.compile(r"^\[([^\]]+)\].*?\sref=(\S+).*?\spayload_id=(\S+)")

        for line in log_data.splitlines():
            match = log_record.match(line)
            if match and match.group(2) == event_id:
                timestamp, _, payload_id = match.groups()
                date = datetime.strptime(timestamp, "%b %d %Y %H:%M:%S")
                return payload_id, date.date().isoformat()

        raise ValueError(f"No authentication log entry found for {event_id}")

    def stage4_generate_flag(self, username, event_id, secret_key, clean_date):
        evidence = f"{username}|{event_id}|{secret_key}|{clean_date}|{self.analyst_badge_id}"
        return hashlib.sha256(evidence.encode("utf-8")).hexdigest()


if __name__ == "__main__":
    my_badge_id = "200016896"

    inv = IncidentInvestigator(REPO_BASE_URL, my_badge_id)
    user = inv.stage1_find_user()
    evt = inv.stage2_decode_event(user)
    secret, date_str = inv.stage3_parse_log(evt)
    final_flag = inv.stage4_generate_flag(user, evt, secret, date_str)

    print(f"Analyst Badge ID : {my_badge_id}")
    print(f"Compromised User : {user}")
    print(f"Event Reference  : {evt}")
    print(f"Exfiltrated Key  : {secret} (Date: {date_str})")
    print(f"FINAL SHA256 FLAG: {final_flag}")
