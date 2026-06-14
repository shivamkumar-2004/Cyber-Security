import re
import sqlite3
import time
import smtplib
from email.message import EmailMessage
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from datetime import datetime
import threading

# === CONFIG ===
LOG_FILE = "auth.log"  # Replace with your real log file path
DB_FILE = "events.db"
ALERT_THRESHOLD = 5  # failed attempts
ALERT_WINDOW = 5     # minutes
EMAIL_TO = "admin@example.com"
EMAIL_FROM = "siem@example.com"
EMAIL_PASS = "your_password"
SMTP_SERVER = "smtp.mailserver.com"
SMTP_PORT = 587

# === DATABASE SETUP ===
def init_db():
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            event_type TEXT,
            user TEXT,
            src_ip TEXT
        )
    ''')
    conn.commit()
    conn.close()

# === PARSER ===
def parse_log_line(line):
    pattern = r'(\w+ \d+ \d+:\d+:\d+).+sshd.*Failed password for (\w+) from ([\d\.]+)'
    match = re.search(pattern, line)
    if match:
        raw_time, user, ip = match.groups()
        # Convert timestamp to ISO format
        timestamp = datetime.now().isoformat()  # Simplified for demo
        return {
            "timestamp": timestamp,
            "event_type": "ssh_failed_login",
            "user": user,
            "src_ip": ip
        }
    return None

# === DATABASE INSERT ===
def store_event(event):
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute('''
        INSERT INTO logs (timestamp, event_type, user, src_ip)
        VALUES (?, ?, ?, ?)
    ''', (event["timestamp"], event["event_type"], event["user"], event["src_ip"]))
    conn.commit()
    conn.close()

# === DETECTION RULE ===
def detect_brute_force(ip):
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute('''
        SELECT COUNT(*) FROM logs
        WHERE src_ip = ? AND event_type = 'ssh_failed_login'
        AND timestamp >= datetime('now', ?)
    ''', (ip, f'-{ALERT_WINDOW} minutes'))
    count = c.fetchone()[0]
    conn.close()
    return count >= ALERT_THRESHOLD

# === ALERTING ===
def send_alert(ip):
    msg = EmailMessage()
    msg.set_content(f"Brute force attack detected from IP: {ip}")
    msg["Subject"] = "SIEM ALERT: SSH Brute Force"
    msg["From"] = EMAIL_FROM
    msg["To"] = EMAIL_TO

    try:
        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as s:
            s.starttls()
            s.login(EMAIL_FROM, EMAIL_PASS)
            s.send_message(msg)
        print(f"[ALERT] Email sent for IP {ip}")
    except Exception as e:
        print(f"[ERROR] Failed to send alert: {e}")

# === FILE MONITORING ===
class LogHandler(FileSystemEventHandler):
    def on_modified(self, event):
        if event.src_path.endswith(LOG_FILE):
            with open(LOG_FILE, "r") as f:
                lines = f.readlines()[-10:]  # Read last few lines
                for line in lines:
                    event_data = parse_log_line(line)
                    if event_data:
                        store_event(event_data)
                        if detect_brute_force(event_data["src_ip"]):
                            send_alert(event_data["src_ip"])

# === STREAMLIT DASHBOARD ===
def run_dashboard():
    import streamlit as st
    import pandas as pd

    st.title("Mini SIEM Dashboard")
    conn = sqlite3.connect(DB_FILE)
    df = pd.read_sql_query("SELECT * FROM logs ORDER BY timestamp DESC", conn)
    st.dataframe(df)
    conn.close()

# === MAIN ===
def start_monitoring():
    print("[*] Starting file monitor...")
    event_handler = LogHandler()
    observer = Observer()
    observer.schedule(event_handler, ".", recursive=False)
    observer.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()

if __name__ == "__main__":
    init_db()

    # Option to run Streamlit in a thread
    use_dashboard = input("Run dashboard? (y/n): ").lower()
    if use_dashboard == 'y':
        t = threading.Thread(target=lambda: run_dashboard())
        t.start()
    else:
        start_monitoring()
