# Copyright (c) Liam Suorsa and Mika Suorsa
import os
import smtplib
import ssl
import sys
from email.message import EmailMessage
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from config_loader import is_dev_mode, load_environment  # noqa: E402

load_environment()
if is_dev_mode():
    raise SystemExit("Externa testmejl är avstängda i debugläge.")

# --- Hämta env-variabler ---
server = os.getenv("smtp_server")
port = int(os.getenv("smtp_port", "587"))
user = os.getenv("smtp_user")
password = os.getenv("smtp_password")

if not server or not user or not password:
    raise SystemExit("Saknar env: smtp_server, smtp_user eller smtp_password. Kontrollera din .env eller miljö.")

# --- Meddelande ---
msg = EmailMessage()
msg["Subject"] = "Testmejl"
msg["From"] = user
msg["To"] = "liamsuorsa08@gmail.com"  # <-- byt till din adress
msg.set_content("Hej! Detta är ett testmejl.")

# --- Skicka via STARTTLS på port 587 ---
context = ssl.create_default_context()
with smtplib.SMTP(server, port, timeout=30) as smtp:
    smtp.ehlo()
    smtp.starttls(context=context)   # funkar nu utan server_hostname
    smtp.ehlo()
    smtp.login(user, password)
    smtp.send_message(msg)

print("Testmejl skickat!")



