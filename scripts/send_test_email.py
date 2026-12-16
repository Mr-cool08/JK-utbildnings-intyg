# Copyright (c) Liam Suorsa and Mika Suorsa
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from functions.emails import service as email_service  # noqa: E402

recipient = "liamsuorsa08@gmail.com"  # Byt till din adress.
if email_service.email_delivery_mode(recipient) == "local":
    raise SystemExit("Externa testmejl är avstängda i debugläge.")

if not email_service.send_email(recipient, "Testmejl", "Hej! Detta är ett testmejl."):
    raise SystemExit("E-postutskick till testadressen är avstängda.")

print("Testmejl skickat!")



