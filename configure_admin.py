import getpass
import hmac
import re
from pathlib import Path

from dotenv import dotenv_values, set_key


ENV_FILE = Path(__file__).resolve().with_name(".env")


def main() -> None:
    current = dotenv_values(ENV_FILE)
    current_username = current.get("ADMIN_USERNAME") or ""
    username = input(
        "Admin username/email"
        + (f" [{current_username}]" if current_username else "")
        + ": "
    ).strip() or current_username
    if not username or len(username) > 254 or re.search(r"\s", username):
        raise SystemExit("Enter a valid admin username/email without whitespace.")

    password = getpass.getpass("New admin password (16+ characters): ")
    confirmation = getpass.getpass("Confirm new admin password: ")
    if len(password) < 16:
        raise SystemExit("Use a unique password with at least 16 characters.")
    if not hmac.compare_digest(password, confirmation):
        raise SystemExit("The passwords did not match.")

    set_key(str(ENV_FILE), "ADMIN_USERNAME", username, quote_mode="never")
    set_key(str(ENV_FILE), "ADMIN_PASSWORD", password, quote_mode="always")
    print("Admin credentials saved to the private .env file.")


if __name__ == "__main__":
    main()
