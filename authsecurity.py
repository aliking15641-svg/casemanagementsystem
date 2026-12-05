import base64
import hashlib
import hmac
import json
import secrets
import time

from cryptography.fernet import Fernet, InvalidToken


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
        dklen=64,
    )
    return "scrypt${}${}".format(
        base64.urlsafe_b64encode(salt).decode("ascii"),
        base64.urlsafe_b64encode(derived).decode("ascii"),
    )


def verify_password(password: str, password_hash: str) -> bool:
    try:
        algorithm, encoded_salt, encoded_hash = password_hash.split("$", 2)
        if algorithm != "scrypt":
            return False
        salt = base64.urlsafe_b64decode(encoded_salt)
        expected = base64.urlsafe_b64decode(encoded_hash)
    except (ValueError, TypeError):
        return False

    actual = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
        dklen=len(expected),
    )
    return hmac.compare_digest(actual, expected)


def encrypt_database_url(database_url: str, encryption_key: str) -> str:
    return Fernet(encryption_key.encode("ascii")).encrypt(
        database_url.encode("utf-8")
    ).decode("ascii")


def decrypt_database_url(encrypted_url: str, encryption_key: str) -> str:
    try:
        return Fernet(encryption_key.encode("ascii")).decrypt(
            encrypted_url.encode("ascii")
        ).decode("utf-8")
    except (InvalidToken, ValueError, UnicodeError) as error:
        raise ValueError("Stored database credentials cannot be decrypted.") from error


def create_access_token(
    subject: str,
    role: str,
    signing_key: str,
    expires_in_seconds: int = 12 * 60 * 60,
) -> str:
    payload = {
        "sub": subject,
        "role": role,
        "exp": int(time.time()) + expires_in_seconds,
    }
    encoded_payload = base64.urlsafe_b64encode(
        json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ).rstrip(b"=")
    signature = hmac.new(
        signing_key.encode("utf-8"),
        encoded_payload,
        hashlib.sha256,
    ).digest()
    encoded_signature = base64.urlsafe_b64encode(signature).rstrip(b"=")
    return "{}.{}".format(
        encoded_payload.decode("ascii"),
        encoded_signature.decode("ascii"),
    )


def verify_access_token(token: str, signing_key: str) -> dict:
    try:
        encoded_payload, encoded_signature = token.split(".", 1)
        provided_signature = base64.urlsafe_b64decode(
            encoded_signature + "=" * (-len(encoded_signature) % 4)
        )
        expected_signature = hmac.new(
            signing_key.encode("utf-8"),
            encoded_payload.encode("ascii"),
            hashlib.sha256,
        ).digest()
        if not hmac.compare_digest(provided_signature, expected_signature):
            raise ValueError("Invalid access token.")

        payload = json.loads(
            base64.urlsafe_b64decode(
                encoded_payload + "=" * (-len(encoded_payload) % 4)
            )
        )
        if not isinstance(payload, dict) or int(payload["exp"]) <= int(time.time()):
            raise ValueError("Access token has expired.")
        if payload.get("role") not in {"admin", "user"} or not payload.get("sub"):
            raise ValueError("Invalid access token.")
        return payload
    except (ValueError, KeyError, TypeError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError("Invalid or expired access token.") from error
