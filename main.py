import logging
import os
import re
import hmac
import secrets
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlparse

import psycopg
import uvicorn
from cryptography.fernet import Fernet
from dotenv import load_dotenv, set_key
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from psycopg.errors import UniqueViolation
from psycopg_pool import PoolTimeout
from psycopg.types.json import Jsonb
from requests.exceptions import RequestException

from app import CaptchaChallengeRequired, fetch_case_details
from authsecurity import (
    create_access_token,
    decrypt_database_url,
    encrypt_database_url,
    hash_password,
    verify_access_token,
    verify_password,
)
from databasemanager import Database, TenantDatabaseManager

BASE_DIR = Path(__file__).resolve().parent
FRONTEND_DIST = BASE_DIR / "frontend" / "dist"
load_dotenv(BASE_DIR / ".env")

logger = logging.getLogger(__name__)
bearer_scheme = HTTPBearer(auto_error=False)
CASE_FIELDS = (
    "case_title",
    "case_title_urdu",
    "case_number",
    "case_district",
    "case_court",
    "case_type",
    "fir_number",
    "fir_year",
    "police_station",
    "next_hearing",
    "case_status",
    "lifecycle_status",
)
CAPTCHA_CHALLENGE_TTL_SECONDS = 300
CAPTCHA_CHALLENGE_LIMIT = 500
_captcha_challenges: dict[str, dict] = {}
_captcha_challenges_lock = threading.Lock()


def load_settings() -> dict[str, str]:
    required = (
        "DATABASE_URL",
        "ADMIN_USERNAME",
        "ADMIN_PASSWORD",
        "JWT_SECRET_KEY",
        "DATABASE_ENCRYPTION_KEY",
    )
    settings = {name: os.getenv(name, "") for name in required}
    if not settings["DATABASE_URL"]:
        raise RuntimeError(
            "DATABASE_URL is missing. Set the master PostgreSQL URL in .env."
        )

    generated = {}
    if not settings["ADMIN_USERNAME"]:
        generated["ADMIN_USERNAME"] = "admin"
    if not settings["ADMIN_PASSWORD"]:
        generated["ADMIN_PASSWORD"] = secrets.token_urlsafe(32)
    if not settings["JWT_SECRET_KEY"]:
        generated["JWT_SECRET_KEY"] = secrets.token_urlsafe(48)
    if not settings["DATABASE_ENCRYPTION_KEY"]:
        generated["DATABASE_ENCRYPTION_KEY"] = Fernet.generate_key().decode("ascii")
    if generated:
        if os.getenv("VERCEL") == "1":
            raise RuntimeError(
                "Missing required Vercel environment variables: "
                + ", ".join(sorted(generated))
            )
        env_file = BASE_DIR / ".env"
        for name, value in generated.items():
            set_key(str(env_file), name, value, quote_mode="never")
            os.environ[name] = value
            settings[name] = value
        logger.warning(
            "Generated missing authentication settings in %s. "
            "Keep the admin credentials and generated keys private.",
            env_file,
        )

    if len(settings["JWT_SECRET_KEY"]) < 32:
        raise RuntimeError("JWT_SECRET_KEY must contain at least 32 characters.")
    if len(settings["ADMIN_PASSWORD"]) < 16:
        raise RuntimeError("ADMIN_PASSWORD must contain at least 16 characters.")
    try:
        Fernet(settings["DATABASE_ENCRYPTION_KEY"].encode("ascii"))
    except (ValueError, UnicodeError) as error:
        raise RuntimeError(
            "DATABASE_ENCRYPTION_KEY must be a valid Fernet key."
        ) from error
    return settings


@asynccontextmanager
async def lifespan(application: FastAPI):
    settings = load_settings()
    master_database = Database(settings["DATABASE_URL"])
    try:
        master_database.initialize_master()
    except Exception:
        master_database.close()
        raise

    application.state.settings = settings
    application.state.master_database = master_database
    application.state.tenant_databases = TenantDatabaseManager()
    try:
        yield
    finally:
        application.state.tenant_databases.close()
        master_database.close()


app = FastAPI(
    title="Case Management System API",
    version="2.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url=None,
    openapi_url="/openapi.json",
)
allowed_origins = [
    origin.strip()
    for origin in os.getenv("CORS_ALLOWED_ORIGINS", "*").split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins or ["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)
if (FRONTEND_DIST / "assets").is_dir():
    app.mount(
        "/assets",
        StaticFiles(directory=FRONTEND_DIST / "assets"),
        name="frontend-assets",
    )


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


class LoginInput(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=256)


class CaseSearchInput(BaseModel):
    case_number: str = Field(min_length=1, max_length=100)
    captcha_challenge_id: str | None = Field(default=None, max_length=128)
    captcha_answer: str | None = Field(default=None, max_length=32)


class NewUserInput(BaseModel):
    username: str = Field(min_length=3, max_length=80, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: str = Field(min_length=12, max_length=256)
    district: str = Field(min_length=1, max_length=50)
    database_url: str = Field(min_length=1, max_length=2048)


class UpdateUserInput(BaseModel):
    password: str | None = Field(default=None, min_length=12, max_length=256)
    database_url: str | None = Field(default=None, min_length=1, max_length=2048)
    district: str | None = Field(default=None, min_length=1, max_length=50)
    is_active: bool | None = None


class CaseUpdateInput(BaseModel):
    case_title: str | None = Field(default=None, max_length=100)
    case_title_urdu: str | None = Field(default=None, max_length=100)
    case_court: str | None = None
    case_type: str | None = None
    fir_number: str | None = None
    fir_year: str | None = None
    police_station: str | None = None
    next_hearing: str | None = None
    case_status: str | None = None
    lifecycle_status: Literal["Active", "Closed"] | None = None


class UpdateCaseByIdInput(CaseUpdateInput):
    case_id: int = Field(gt=0)


def get_master_database(request: Request) -> Database:
    return request.app.state.master_database


def get_admin_settings(request: Request) -> dict[str, str]:
    return request.app.state.settings


def authenticated_payload(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> dict:
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Please log in to continue.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        return verify_access_token(
            credentials.credentials,
            request.app.state.settings["JWT_SECRET_KEY"],
        )
    except ValueError as error:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(error),
            headers={"WWW-Authenticate": "Bearer"},
        ) from error


def require_admin(
    payload: dict = Depends(authenticated_payload),
    settings: dict[str, str] = Depends(get_admin_settings),
) -> dict:
    if payload.get("role") != "admin" or payload.get("sub") != settings["ADMIN_USERNAME"]:
        raise HTTPException(status_code=403, detail="Administrator access required.")
    return payload


def require_user(
    payload: dict = Depends(authenticated_payload),
    database: Database = Depends(get_master_database),
) -> dict:
    if payload.get("role") != "user":
        raise HTTPException(status_code=403, detail="User access required.")
    try:
        user_id = int(payload["sub"])
    except (KeyError, TypeError, ValueError) as error:
        raise HTTPException(status_code=401, detail="Invalid access token.") from error

    try:
        with database.connection() as connection:
            user = connection.execute(
                """
                SELECT user_id, username, database_url_encrypted, district, is_active
                FROM app_users
                WHERE user_id = %s
                """,
                (user_id,),
            ).fetchone()
    except (psycopg.Error, PoolTimeout, TimeoutError) as error:
        logger.exception("Could not verify the account because the master database is unavailable.")
        raise HTTPException(
            status_code=503,
            detail="Account service is temporarily unavailable. Please try again.",
        ) from error
    if user is None or not user["is_active"]:
        raise HTTPException(status_code=401, detail="This account is unavailable.")
    return user


def get_tenant_database(request: Request, user: dict) -> Database:
    try:
        database_url = decrypt_database_url(
            user["database_url_encrypted"],
            request.app.state.settings["DATABASE_ENCRYPTION_KEY"],
        )
        return request.app.state.tenant_databases.for_user(
            user["user_id"], database_url
        )
    except ValueError:
        logger.exception("Could not load tenant database credentials.")
        raise HTTPException(
            status_code=500,
            detail="Unable to access this account's case database.",
        )
    except (psycopg.Error, PoolTimeout, TimeoutError) as error:
        logger.exception("Could not initialize the tenant case database.")
        raise HTTPException(
            status_code=503,
            detail="Unable to prepare this account's case database.",
        ) from error


def validate_postgres_url(database_url: str) -> None:
    parsed = urlparse(database_url)
    if parsed.scheme not in {"postgres", "postgresql"} or not parsed.hostname:
        raise HTTPException(
            status_code=422,
            detail="Enter a valid PostgreSQL connection URL.",
        )


def prepare_tenant_database(database_url: str) -> None:
    validate_postgres_url(database_url)
    database = None
    try:
        database = Database(database_url)
        database.initialize_cases()
    except (psycopg.Error, PoolTimeout, TimeoutError):
        logger.exception("Tenant database connection or setup failed.")
        raise HTTPException(
            status_code=422,
            detail="Could not connect to or prepare the tenant PostgreSQL database.",
        )
    finally:
        if database is not None:
            database.close()


def update_case(database: Database, case_id: int, data: dict) -> dict:
    updates = {name: value for name, value in data.items() if name in CASE_FIELDS}
    if not updates:
        raise HTTPException(status_code=422, detail="Provide at least one case field.")
    assignments = ", ".join("{} = %s".format(name) for name in updates)
    values = list(updates.values())
    values.append(case_id)
    try:
        with database.connection() as connection:
            row = connection.execute(
                """
                UPDATE cases
                SET {}, updated_at = CURRENT_TIMESTAMP
                WHERE case_id = %s
                RETURNING *
                """.format(assignments),
                values,
            ).fetchone()
    except (psycopg.Error, PoolTimeout, TimeoutError) as error:
        logger.exception("Could not update a tenant case because its database is unavailable.")
        raise HTTPException(
            status_code=503,
            detail="Case database is temporarily unavailable. Please try again.",
        ) from error
    if row is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    return row


def map_search_result(result: dict) -> dict:
    case = result["case_information"]
    return {
        "case_title": case.get("case_title"),
        "case_title_urdu": case.get("case_title_urdu"),
        "case_number": case.get("case_number"),
        "case_district": case.get("district"),
        "case_court": case.get("court_name"),
        "case_type": case.get("case_category"),
        "fir_number": case.get("fir_number"),
        "fir_year": case.get("fir_year"),
        "police_station": case.get("police_station"),
        "next_hearing": case.get("next_hearing_date"),
        "case_status": case.get("case_status"),
        "lifecycle_status": "Active",
    }


def _raise_captcha_challenge(
    challenge: CaptchaChallengeRequired, user: dict
) -> None:
    challenge_id = secrets.token_urlsafe(32)
    now = time.monotonic()
    with _captcha_challenges_lock:
        expired = [
            key
            for key, value in _captcha_challenges.items()
            if value["expires_at"] <= now
        ]
        for key in expired:
            del _captcha_challenges[key]
        if len(_captcha_challenges) >= CAPTCHA_CHALLENGE_LIMIT:
            oldest = min(
                _captcha_challenges,
                key=lambda key: _captcha_challenges[key]["expires_at"],
            )
            del _captcha_challenges[oldest]
        _captcha_challenges[challenge_id] = {
            "client": challenge.client,
            "district": challenge.district,
            "district_id": challenge.district_id,
            "case_number": challenge.case_number,
            "user_id": user["user_id"],
            "expires_at": now + CAPTCHA_CHALLENGE_TTL_SECONDS,
        }
    raise HTTPException(
        status_code=428,
        detail={
            "code": "captcha_required",
            "message": "Please solve the official CAPTCHA to continue.",
            "question": challenge.question,
            "challenge_id": challenge_id,
        },
    )


def load_case_proceedings(
    connection: psycopg.Connection, case_id: int
) -> list[dict]:
    return connection.execute(
        """
        SELECT proceeding_id, case_id, history_order, serial_number,
               proceeding_date, stage, short_order, created_at
        FROM case_proceedings
        WHERE case_id = %s
        ORDER BY history_order
        """,
        (case_id,),
    ).fetchall()


@app.get("/", include_in_schema=False)
def user_frontend():
    index_file = FRONTEND_DIST / "index.html"
    if not index_file.is_file():
        return {
            "service": "Case Management System API",
            "status": "ok",
            "health": "/api/v1/health",
        }
    return FileResponse(index_file)


@app.get("/admin.html", include_in_schema=False)
def admin_frontend():
    admin_file = BASE_DIR / "admin.html"
    if not admin_file.is_file():
        raise HTTPException(
            status_code=404,
            detail="The admin web interface is not deployed.",
        )
    return FileResponse(
        admin_file,
        headers={"Cache-Control": "no-store"},
    )


@app.get("/api/v1/health")
def health_check():
    return {"status": "ok"}


@app.post("/api/v1/auth/login")
def user_login(
    credentials: LoginInput,
    response: Response,
    database: Database = Depends(get_master_database),
    settings: dict[str, str] = Depends(get_admin_settings),
):
    username = credentials.username.strip().lower()
    with database.connection() as connection:
        user = connection.execute(
            """
            SELECT user_id, username, password_hash, district, is_active
            FROM app_users
            WHERE lower(username) = %s
            """,
            (username,),
        ).fetchone()

    if user is None or not verify_password(
        credentials.password, user["password_hash"]
    ):
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    if not user["is_active"]:
        raise HTTPException(status_code=403, detail="This account is disabled.")

    token = create_access_token(
        str(user["user_id"]), "user", settings["JWT_SECRET_KEY"]
    )
    response.headers["Cache-Control"] = "no-store"
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {"username": user["username"], "district": user["district"]},
    }


@app.post("/api/v1/admin/login")
def admin_login(
    credentials: LoginInput,
    request: Request,
    response: Response,
    database: Database = Depends(get_master_database),
    settings: dict[str, str] = Depends(get_admin_settings),
):
    client_ip = request.client.host if request.client else "unknown"
    with database.connection() as connection:
        lock = connection.execute(
            """
            SELECT CEIL(
                EXTRACT(EPOCH FROM (locked_until - CURRENT_TIMESTAMP))
            )::integer AS retry_after
            FROM admin_login_attempts
            WHERE client_ip = %s AND locked_until > CURRENT_TIMESTAMP
            """,
            (client_ip,),
        ).fetchone()
    if lock is not None:
        retry_after = max(1, lock["retry_after"])
        raise HTTPException(
            status_code=429,
            detail=f"Too many failed sign-in attempts. Try again in {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )

    username_matches = credentials.username.strip() == settings["ADMIN_USERNAME"]
    password_matches = hmac.compare_digest(
        credentials.password, settings["ADMIN_PASSWORD"]
    )
    if not username_matches or not password_matches:
        with database.connection() as connection:
            connection.execute(
                """
                INSERT INTO admin_login_attempts (client_ip, failed_attempts)
                VALUES (%s, 1)
                ON CONFLICT (client_ip) DO UPDATE SET
                    failed_attempts = CASE
                        WHEN admin_login_attempts.locked_until IS NOT NULL
                             AND admin_login_attempts.locked_until <= CURRENT_TIMESTAMP
                        THEN 1
                        ELSE admin_login_attempts.failed_attempts + 1
                    END,
                    locked_until = CASE
                        WHEN CASE
                            WHEN admin_login_attempts.locked_until IS NOT NULL
                                 AND admin_login_attempts.locked_until <= CURRENT_TIMESTAMP
                            THEN 1
                            ELSE admin_login_attempts.failed_attempts + 1
                        END >= 5
                        THEN CURRENT_TIMESTAMP + INTERVAL '15 minutes'
                        ELSE NULL
                    END,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (client_ip,),
            )
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    with database.connection() as connection:
        connection.execute(
            "DELETE FROM admin_login_attempts WHERE client_ip = %s",
            (client_ip,),
        )
    token = create_access_token(
        settings["ADMIN_USERNAME"], "admin", settings["JWT_SECRET_KEY"]
    )
    response.headers["Cache-Control"] = "no-store"
    return {"access_token": token, "token_type": "bearer"}


@app.get("/api/v1/auth/me")
def current_user(user: dict = Depends(require_user)):
    return {"username": user["username"], "district": user["district"]}


@app.get("/api/v1/admin/users")
def list_users(
    database: Database = Depends(get_master_database),
    _: dict = Depends(require_admin),
):
    with database.connection() as connection:
        users = connection.execute(
            """
            SELECT user_id, username, district, is_active, created_at
            FROM app_users
            ORDER BY created_at DESC
            """
        ).fetchall()
    return users


@app.post("/api/v1/admin/users", status_code=status.HTTP_201_CREATED)
def create_user(
    user_input: NewUserInput,
    database: Database = Depends(get_master_database),
    settings: dict[str, str] = Depends(get_admin_settings),
    _: dict = Depends(require_admin),
):
    username = user_input.username.strip().lower()
    district = user_input.district.strip()
    if len(username) < 3 or not re.fullmatch(r"[a-zA-Z0-9_.-]+", username):
        raise HTTPException(status_code=422, detail="Enter a valid username.")
    if not district:
        raise HTTPException(status_code=422, detail="Enter the user's district.")

    prepare_tenant_database(user_input.database_url)
    encrypted_url = encrypt_database_url(
        user_input.database_url,
        settings["DATABASE_ENCRYPTION_KEY"],
    )
    try:
        with database.connection() as connection:
            user = connection.execute(
                """
                INSERT INTO app_users (
                    username, password_hash, database_url_encrypted, district
                )
                VALUES (%s, %s, %s, %s)
                RETURNING user_id, username, district, is_active, created_at
                """,
                (
                    username,
                    hash_password(user_input.password),
                    encrypted_url,
                    district,
                ),
            ).fetchone()
    except UniqueViolation as error:
        raise HTTPException(status_code=409, detail="That username already exists.") from error

    return user


@app.patch("/api/v1/admin/users/{user_id}")
def update_user_account(
    user_id: int,
    update: UpdateUserInput,
    settings: dict[str, str] = Depends(get_admin_settings),
    database: Database = Depends(get_master_database),
    _: dict = Depends(require_admin),
):
    fields = update.model_dump(exclude_unset=True)
    fields = {key: value for key, value in fields.items() if value is not None}
    if "district" in fields:
        fields["district"] = fields["district"].strip()
        if not fields["district"]:
            raise HTTPException(status_code=422, detail="District cannot be empty.")
    if not fields:
        raise HTTPException(status_code=422, detail="Provide an account change.")

    if "database_url" in fields:
        prepare_tenant_database(fields["database_url"])
        fields["database_url_encrypted"] = encrypt_database_url(
            fields.pop("database_url"),
            settings["DATABASE_ENCRYPTION_KEY"],
        )
    if "password" in fields:
        fields["password_hash"] = hash_password(fields.pop("password"))

    allowed_fields = {
        "password_hash",
        "database_url_encrypted",
        "district",
        "is_active",
    }
    assignments = ", ".join(
        "{} = %s".format(name) for name in fields if name in allowed_fields
    )
    values = [value for name, value in fields.items() if name in allowed_fields]
    values.append(user_id)
    with database.connection() as connection:
        user = connection.execute(
            """
            UPDATE app_users
            SET {}
            WHERE user_id = %s
            RETURNING user_id, username, district, is_active, created_at
            """.format(assignments),
            values,
        ).fetchone()
    if user is None:
        raise HTTPException(status_code=404, detail="User not found.")
    return user


@app.delete("/api/v1/admin/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user(
    user_id: int,
    database: Database = Depends(get_master_database),
    _: dict = Depends(require_admin),
):
    with database.connection() as connection:
        result = connection.execute(
            "DELETE FROM app_users WHERE user_id = %s",
            (user_id,),
        )
    if result.rowcount == 0:
        raise HTTPException(status_code=404, detail="User not found.")
    return None


def search_and_save_case(
    case_number: str,
    request: Request,
    user: dict,
    captcha_challenge_id: str | None = None,
    captcha_answer: str | None = None,
) -> dict:
    district = (user.get("district") or "").strip()
    if not district:
        raise HTTPException(
            status_code=409,
            detail="Your account has no assigned district. Contact the administrator.",
        )
    case_number = case_number.strip()
    if not case_number:
        raise HTTPException(status_code=422, detail="Case number is required.")
    challenge = None
    if captcha_challenge_id:
        if not captcha_answer:
            raise HTTPException(status_code=422, detail="Enter the CAPTCHA answer.")
        with _captcha_challenges_lock:
            challenge = _captcha_challenges.pop(captcha_challenge_id, None)
        if (
            challenge is None
            or challenge["expires_at"] <= time.monotonic()
            or challenge["user_id"] != user["user_id"]
            or challenge["case_number"] != case_number
        ):
            raise HTTPException(
                status_code=400,
                detail="CAPTCHA session expired. Start the case search again.",
            )
    elif captcha_answer:
        raise HTTPException(
            status_code=422,
            detail="A CAPTCHA session is required for this answer.",
        )
    try:
        if challenge is None:
            result = fetch_case_details(district, case_number)
        else:
            result = challenge["client"].complete_case_search(
                district,
                case_number,
                challenge["district_id"],
                captcha_answer,
            )
        case_data = map_search_result(result)
        proceeding_history = result.get("proceeding_history") or []
        if not isinstance(proceeding_history, list):
            raise HTTPException(
                status_code=502,
                detail="Court source returned an invalid proceeding history.",
            )
        official_data = {
            key: value
            for key, value in result.items()
            if key != "proceeding_history"
        }
        normalized_history = []
        for item in proceeding_history:
            if not isinstance(item, dict):
                raise HTTPException(
                    status_code=502,
                    detail="Court source returned an invalid proceeding record.",
                )
            normalized_history.append(
                {
                    key: str(item[key]) if item.get(key) is not None else None
                    for key in (
                        "serial_number",
                        "proceeding_date",
                        "stage",
                        "short_order",
                    )
                }
            )

        tenant_database = get_tenant_database(request, user)
        with tenant_database.connection() as connection:
            saved_case = connection.execute(
                """
                INSERT INTO cases (
                    case_title, case_title_urdu, case_number, case_district,
                    case_court, case_type, fir_number, fir_year, police_station,
                    next_hearing, case_status, lifecycle_status,
                    official_refreshed_at, official_data
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, CURRENT_TIMESTAMP, %s)
                ON CONFLICT (case_number, case_district) DO UPDATE SET
                    case_title = EXCLUDED.case_title,
                    case_title_urdu = EXCLUDED.case_title_urdu,
                    case_court = EXCLUDED.case_court,
                    case_type = EXCLUDED.case_type,
                    fir_number = EXCLUDED.fir_number,
                    fir_year = EXCLUDED.fir_year,
                    police_station = EXCLUDED.police_station,
                    next_hearing = EXCLUDED.next_hearing,
                    case_status = EXCLUDED.case_status,
                    official_refreshed_at = CURRENT_TIMESTAMP,
                    official_data = EXCLUDED.official_data,
                    updated_at = CURRENT_TIMESTAMP
                RETURNING *
                """,
                [case_data[name] for name in CASE_FIELDS] + [Jsonb(official_data)],
            ).fetchone()
            if normalized_history:
                connection.execute(
                    "DELETE FROM case_proceedings WHERE case_id = %s",
                    (saved_case["case_id"],),
                )
                for history_order, item in enumerate(normalized_history):
                    connection.execute(
                        """
                        INSERT INTO case_proceedings (
                            case_id, history_order, serial_number,
                            proceeding_date, stage, short_order
                        )
                        VALUES (%s, %s, %s, %s, %s, %s)
                        """,
                        (
                            saved_case["case_id"],
                            history_order,
                            item["serial_number"],
                            item["proceeding_date"],
                            item["stage"],
                            item["short_order"],
                        ),
                    )
            persisted_history = load_case_proceedings(
                connection, saved_case["case_id"]
            )
            saved_case = dict(saved_case)
            saved_case["proceeding_history"] = persisted_history
        return {**result, "saved_case": saved_case}
    except CaptchaChallengeRequired as error:
        _raise_captcha_challenge(error, user)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
    except RequestException as error:
        raise HTTPException(
            status_code=502,
            detail="Unable to connect to Punjab Judiciary website.",
        ) from error
    except (psycopg.Error, PoolTimeout, TimeoutError) as error:
        logger.exception("Could not save official case details because the tenant database is unavailable.")
        raise HTTPException(
            status_code=503,
            detail="Case database is temporarily unavailable. Please try again.",
        ) from error
    except HTTPException:
        raise
    except Exception as error:
        logger.exception("Case search or save failed.")
        raise HTTPException(
            status_code=500,
            detail="Unable to search or save this case.",
        ) from error


@app.post("/api/v1/search/case")
def search_case(
    case: CaseSearchInput,
    request: Request,
    user: dict = Depends(require_user),
):
    return search_and_save_case(
        case.case_number,
        request,
        user,
        case.captcha_challenge_id,
        case.captcha_answer,
    )


@app.get("/api/v1/cases/statuses")
def get_case_statuses(request: Request, user: dict = Depends(require_user)):
    database = get_tenant_database(request, user)
    try:
        with database.connection() as connection:
            rows = connection.execute(
                """
                SELECT DISTINCT case_status
                FROM cases
                WHERE case_status IS NOT NULL AND BTRIM(case_status) <> ''
                ORDER BY case_status
                """
            ).fetchall()
        return [row["case_status"] for row in rows]
    except (psycopg.Error, PoolTimeout, TimeoutError) as error:
        logger.exception("Could not list tenant case statuses.")
        raise HTTPException(
            status_code=503,
            detail="Case database is temporarily unavailable. Please try again.",
        ) from error


@app.get("/api/v1/cases")
def get_cases(
    request: Request,
    user: dict = Depends(require_user),
    status_filter: Annotated[
        str | None, Query(alias="status", max_length=100)
    ] = None,
    lifecycle_filter: Annotated[
        Literal["Active", "Closed"] | None, Query(alias="lifecycle")
    ] = None,
):
    database = get_tenant_database(request, user)
    try:
        with database.connection() as connection:
            filters = []
            parameters = []
            selected_status = status_filter.strip() if status_filter else ""
            if selected_status:
                filters.append("case_status = %s")
                parameters.append(selected_status)
            if lifecycle_filter:
                filters.append("lifecycle_status = %s")
                parameters.append(lifecycle_filter)
            where_clause = (
                " WHERE " + " AND ".join(filters) if filters else ""
            )
            return connection.execute(
                "SELECT * FROM cases"
                + where_clause
                + " ORDER BY updated_at DESC, case_id DESC",
                tuple(parameters),
            ).fetchall()
    except (psycopg.Error, PoolTimeout, TimeoutError) as error:
        logger.exception("Could not list tenant cases.")
        raise HTTPException(
            status_code=503,
            detail="Case database is temporarily unavailable. Please try again.",
        ) from error


@app.post("/api/v1/cases", status_code=status.HTTP_201_CREATED)
def create_case(
    case: CaseSearchInput,
    request: Request,
    user: dict = Depends(require_user),
):
    result = search_and_save_case(case.case_number, request, user)
    return result["saved_case"]


@app.get("/api/v1/cases/{case_id}")
def get_case(case_id: int, request: Request, user: dict = Depends(require_user)):
    database = get_tenant_database(request, user)
    try:
        with database.connection() as connection:
            case = connection.execute(
                "SELECT * FROM cases WHERE case_id = %s",
                (case_id,),
            ).fetchone()
            if case is not None:
                case = dict(case)
                case["proceeding_history"] = load_case_proceedings(
                    connection, case_id
                )
    except (psycopg.Error, PoolTimeout, TimeoutError) as error:
        logger.exception("Could not load a tenant case because its database is unavailable.")
        raise HTTPException(
            status_code=503,
            detail="Case database is temporarily unavailable. Please try again.",
        ) from error
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found.")
    return case


@app.patch("/api/v1/cases/{case_id}")
def patch_case(
    case_id: int,
    update: CaseUpdateInput,
    request: Request,
    user: dict = Depends(require_user),
):
    return update_case(
        get_tenant_database(request, user),
        case_id,
        update.model_dump(exclude_unset=True),
    )


@app.patch("/api/v1/updatecase")
def updatecase(
    update: UpdateCaseByIdInput,
    request: Request,
    user: dict = Depends(require_user),
):
    changes = update.model_dump(exclude_unset=True, exclude={"case_id"})
    return update_case(
        get_tenant_database(request, user),
        update.case_id,
        changes,
    )


@app.delete("/api/v1/cases/{case_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_case(case_id: int, request: Request, user: dict = Depends(require_user)):
    database = get_tenant_database(request, user)
    try:
        with database.connection() as connection:
            result = connection.execute(
                "DELETE FROM cases WHERE case_id = %s",
                (case_id,),
            )
    except (psycopg.Error, PoolTimeout, TimeoutError) as error:
        logger.exception("Could not delete a tenant case because its database is unavailable.")
        raise HTTPException(
            status_code=503,
            detail="Case database is temporarily unavailable. Please try again.",
        ) from error
    if result.rowcount == 0:
        raise HTTPException(status_code=404, detail="Case not found.")
    return None


if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host=os.getenv("HOST", "0.0.0.0"),
        port=int(os.getenv("PORT", "8000")),
        reload=os.getenv("RELOAD", "false").lower() == "true",
    )
