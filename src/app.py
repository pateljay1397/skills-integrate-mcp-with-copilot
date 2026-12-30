"""
High School Management System API

A super simple FastAPI application that lets students view extracurricular
activities and teachers manage registrations at Mergington High School.
"""

import base64
import binascii
import hashlib
import hmac
import json
import os
import secrets
import time
from json import JSONDecodeError
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from pydantic import BaseModel, Field
from fastapi.staticfiles import StaticFiles
from fastapi.responses import RedirectResponse

app = FastAPI(title="Mergington High School API",
              description="API for viewing and signing up for extracurricular activities")

# Mount the static files directory
current_dir = Path(__file__).parent
app.mount("/static", StaticFiles(directory=os.path.join(Path(__file__).parent,
          "static")), name="static")

TEACHERS_FILE = Path(os.getenv(
    "TEACHER_CREDENTIALS_FILE", current_dir / "teachers.json"
))
SESSION_SECRET = os.getenv("SESSION_SECRET", secrets.token_urlsafe(32)).encode()
SESSION_COOKIE = "teacher_session"
SESSION_DURATION_SECONDS = 8 * 60 * 60
PASSWORD_HASH_ITERATIONS = 600_000


class LoginRequest(BaseModel):
    username: str = Field(min_length=1)
    password: str = Field(min_length=1)


def _load_teacher_accounts() -> list[dict[str, str]]:
    try:
        with TEACHERS_FILE.open(encoding="utf-8") as teachers_file:
            config = json.load(teachers_file)
    except FileNotFoundError as error:
        raise HTTPException(
            status_code=503,
            detail="Teacher accounts are not configured",
        ) from error
    except JSONDecodeError as error:
        raise HTTPException(
            status_code=500,
            detail="Teacher accounts configuration is invalid",
        ) from error

    if not isinstance(config, dict) or not isinstance(config.get("teachers"), list):
        raise HTTPException(
            status_code=500,
            detail="Teacher accounts configuration is invalid",
        )

    teachers = config["teachers"]
    if any(
        not isinstance(teacher, dict)
        or not isinstance(teacher.get("username"), str)
        or not isinstance(teacher.get("password_hash"), str)
        for teacher in teachers
    ):
        raise HTTPException(
            status_code=500,
            detail="Teacher accounts configuration is invalid",
        )

    return teachers


def _verify_password(password: str, password_hash: str) -> bool:
    try:
        algorithm, iterations, salt, expected_hash = password_hash.split("$")
        if algorithm != "pbkdf2_sha256":
            raise ValueError("Unsupported password hash algorithm")
        iteration_count = int(iterations)
        if iteration_count < PASSWORD_HASH_ITERATIONS:
            raise ValueError("Password hash iteration count is too low")
        salt_bytes = base64.urlsafe_b64decode(salt.encode())
        expected_bytes = base64.urlsafe_b64decode(expected_hash.encode())
    except (ValueError, binascii.Error) as error:
        raise HTTPException(
            status_code=500,
            detail="Teacher accounts configuration is invalid",
        ) from error

    actual_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt_bytes, iteration_count
    )
    return hmac.compare_digest(actual_hash, expected_bytes)


def _create_session_token(username: str) -> str:
    expires_at = int(time.time()) + SESSION_DURATION_SECONDS
    claims = json.dumps(
        {"username": username, "expires_at": expires_at},
        separators=(",", ":"),
    ).encode()
    payload = base64.urlsafe_b64encode(claims).decode().rstrip("=")
    signature = hmac.new(
        SESSION_SECRET, payload.encode(), hashlib.sha256
    ).digest()
    encoded_signature = base64.urlsafe_b64encode(signature).decode().rstrip("=")
    return f"{payload}.{encoded_signature}"


def _is_authenticated(request: Request) -> bool:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return False

    try:
        payload, signature = token.split(".", 1)
        expected_signature = hmac.new(
            SESSION_SECRET, payload.encode(), hashlib.sha256
        ).digest()
        provided_signature = base64.urlsafe_b64decode(
            signature.encode() + b"=" * (-len(signature) % 4)
        )
        if not hmac.compare_digest(expected_signature, provided_signature):
            return False

        claims = json.loads(
            base64.urlsafe_b64decode(
                payload.encode() + b"=" * (-len(payload) % 4)
            )
        )
        return (
            isinstance(claims, dict)
            and isinstance(claims.get("username"), str)
            and any(
                hmac.compare_digest(
                    claims["username"].encode(), teacher["username"].encode()
                )
                for teacher in _load_teacher_accounts()
            )
            and isinstance(claims.get("expires_at"), int)
            and claims["expires_at"] > int(time.time())
        )
    except (ValueError, TypeError, KeyError, JSONDecodeError, binascii.Error):
        return False


def require_teacher(request: Request) -> None:
    if not _is_authenticated(request):
        raise HTTPException(status_code=401, detail="Teacher login required")


# In-memory activity database
activities = {
    "Chess Club": {
        "description": "Learn strategies and compete in chess tournaments",
        "schedule": "Fridays, 3:30 PM - 5:00 PM",
        "max_participants": 12,
        "participants": ["michael@mergington.edu", "daniel@mergington.edu"]
    },
    "Programming Class": {
        "description": "Learn programming fundamentals and build software projects",
        "schedule": "Tuesdays and Thursdays, 3:30 PM - 4:30 PM",
        "max_participants": 20,
        "participants": ["emma@mergington.edu", "sophia@mergington.edu"]
    },
    "Gym Class": {
        "description": "Physical education and sports activities",
        "schedule": "Mondays, Wednesdays, Fridays, 2:00 PM - 3:00 PM",
        "max_participants": 30,
        "participants": ["john@mergington.edu", "olivia@mergington.edu"]
    },
    "Soccer Team": {
        "description": "Join the school soccer team and compete in matches",
        "schedule": "Tuesdays and Thursdays, 4:00 PM - 5:30 PM",
        "max_participants": 22,
        "participants": ["liam@mergington.edu", "noah@mergington.edu"]
    },
    "Basketball Team": {
        "description": "Practice and play basketball with the school team",
        "schedule": "Wednesdays and Fridays, 3:30 PM - 5:00 PM",
        "max_participants": 15,
        "participants": ["ava@mergington.edu", "mia@mergington.edu"]
    },
    "Art Club": {
        "description": "Explore your creativity through painting and drawing",
        "schedule": "Thursdays, 3:30 PM - 5:00 PM",
        "max_participants": 15,
        "participants": ["amelia@mergington.edu", "harper@mergington.edu"]
    },
    "Drama Club": {
        "description": "Act, direct, and produce plays and performances",
        "schedule": "Mondays and Wednesdays, 4:00 PM - 5:30 PM",
        "max_participants": 20,
        "participants": ["ella@mergington.edu", "scarlett@mergington.edu"]
    },
    "Math Club": {
        "description": "Solve challenging problems and participate in math competitions",
        "schedule": "Tuesdays, 3:30 PM - 4:30 PM",
        "max_participants": 10,
        "participants": ["james@mergington.edu", "benjamin@mergington.edu"]
    },
    "Debate Team": {
        "description": "Develop public speaking and argumentation skills",
        "schedule": "Fridays, 4:00 PM - 5:30 PM",
        "max_participants": 12,
        "participants": ["charlotte@mergington.edu", "henry@mergington.edu"]
    }
}


@app.get("/")
def root():
    return RedirectResponse(url="/static/index.html")


@app.get("/activities")
def get_activities():
    return activities


@app.get("/auth/status")
def get_auth_status(request: Request):
    return {"authenticated": _is_authenticated(request)}


@app.post("/auth/login")
def login(credentials: LoginRequest, request: Request, response: Response):
    teachers = _load_teacher_accounts()
    authenticated = any(
        hmac.compare_digest(
            credentials.username.encode(), teacher["username"].encode()
        )
        and _verify_password(credentials.password, teacher["password_hash"])
        for teacher in teachers
    )
    if not authenticated:
        raise HTTPException(status_code=401, detail="Invalid username or password")

    response.set_cookie(
        key=SESSION_COOKIE,
        value=_create_session_token(credentials.username),
        max_age=SESSION_DURATION_SECONDS,
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="strict",
        path="/",
    )
    return {"authenticated": True}


@app.post("/auth/logout")
def logout(response: Response):
    response.delete_cookie(
        key=SESSION_COOKIE,
        httponly=True,
        samesite="strict",
        path="/",
    )
    return {"authenticated": False}


@app.post("/activities/{activity_name}/signup")
def signup_for_activity(
    activity_name: str, email: str, _: None = Depends(require_teacher)
):
    """Sign up a student for an activity"""
    # Validate activity exists
    if activity_name not in activities:
        raise HTTPException(status_code=404, detail="Activity not found")

    # Get the specific activity
    activity = activities[activity_name]

    # Validate student is not already signed up
    if email in activity["participants"]:
        raise HTTPException(
            status_code=400,
            detail="Student is already signed up"
        )

    # Add student
    activity["participants"].append(email)
    return {"message": f"Signed up {email} for {activity_name}"}


@app.delete("/activities/{activity_name}/unregister")
def unregister_from_activity(
    activity_name: str, email: str, _: None = Depends(require_teacher)
):
    """Unregister a student from an activity"""
    # Validate activity exists
    if activity_name not in activities:
        raise HTTPException(status_code=404, detail="Activity not found")

    # Get the specific activity
    activity = activities[activity_name]

    # Validate student is signed up
    if email not in activity["participants"]:
        raise HTTPException(
            status_code=400,
            detail="Student is not signed up for this activity"
        )

    # Remove student
    activity["participants"].remove(email)
    return {"message": f"Unregistered {email} from {activity_name}"}
