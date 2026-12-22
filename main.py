import datetime as dt
import os
import hyundai_kia_connect_api
import inspect
import json
import time
import uuid
from upstash_redis import Redis
from hyundai_kia_connect_api.ApiImpl import OTPRequest
from hyundai_kia_connect_api.const import OTP_NOTIFY_TYPE

from flask import Flask, request, jsonify
from hyundai_kia_connect_api import (
    VehicleManager,
    ClimateRequestOptions,
    Token,
)
from hyundai_kia_connect_api.exceptions import (
    AuthenticationError,
    AuthenticationOTPRequired,
)

app = Flask(__name__)

# =========================
# Environment Variables
# =========================
USERNAME = os.environ.get("KIA_USERNAME")
PASSWORD = os.environ.get("KIA_PASSWORD")
PIN = os.environ.get("KIA_PIN")
SECRET_KEY = os.environ.get("SECRET_KEY")
VEHICLE_ID = os.environ.get("VEHICLE_ID")  # Optional
KIA_REFRESH_TOKEN = os.environ.get("KIA_REFRESH_TOKEN")
KIA_DEVICE_ID = os.environ.get("KIA_DEVICE_ID")


# =========================
# Redis Connection (lazy, never crashes startup)
# =========================
REDIS_URL = os.environ.get("KV_REST_API_URL") or os.environ.get("UPSTASH_REDIS_REST_URL")
REDIS_TOKEN = os.environ.get("KV_REST_API_TOKEN") or os.environ.get("UPSTASH_REDIS_REST_TOKEN")

redis_client = None

if REDIS_URL and REDIS_TOKEN:
    try:
        redis_client = Redis(url=REDIS_URL, token=REDIS_TOKEN)
    except Exception as e:  # bad URL etc.
        print(f"Redis client init failed: {type(e).__name__}")
        redis_client = None

CREDENTIALS_KEY = "kia:auth:credentials"
OTP_PENDING_KEY = "kia:auth:otp_pending"


class SetupRequired(Exception):
    """Raised when the deployment is not configured enough to talk to Kia."""

    def __init__(self, message, details=None, status_code=503):
        super().__init__(message)
        self.message = message
        self.details = details or {}
        self.status_code = status_code


def _is_placeholder(value):
    return (not value) or str(value).startswith("REPLACE_WITH_")


def config_report():
    missing = [
        name for name, val in (
            ("KIA_USERNAME", USERNAME),
            ("KIA_PASSWORD", PASSWORD),
            ("KIA_PIN", PIN),
            ("SECRET_KEY", SECRET_KEY),
        )
        if _is_placeholder(val)
    ]
    return {
        "kia_credentials_configured": not any(
            n in missing for n in ("KIA_USERNAME", "KIA_PASSWORD", "KIA_PIN")
        ),
        "secret_key_configured": "SECRET_KEY" not in missing,
        "placeholder_or_missing_env": missing,
        "redis_configured": redis_client is not None,
    }


def _require_config(need_redis=True):
    report = config_report()
    problems = []
    if report["placeholder_or_missing_env"]:
        problems.append(
            "Replace placeholder/missing environment variables in Vercel: "
            + ", ".join(report["placeholder_or_missing_env"])
        )
    if need_redis and redis_client is None:
        problems.append(
            "Attach an Upstash Redis store to this Vercel project "
            "(needs KV_REST_API_URL and KV_REST_API_TOKEN) and redeploy"
        )
    if problems:
        raise SetupRequired("Setup incomplete.", {"problems": problems, **report})


def _load_stored_credentials():
    """Return (refresh_token, device_id) from Redis, or (None, None)."""
    if redis_client is None:
        return None, None
    stored = redis_client.get(CREDENTIALS_KEY)
    if isinstance(stored, str):
        try:
            stored = json.loads(stored)
        except ValueError:
            stored = None
    if not isinstance(stored, dict):
        return None, None
    return stored.get("refresh_token"), stored.get("device_id")


def _session_saved():
    try:
        rt, did = _load_stored_credentials()
        return bool(rt and did)
    except Exception:
        return False


vehicle_manager = None


def get_vehicle_manager():
    global vehicle_manager
    if vehicle_manager is None:
        vehicle_manager = VehicleManager(
            region=3,  # USA
            brand=1,   # Kia
            username=USERNAME or "",
            password=PASSWORD or "",
            pin=str(PIN or ""),
        )
    return vehicle_manager



# =========================
# Sanitized Kia error reporting
# =========================
# Only Kia's "status" object fields are ever surfaced. Response headers, cookies,
# tokens, credentials, emails and phone numbers are never logged or returned.
_KIA_STATUS_FIELDS = ("statusCode", "errorType", "errorCode", "errorMessage")


def _redact_kia_text(value):
    import re
    text = str(value)[:300]
    text = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "[redacted-email]", text)
    text = re.sub(r"\+?\d[\d\s().-]{6,}\d", "[redacted-number]", text)
    text = re.sub(r"[A-Za-z0-9_+/=-]{24,}", "[redacted-token]", text)
    for secret in (USERNAME, PASSWORD, PIN, SECRET_KEY):
        if secret and len(str(secret)) >= 3:
            text = text.replace(str(secret), "[redacted]")
    return text


def _find_kia_status(obj, depth=0):
    if depth > 4:
        return None
    if isinstance(obj, dict):
        status = obj.get("status")
        if isinstance(status, dict) and any(k in status for k in _KIA_STATUS_FIELDS):
            return status
        for v in obj.values():
            found = _find_kia_status(v, depth + 1)
            if found is not None:
                return found
    return None


def kia_error_summary(exc):
    """Extract only Kia's status fields from an exception chain."""
    import re
    summary = {}
    decoder = json.JSONDecoder()
    seen = set()
    current = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        resp = getattr(current, "response", None)
        http_status = getattr(resp, "status_code", None)
        if isinstance(http_status, int) and "kia_http_status" not in summary:
            summary["kia_http_status"] = http_status
        texts = [str(current)]
        body = getattr(resp, "text", None)
        if isinstance(body, str):
            texts.append(body)
        for text in texts:
            # Cut off anything from the library's "headers ..." / "cookies ..." dump.
            cut = len(text)
            for marker in (" headers ", " cookies ", "Headers:"):
                idx = text.find(marker)
                if idx != -1:
                    cut = min(cut, idx)
            text = text[:cut]
            if "kia_error_code" not in summary and "kia_status_code" not in summary:
                for m in re.finditer(r"\{", text):
                    try:
                        obj, _ = decoder.raw_decode(text, m.start())
                    except ValueError:
                        continue
                    status = _find_kia_status(obj)
                    if status is None and isinstance(obj, dict) and any(
                        k in obj for k in ("statusCode", "errorCode", "errorMessage")
                    ):
                        status = obj
                    if status is None:
                        continue
                    if "statusCode" in status:
                        summary["kia_status_code"] = status.get("statusCode")
                    if "errorType" in status:
                        summary["kia_error_type"] = status.get("errorType")
                    if "errorCode" in status:
                        summary["kia_error_code"] = status.get("errorCode")
                    if status.get("errorMessage") not in (None, ""):
                        summary["kia_error_message"] = _redact_kia_text(status.get("errorMessage"))
                    break
            if "kia_error_message" not in summary:
                m = re.search(r"(?:OTP verification failed|Invalid Email or Password):\s*(.+)$", text.strip())
                if m and m.group(1).strip():
                    summary["kia_error_message"] = _redact_kia_text(m.group(1).strip())
        current = current.__cause__ or current.__context__
    for key in ("kia_status_code", "kia_error_type", "kia_error_code"):
        if key in summary and not isinstance(summary[key], (int, float, str, type(None))):
            summary.pop(key)
        elif isinstance(summary.get(key), str):
            summary[key] = _redact_kia_text(summary[key])[:40]
    return summary


def _kia_failure(exc, where, message):
    summary = {}
    try:
        summary = kia_error_summary(exc)
    except Exception:
        summary = {}
    print("Kia error summary: " + json.dumps({
        "where": where,
        "exception_type": type(exc).__name__,
        **summary,
    }))
    return jsonify({
        "status": "error",
        "error_type": type(exc).__name__,
        "message": message,
        **summary,
    }), 502


# =========================
# Helper Functions
# =========================
def authorize_request():
    # Fail closed if SECRET_KEY is unset. A REPLACE_WITH_ placeholder still has to
    # be sent exactly, so unauthenticated callers always get 401.
    if not SECRET_KEY:
        return False
    header = (request.headers.get("Authorization") or "").strip()
    if not header:
        return False
    import hmac
    if hmac.compare_digest(header.encode(), SECRET_KEY.encode()):
        return True
    if header.lower().startswith("bearer "):
        return hmac.compare_digest(header[7:].strip().encode(), SECRET_KEY.encode())
    return False

def ensure_authenticated():
    _require_config()
    vehicle_manager = get_vehicle_manager()

    credentials_key = CREDENTIALS_KEY
    lock_key = "kia:auth:refresh_lock"
    lock_id = str(uuid.uuid4())

    # Prevent concurrent Vercel instances from refreshing
    # the same Kia credentials.
    acquired = False

    try:
        for attempt in range(10):
            acquired = bool(
                redis_client.set(lock_key, lock_id, nx=True, ex=120)
            )
            if acquired:
                break
            time.sleep(0.5)
    except Exception as e:
        raise SetupRequired(
            "Could not reach Upstash Redis. Check KV_REST_API_URL / KV_REST_API_TOKEN.",
            {"error_type": type(e).__name__},
        )
    if not acquired:
        raise RuntimeError("Kia authentication refresh is busy")

    try:
        stored = redis_client.get(credentials_key)

        if isinstance(stored, str):
            stored = json.loads(stored)

        if not isinstance(stored, dict):
            raise SetupRequired(
                "No saved Kia session in Redis. Complete the one-time OTP login first.",
                {"next_step": "POST /otp_start, then POST /otp_send, then POST /otp_verify with the code."},
                status_code=409,
            )

        refresh_token = stored.get("refresh_token")
        device_id = stored.get("device_id")

        if not refresh_token or not device_id:
            raise SetupRequired(
                "Saved Kia session in Redis is incomplete. Redo the one-time OTP login.",
                {"next_step": "POST /otp_start, then POST /otp_send, then POST /otp_verify with the code."},
                status_code=409,
            )

        # Reload the latest saved credentials, even if this
        # Vercel instance was initialized earlier.
        current_token = get_vehicle_manager().token

        if (
            current_token is None
            or current_token.refresh_token != refresh_token
            or current_token.device_id != device_id
        ):
            get_vehicle_manager().token = Token(
                username=USERNAME,
                password=PASSWORD,
                access_token="",
                refresh_token=refresh_token,
                device_id=device_id,
                valid_until=dt.datetime.min.replace(
                    tzinfo=dt.timezone.utc
                ),
                pin=str(PIN),
            )
            get_vehicle_manager().vehicles = {}

        # Authenticate using the newest saved credentials.
        get_vehicle_manager().check_and_refresh_token()

        updated = get_vehicle_manager().token

        if not updated or not updated.refresh_token or not updated.device_id:
            raise RuntimeError("Kia returned incomplete credentials")

        # Save credentials if Kia rotated them.
        if (
            updated.refresh_token != refresh_token
            or updated.device_id != device_id
        ):
            redis_client.set(
                credentials_key,
                {
                    "refresh_token": updated.refresh_token,
                    "device_id": updated.device_id
                }
            )
            print("Kia authentication credentials updated in Redis")

    finally:
        # Release only the lock owned by this request.
        # Never delete another instance's lock.
        redis_client.eval(
            """
            if redis.call("GET", KEYS[1]) == ARGV[1] then
                return redis.call("DEL", KEYS[1])
            end
            return 0
            """,
            keys=[lock_key],
            args=[lock_id]
        )


def refresh_and_sync():
    """
    Refresh token and sync vehicle state
    """
    ensure_authenticated()
    get_vehicle_manager().update_all_vehicles_with_cached_state()


def get_vehicle_id():
    """
    Return VEHICLE_ID if provided, otherwise
    dynamically select the first vehicle.
    """
    if VEHICLE_ID:
        return VEHICLE_ID

    vehicles = get_vehicle_manager().vehicles
    if not vehicles:
        raise ValueError("No vehicles found on the Kia account.")

    first_vehicle_id = next(iter(vehicles.keys()))
    return first_vehicle_id


# =========================
# Logging
# =========================
@app.before_request
def log_request_info():
    print(f"Incoming request: {request.method} {request.path}")


# =========================
# Routes
# =========================
@app.route("/", methods=["GET"])
def root():
    report = config_report()
    redis_ok = False
    session_saved = False
    if redis_client is not None:
        try:
            redis_ok = bool(redis_client.ping())
            session_saved = _session_saved() if redis_ok else False
        except Exception:
            redis_ok = False
    ready = (
        report["kia_credentials_configured"]
        and report["secret_key_configured"]
        and redis_ok
        and session_saved
    )
    return jsonify({
        "status": "OK",
        "service": "Kia Vehicle Control API",
        "ready_for_commands": ready,
        "setup": {
            **report,
            "redis_reachable": redis_ok,
            "kia_session_saved": session_saved,
        },
    }), 200


@app.route("/auth_status", methods=["GET"])
def auth_status():
    if not authorize_request():
        return jsonify({"error": "Unauthorized"}), 401

    try:
        ensure_authenticated()

        return jsonify({
            "status": "authenticated"
        }), 200

    except AuthenticationError as e:
        return jsonify({
            "status": "authentication_failed",
            "error_type": type(e).__name__,
            "message": str(e)
        }), 401

    except SetupRequired as e:
        return _handle_setup_required(e)
    except Exception as e:
        return jsonify({
            "status": "authentication_failed",
            "error_type": type(e).__name__,
            "message": str(e)
        }), 500


@app.route("/list_vehicles", methods=["GET"])
def list_vehicles():
    if not authorize_request():
        return jsonify({"error": "Unauthorized"}), 401

    try:
        refresh_and_sync()

        vehicles = get_vehicle_manager().vehicles
        if not vehicles:
            return jsonify({"error": "No vehicles found"}), 404

        vehicle_list = [
            {
                "name": v.name,
                "id": v.id,
                "model": v.model,
                "year": v.year
            }
            for v in vehicles.values()
        ]

        return jsonify({
            "status": "success",
            "vehicles": vehicle_list
        }), 200

    except AuthenticationError as e:
        return jsonify({
            "error": "Authentication failed",
            "details": str(e),
            "action": "Open Kia app and complete 2FA"
        }), 401

    except SetupRequired as e:
        return _handle_setup_required(e)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/start_climate", methods=["POST"])
def start_climate():
    if not authorize_request():
        return jsonify({"error": "Unauthorized"}), 401

    try:
        refresh_and_sync()
        vehicle_id = get_vehicle_id()

        climate_options = ClimateRequestOptions(
            set_temp=72,
            duration=10
        )

        result = get_vehicle_manager().start_climate(vehicle_id, climate_options)

        return jsonify({
            "status": "climate_started",
            "result": result
        }), 200

    except AuthenticationError as e:
        return jsonify({
            "error": "Authentication failed",
            "details": str(e),
            "action": "Open Kia app and complete 2FA"
        }), 401

    except SetupRequired as e:
        return _handle_setup_required(e)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/stop_climate", methods=["POST"])
def stop_climate():
    if not authorize_request():
        return jsonify({"error": "Unauthorized"}), 401

    try:
        refresh_and_sync()
        vehicle_id = get_vehicle_id()

        result = get_vehicle_manager().stop_climate(vehicle_id)

        return jsonify({
            "status": "climate_stopped",
            "result": result
        }), 200

    except AuthenticationError as e:
        return jsonify({
            "error": "Authentication failed",
            "details": str(e),
            "action": "Open Kia app and complete 2FA"
        }), 401

    except SetupRequired as e:
        return _handle_setup_required(e)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/unlock_car", methods=["POST"])
def unlock_car():
    if not authorize_request():
        return jsonify({"error": "Unauthorized"}), 401

    try:
        refresh_and_sync()
        vehicle_id = get_vehicle_id()

        result = get_vehicle_manager().unlock(vehicle_id)

        return jsonify({
            "status": "car_unlocked",
            "result": result
        }), 200

    except AuthenticationError as e:
        return jsonify({
            "error": "Authentication failed",
            "details": str(e),
            "action": "Open Kia app and complete 2FA"
        }), 401

    except SetupRequired as e:
        return _handle_setup_required(e)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# @app.route("/lock_car", methods=["POST"])
# def lock_car():
#     if not authorize_request():
#         return jsonify({"error": "Unauthorized"}), 401

#     try:
#         refresh_and_sync()
#         vehicle_id = get_vehicle_id()
        
        # Issue the mechanical lock command
#         result = get_vehicle_manager().lock(vehicle_id)

#     except AuthenticationError as e:
#         return jsonify({
#             "error": "Authentication failed",
#             "details": str(e),
#           "action": "Open Kia app and complete 2FA"
#         }), 401
#     except Exception as e:
        # Catch any unpatched API library hiccups and verify it locked
#         pass

    # Force a clean JSON success string to your iPhone
#     return jsonify({
#         "status": "success"
#     }), 200

@app.route("/lock_car", methods=["POST"])
def lock_car():
    if not authorize_request():
        return jsonify({"error": "Unauthorized"}), 401

    stage = "starting"

    try:
        stage = "refreshing_vehicle_state"
        refresh_and_sync()

        stage = "getting_vehicle_id"
        vehicle_id = get_vehicle_id()

        stage = "sending_lock_command"
        result = get_vehicle_manager().lock(vehicle_id)

        return jsonify({
            "status": "lock_command_completed",
            "result": result
        }), 200

    except AuthenticationError as e:
        return jsonify({
            "status": "authentication_failed",
            "stage": stage,
            "error_type": type(e).__name__,
            "message": str(e)
        }), 401

    except SetupRequired as e:
        return _handle_setup_required(e)
    except Exception as e:
        return jsonify({
            "status": "lock_result_unknown",
            "stage": stage,
            "error_type": type(e).__name__,
            "message": str(e),
            "note": (
                "The Kia server may have accepted the lock command "
                "even though the library reported an error."
            )
        }), 202

@app.route("/vehicle_status", methods=["GET"])
def vehicle_status():
    if not authorize_request():
        return jsonify({"error": "Unauthorized"}), 401

    try:
        refresh_and_sync()
        vehicle_id = get_vehicle_id()
        vehicle = get_vehicle_manager().get_vehicle(vehicle_id)

        return jsonify({
            "status": "success",
            "vehicle": {
                "name": getattr(vehicle, "name", None),
                "model": getattr(vehicle, "model", None),
                "year": getattr(vehicle, "year", None),

                # Likely useful state fields
                "is_locked": getattr(vehicle, "is_locked", None),
                "engine_is_running": getattr(
                    vehicle, "engine_is_running", None
                ),
                "doors": getattr(vehicle, "doors", None),
                "trunk_is_open": getattr(
                    vehicle, "trunk_is_open", None
                ),
                "hood_is_open": getattr(
                    vehicle, "hood_is_open", None
                ),
                "last_updated_at": str(
                    getattr(vehicle, "last_updated_at", None)
                )
            }
        }), 200

    except AuthenticationError as e:
        return jsonify({
            "error": "Authentication failed",
            "details": str(e),
            "action": "Open Kia app and complete 2FA"
        }), 401

    except SetupRequired as e:
        return _handle_setup_required(e)
    except Exception as e:
        return jsonify({
            "error": "Unable to retrieve vehicle status",
            "details": str(e)
        }), 500

@app.route("/auto_lock", methods=["POST"])
def auto_lock():
    if not authorize_request():
        return jsonify({
            "status": "error",
            "action": "not_authorized",
            "message": "Authorization failed."
        }), 401

    stage = "starting"

    try:
        # Get the latest available vehicle state from Kia.
        stage = "refreshing_vehicle_state"
        refresh_and_sync()

        stage = "getting_vehicle"
        vehicle_id = get_vehicle_id()
        vehicle = get_vehicle_manager().get_vehicle(vehicle_id)

        engine_is_running = bool(
            getattr(vehicle, "engine_is_running", False)
        )
        is_locked = bool(
            getattr(vehicle, "is_locked", False)
        )
        last_updated_at = str(
            getattr(vehicle, "last_updated_at", None)
        )

        # Do nothing if the EV9 is still running.
        if engine_is_running:
            return jsonify({
                "status": "success",
                "action": "skipped",
                "reason": "engine_running",
                "message": "EV9 was not locked because it is still running.",
                "vehicle": {
                    "engine_is_running": True,
                    "is_locked": is_locked,
                    "last_updated_at": last_updated_at
                }
            }), 200

        # Do nothing if the EV9 is already locked.
        if is_locked:
            return jsonify({
                "status": "success",
                "action": "skipped",
                "reason": "already_locked",
                "message": "EV9 was already locked.",
                "vehicle": {
                    "engine_is_running": False,
                    "is_locked": True,
                    "last_updated_at": last_updated_at
                }
            }), 200

        # Vehicle is off and unlocked, so send the lock command.
        stage = "sending_lock_command"
        result = get_vehicle_manager().lock(vehicle_id)

        return jsonify({
            "status": "success",
            "action": "lock_command_sent",
            "reason": "vehicle_off_and_unlocked",
            "message": "Lock command was sent to the EV9.",
            "vehicle_before_command": {
                "engine_is_running": False,
                "is_locked": False,
                "last_updated_at": last_updated_at
            },
            # The lock command is asynchronous, so this does not claim
            # that the vehicle has already confirmed the new state.
            "lock_confirmation": "pending",
            "result": result
        }), 200

    except AuthenticationOTPRequired as e:
        return jsonify({
            "status": "error",
            "action": "not_locked",
            "reason": "otp_required",
            "message": "Kia authentication requires OTP.",
            "stage": stage,
            "error_type": type(e).__name__,
            "details": str(e),
            "next_step": "Run /otp_start, /otp_send, and /otp_verify."
        }), 401
        
    except AuthenticationError as e:
        return jsonify({
            "status": "error",
            "action": "not_locked",
            "reason": "authentication_failed",
            "message": "Kia authentication failed.",
            "stage": stage,
            "error_type": type(e).__name__,
            "details": str(e)
        }), 401

    except SetupRequired as e:
        return _handle_setup_required(e)
    except Exception as e:
        return jsonify({
            "status": "warning",
            "action": "lock_result_unknown",
            "reason": "kia_command_error",
            "message": (
                "The lock result could not be confirmed. "
                "Kia may still have accepted the command."
            ),
            "stage": stage,
            "error_type": type(e).__name__,
            "details": str(e)
        }), 202

def _save_session(token):
    redis_client.set(
        CREDENTIALS_KEY,
        {"refresh_token": token.refresh_token, "device_id": token.device_id},
    )


def _load_pending_otp():
    pending = redis_client.get(OTP_PENDING_KEY)
    if isinstance(pending, str):
        try:
            pending = json.loads(pending)
        except ValueError:
            pending = None
    return pending if isinstance(pending, dict) else None


def _restore_pending_otp():
    """Rebuild the in-memory OTP challenge on whichever instance handles this request."""
    pending = _load_pending_otp()
    if not pending or not pending.get("otp_key"):
        raise SetupRequired(
            "No pending OTP login found (it may have expired after 15 minutes).",
            {"next_step": "POST /otp_start first."},
            status_code=409,
        )
    vm = get_vehicle_manager()
    vm.otp_request = OTPRequest(
        request_id=pending.get("request_id"),
        otp_key=pending.get("otp_key"),
        has_email=pending.get("has_email"),
        has_sms=pending.get("has_sms"),
        email=None,
        sms=None,
    )
    if pending.get("device_id"):
        vm.api.device_id = pending["device_id"]
    return vm


@app.route("/otp_start", methods=["POST"])
def kia_otp_start():
    if not authorize_request():
        return jsonify({"error": "Unauthorized"}), 401

    try:
        _require_config()
        vm = get_vehicle_manager()
        result = vm.login()

        if result is True:
            token = vm.token
            if not token or not token.refresh_token or not token.device_id:
                raise RuntimeError("Kia returned incomplete credentials")
            _save_session(token)
            return jsonify({
                "status": "authenticated",
                "otp_required": False,
                "session_saved_to_redis": True,
                "message": "Kia login completed without OTP. Session saved to Redis.",
            }), 200

        if isinstance(result, OTPRequest):
            redis_client.set(
                OTP_PENDING_KEY,
                {
                    "otp_key": result.otp_key,
                    "request_id": result.request_id,
                    "device_id": vm.api.device_id,
                    "has_email": result.has_email,
                    "has_sms": result.has_sms,
                },
                ex=900,
            )
            return jsonify({
                "status": "otp_required",
                "otp_required": True,
                "has_email": result.has_email,
                "has_sms": result.has_sms,
                "message": "Kia requires a one-time code. Next: POST /otp_send.",
                "next_step": "POST /otp_send with JSON {\"method\": \"email\"} (or \"sms\"), then POST /otp_verify with JSON {\"otp\": \"<code>\"}.",
            }), 200

        return jsonify({
            "status": "error",
            "message": "Unexpected login result."
        }), 500

    except SetupRequired as e:
        return _handle_setup_required(e)
    except Exception as e:
        return _kia_failure(
            e, "/otp_start", "Kia login failed. Check KIA_USERNAME / KIA_PASSWORD in Vercel."
        )


@app.route("/otp_send", methods=["POST"])
def kia_otp_send():
    if not authorize_request():
        return jsonify({"error": "Unauthorized"}), 401

    try:
        _require_config()
        data = request.get_json(silent=True) or {}
        method = str(data.get("method", "email")).lower()

        if method == "sms":
            notify_type = OTP_NOTIFY_TYPE.SMS
        else:
            method = "email"
            notify_type = OTP_NOTIFY_TYPE.EMAIL

        vm = _restore_pending_otp()
        vm.send_otp(notify_type)

        return jsonify({
            "status": "success",
            "otp_sent": True,
            "message": f"OTP sent by {method}.",
            "next_step": "POST /otp_verify with JSON {\"otp\": \"<code from Kia>\"}.",
        }), 200

    except SetupRequired as e:
        return _handle_setup_required(e)
    except Exception as e:
        return _kia_failure(
            e, "/otp_send", "Could not send the OTP. Run POST /otp_start again."
        )


@app.route("/otp_verify", methods=["POST"])
def kia_otp_verify():
    if not authorize_request():
        return jsonify({"error": "Unauthorized"}), 401

    try:
        _require_config()
        data = request.get_json(silent=True) or {}
        otp_code = str(data.get("otp", "")).strip()

        if not otp_code:
            return jsonify({
                "status": "error",
                "message": "Missing OTP code."
            }), 400

        vm = _restore_pending_otp()
        vm.verify_otp_and_complete_login(otp_code)

        token = vm.token

        if not token or not token.refresh_token or not token.device_id:
            raise RuntimeError("Kia returned incomplete credentials")

        _save_session(token)
        try:
            redis_client.delete(OTP_PENDING_KEY)
        except Exception:
            pass

        return jsonify({
            "status": "success",
            "session_saved_to_redis": True,
            "message": "OTP verified and Kia login completed. Session saved to Redis.",
        }), 200

    except SetupRequired as e:
        return _handle_setup_required(e)
    except Exception as e:
        return _kia_failure(
            e, "/otp_verify", "OTP verification failed. Check the newest code, or run POST /otp_start again."
        )


@app.route("/redis_status", methods=["GET"])
def redis_status():
    if not authorize_request():
        return jsonify({"error": "Unauthorized"}), 401

    if redis_client is None:
        return jsonify({
            "status": "error",
            "message": "Redis environment variables missing"
        }), 503

    try:
        result = redis_client.ping()
        return jsonify({
            "status": "success",
            "redis": result
        }), 200

    except SetupRequired as e:
        return _handle_setup_required(e)
    except Exception:
        return jsonify({
            "status": "error",
            "message": "Redis connection failed"
        }), 503


@app.route("/redis_auth_status", methods=["GET"])
def redis_auth_status():
    if not authorize_request():
        return jsonify({"error": "Unauthorized"}), 401

    if redis_client is None:
        return jsonify({
            "status": "error",
            "message": "Redis is unavailable"
        }), 503

    try:
        stored = redis_client.get("kia:auth:credentials")

        # Upstash returns JSON-serialized dictionaries as strings.
        if isinstance(stored, str):
            stored = json.loads(stored)

        if not isinstance(stored, dict):
            return jsonify({
                "status": "error",
                "message": "Redis credentials missing or invalid"
            }), 503

        credentials_found = bool(
            stored.get("refresh_token")
            and stored.get("device_id")
        )

        return jsonify({
            "status": "success",
            "credentials_found": credentials_found,
            "matches_vercel": (
                stored.get("refresh_token") == KIA_REFRESH_TOKEN
                and stored.get("device_id") == KIA_DEVICE_ID
            )
        }), 200

    except SetupRequired as e:
        return _handle_setup_required(e)
    except Exception:
        return jsonify({
            "status": "error",
            "message": "Unable to read Redis credentials"
        }), 503



@app.route("/force_vehicle_refresh", methods=["POST"])
def force_vehicle_refresh():
    if not authorize_request():
        return jsonify({"error": "Unauthorized"}), 401

    if redis_client is None:
        return jsonify({
            "status": "error",
            "message": "Redis unavailable"
        }), 503

    try:
        # Limit forced refreshes to once every 5 minutes.
        allowed = redis_client.set(
            "kia:diagnostics:force_refresh_cooldown",
            "1",
            nx=True,
            ex=300
        )

        if not allowed:
            return jsonify({
                "status": "rate_limited",
                "message": "Try again after 5 minutes."
            }), 429

        refresh_and_sync()
        vehicle_id = get_vehicle_id()
        vehicle = get_vehicle_manager().get_vehicle(vehicle_id)

        before = {
            "engine_is_running": vehicle.engine_is_running,
            "is_locked": vehicle.is_locked,
            "last_updated_at": str(vehicle.last_updated_at)
        }

        get_vehicle_manager().force_refresh_vehicle_state(vehicle_id)

        # Re-read the cached state after requesting refresh.
        get_vehicle_manager().update_vehicle_with_cached_state(vehicle_id)
        vehicle = get_vehicle_manager().get_vehicle(vehicle_id)

        return jsonify({
            "status": "success",
            "message": "Forced refresh request completed.",
            "before": before,
            "after": {
                "engine_is_running": vehicle.engine_is_running,
                "is_locked": vehicle.is_locked,
                "last_updated_at": str(vehicle.last_updated_at)
            }
        }), 200

    except SetupRequired as e:
        return _handle_setup_required(e)
    except Exception as e:
        return jsonify({
            "status": "error",
            "error_type": type(e).__name__,
            "message": "Forced vehicle refresh failed."
        }), 500

@app.errorhandler(SetupRequired)
def _handle_setup_required(e):
    return jsonify({
        "status": "setup_required",
        "message": e.message,
        **e.details,
    }), e.status_code


@app.errorhandler(404)
def _handle_404(e):
    return jsonify({"status": "error", "message": "Not found"}), 404


@app.errorhandler(405)
def _handle_405(e):
    return jsonify({"status": "error", "message": "Method not allowed"}), 405


# =========================
# App Entry
# =========================
if __name__ == "__main__":
    print("Starting Kia Vehicle Control API...")
    app.run(host="0.0.0.0", port=8080)
