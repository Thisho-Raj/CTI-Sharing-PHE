"""Settings shared by the server and the organization clients.

Every value can be overridden with a CTI_* environment variable.
"""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent

KEYS_DIR = Path(os.environ.get("CTI_KEYS_DIR", ROOT / "keys"))
STATE_PATH = Path(os.environ.get("CTI_STATE_PATH", ROOT / "data" / "state.json"))
SERVER_SECRETS_PATH = KEYS_DIR / "server_secrets.json"  # read by the server
ORG_SECRETS_PATH = KEYS_DIR / "org_secrets.json"        # read by organizations only

HOST = os.environ.get("CTI_HOST", "127.0.0.1")
PORT = int(os.environ.get("CTI_PORT", "8000"))
API_BASE_URL = os.environ.get("CTI_API_URL", f"http://127.0.0.1:{PORT}")

# A batch of uploads is released only once this many organizations are in it.
MIN_CONTRIBUTORS = int(os.environ.get("CTI_MIN_CONTRIBUTORS", "3"))
MAX_IOCS_PER_UPLOAD = 1000

# Severity depends on how many different organizations reported an indicator.
HIGH_SEVERITY_ORGS = int(os.environ.get("CTI_HIGH_SEVERITY_ORGS", "3"))
MEDIUM_SEVERITY_ORGS = int(os.environ.get("CTI_MEDIUM_SEVERITY_ORGS", "2"))

ALLOWED_ORIGINS = os.environ.get(
    "CTI_ALLOWED_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
).split(",")

ORGANIZATIONS = ["org1", "org2", "org3"]
