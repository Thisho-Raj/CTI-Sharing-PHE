import hmac
import json
import math
import re
import sys
from typing import Dict, Optional, Tuple

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from phe import paillier
from pydantic import BaseModel

import config
from aggregation_server.aggregator import AggregationServer
from key_authority.authority import KeyAuthority

IOC_PATTERN = re.compile(r"[0-9a-f]{64}")  # HMAC-SHA256 in hex

# -- App Initialization --
if not config.SERVER_SECRETS_PATH.exists():
    sys.exit("No API keys found. Run 'python setup_secrets.py' first.")
with open(config.SERVER_SECRETS_PATH) as f:
    server_secrets = json.load(f)

app = FastAPI(
    title="CTI Sharing API",
    description="An API for securely sharing and aggregating Cyber Threat Intelligence.",
    version="2.0.0",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=config.ALLOWED_ORIGINS,
    allow_methods=["GET", "POST"],
    allow_headers=["X-API-Key", "Content-Type"],
)

# -- System Components (singletons) --
# In a real distributed system, these would be separate services.
key_authority = KeyAuthority(keys_dir=config.KEYS_DIR)
aggregation_server = AggregationServer(
    public_key=key_authority.get_public_key(),
    min_contributors=config.MIN_CONTRIBUTORS,
    state_path=config.STATE_PATH,
)


# --- Data Models for API ---

class EncryptedVectorModel(BaseModel):
    # Maps each hashed IoC to (public key modulus n, ciphertext)
    data: Dict[str, Tuple[int, int]]


class ThreatModel(BaseModel):
    organizations: int
    severity: str  # "high", "medium", "low" or "unknown"


class ResultsModel(BaseModel):
    results: Dict[str, int]
    threats: Dict[str, ThreatModel]
    pending_contributors: int
    min_contributors: int


# --- Authentication ---

def _matches(given: Optional[str], expected: str) -> bool:
    return given is not None and hmac.compare_digest(given.encode(), expected.encode())


def require_organization(x_api_key: Optional[str] = Header(None)) -> str:
    for org_id, key in server_secrets["org_api_keys"].items():
        if _matches(x_api_key, key):
            return org_id
    raise HTTPException(status_code=401, detail="Invalid or missing organization API key.")


def require_viewer(x_api_key: Optional[str] = Header(None)):
    if not _matches(x_api_key, server_secrets["viewer_api_key"]):
        raise HTTPException(status_code=401, detail="Invalid or missing viewer API key.")


# --- Helper Functions ---

def deserialize_encrypted_vector(public_key: paillier.PaillierPublicKey,
                                 vector_data: Dict[str, Tuple[int, int]]
                                 ) -> Dict[str, paillier.EncryptedNumber]:
    """Validates an upload and converts it into Paillier EncryptedNumber objects."""
    if not 0 < len(vector_data) <= config.MAX_IOCS_PER_UPLOAD:
        raise HTTPException(
            status_code=400,
            detail=f"An upload must contain 1 to {config.MAX_IOCS_PER_UPLOAD} IoCs.",
        )
    vector = {}
    for ioc, (n, ciphertext) in vector_data.items():
        if not IOC_PATTERN.fullmatch(ioc):
            raise HTTPException(status_code=400, detail="IoCs must be HMAC-SHA256 hex digests.")
        if n != public_key.n:
            raise HTTPException(status_code=400, detail="Data was encrypted with a different key.")
        if not 0 < ciphertext < public_key.nsquare or math.gcd(ciphertext, public_key.n) != 1:
            raise HTTPException(status_code=400, detail="Invalid ciphertext.")
        vector[ioc] = paillier.EncryptedNumber(public_key, ciphertext)
    return vector


def severity_for(organizations: int) -> str:
    if organizations >= config.HIGH_SEVERITY_ORGS:
        return "high"
    if organizations >= config.MEDIUM_SEVERITY_ORGS:
        return "medium"
    return "low" if organizations else "unknown"


# --- API Endpoints ---
# Plain `def` endpoints run in a thread pool, so the cryptography does not block the server.

@app.get("/public_key", summary="Get Public Key")
def get_public_key():
    """Provides the public key so organizations can encrypt their threat vectors."""
    pk = key_authority.get_public_key()
    return {"g": pk.g, "n": pk.n}


@app.post("/upload", summary="Upload Encrypted Threat Vector")
def upload_vector(model: EncryptedVectorModel, org_id: str = Depends(require_organization)):
    """Receives an encrypted threat vector from a participating organization."""
    vector = deserialize_encrypted_vector(key_authority.get_public_key(), model.data)
    aggregation_server.add_submission(org_id, vector)
    return {"message": "Encrypted vector received."}


@app.get("/results", response_model=ResultsModel, summary="Get Aggregated Results",
         dependencies=[Depends(require_viewer)])
def get_results():
    """Provides the released totals, decrypted by the Key Authority."""
    decrypted = key_authority.decrypt_vector(aggregation_server.get_aggregated_vector())
    organizations = aggregation_server.get_organization_counts()
    # Most widely reported first, then most sightings
    ranked = sorted(decrypted.items(),
                    key=lambda item: (organizations.get(item[0], 0), item[1]), reverse=True)
    return {
        "results": dict(ranked),
        "threats": {
            ioc: {"organizations": organizations.get(ioc, 0),
                  "severity": severity_for(organizations.get(ioc, 0))}
            for ioc, _ in ranked
        },
        "pending_contributors": aggregation_server.pending_contributors(),
        "min_contributors": config.MIN_CONTRIBUTORS,
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=config.HOST, port=config.PORT)
