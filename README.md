# Privacy-Preserving CTI Sharing System

This project is a proof-of-concept implementation of a secure Cyber Threat Intelligence (CTI) sharing platform. It enables multiple organizations to collaboratively analyze threat data without revealing their sensitive information, using the Paillier Partially Homomorphic Encryption scheme.

## Project Overview

In the current cybersecurity landscape, sharing threat intelligence is crucial for collective defense. However, organizations are often reluctant to share data due to privacy and confidentiality concerns. This system addresses that problem by allowing for the aggregation of threat statistics (like the frequency of malicious IPs) in an encrypted state. Only aggregated results are decrypted, by a trusted Key Authority.

## System Architecture

The system consists of three main components:

1.  **Organization Clients**: These represent individual organizations. They collect local threat data from logs, replace each IP address with a keyed hash (HMAC-SHA256), and encrypt the counts with the public key.
2.  **Aggregation Server**: A central server that receives encrypted threat vectors from multiple organizations. It uses the homomorphic properties of the Paillier cryptosystem to sum these encrypted vectors, producing an encrypted total without ever seeing the plaintext data.
3.  **Key Authority**: A trusted entity responsible for generating and storing the public/private key pair. It provides the public key to organizations and holds the private key used to decrypt the totals.

The overall workflow is as follows:
`Organization -> Encrypts Data -> Aggregation Server -> Aggregates Encrypted Data -> Key Authority -> Decrypts Final Result -> Dashboard`

## Features

-   **Encrypted counts**: the server adds counts without reading them.
-   **Hidden IP addresses**: the server only receives keyed hashes.
-   **Batched release**: new data appears only once 3 different organizations have contributed to the batch.
-   **Severity score**: each indicator is ranked by how many different organizations reported it:
    High (3 or more), Medium (2) or Low (1). Inflating counts does not raise it.
-   **API keys**: one per organization for uploading, and one viewer key for reading results.
-   **Persistence**: the key pair and the encrypted totals survive restarts.
-   **Dashboard**: a React view that refreshes every 5 seconds.

## Setup

Run these from the project root:

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python setup_secrets.py        # creates API keys and the sharing secret in keys/
cd frontend && npm install && cd ..
```

`keys/` is ignored by git. `server_secrets.json` holds the API keys the server checks.
`org_secrets.json` holds the sharing secret and must never be given to the server operator.

## Running

Use three terminals, with the virtual environment activated for the Python ones.

```bash
python main.py                 # API on http://127.0.0.1:8000
cd frontend && npm run dev     # dashboard on http://localhost:5173
python client_simulation.py    # three organizations upload data/orgN_logs.csv
```

In the dashboard, paste `viewer_api_key` from `keys/server_secrets.json`. IoCs appear as
shortened hashes. To name them, open "Identify known IP addresses", paste `sharing_secret`
from `keys/org_secrets.json`, and list the addresses to look for. Matching happens in the browser.

To start over with empty totals, stop the server and delete `data/state.json`.

## Tests

```bash
python -m unittest discover tests
```

## API

| Endpoint | `X-API-Key` | Description |
|---|---|---|
| `GET /public_key` | none | Returns the Paillier public key (`n`, `g`). |
| `POST /upload` | organization | Body `{"data": {ioc_hash: [n, ciphertext]}}`, up to 1000 IoCs. |
| `GET /results` | viewer | Released totals, `threats` (organization count and severity per IoC), plus `pending_contributors` and `min_contributors`. |

Settings such as the port, minimum contributors and allowed dashboard origins are in
`config.py` and can be overridden with `CTI_*` environment variables.

## Known limitations

-   The Key Authority runs in the same process as the Aggregation Server, so whoever runs
    the server can decrypt everything. A real deployment needs a separate service.
-   An organization with a valid API key can still submit false counts. Preventing this
    needs zero-knowledge proofs.
-   The server can see which hashes each organization sent.
-   Anyone holding the sharing secret can recover IP addresses by guessing them.
-   Organizations that collude can subtract their own data from a batch to learn another's.
-   Traffic is plain HTTP, so the server listens only on localhost. Put it behind TLS
    before exposing it.
-   An earlier private key remains in the git history. Do not reuse it.
