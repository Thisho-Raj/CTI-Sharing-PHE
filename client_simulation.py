"""Simulates the organizations submitting their logs to a running server."""
import json
import sys

import requests

import config
from organization.client import submit_logs


def main():
    if not config.ORG_SECRETS_PATH.exists():
        sys.exit("No secrets found. Run 'python setup_secrets.py' first.")
    with open(config.ORG_SECRETS_PATH) as f:
        org_secrets = json.load(f)

    try:
        for org_id, api_key in org_secrets["org_api_keys"].items():
            log_file = config.ROOT / "data" / f"{org_id}_logs.csv"
            sent = submit_logs(str(log_file), config.API_BASE_URL, api_key,
                               org_secrets["sharing_secret"])
            print(f"{org_id}: uploaded {sent} encrypted IoC counts.")
    except requests.exceptions.RequestException as e:
        sys.exit(f"Upload failed: {e}")

    print("Done. View the totals in the dashboard.")


if __name__ == "__main__":
    main()
