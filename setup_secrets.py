"""Creates the API keys and the shared hashing secret for a local deployment."""
import json
import os
import secrets
import sys

import config


def write_private_json(path, content):
    """Writes a JSON file that only the current user can read."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(content, f, indent=2)


def main():
    paths = [config.SERVER_SECRETS_PATH, config.ORG_SECRETS_PATH]
    if "--force" not in sys.argv and any(p.exists() for p in paths):
        print(f"Secrets already exist in {config.KEYS_DIR}. Use --force to replace them.")
        return

    config.KEYS_DIR.mkdir(parents=True, exist_ok=True)
    org_keys = {org: secrets.token_hex(24) for org in config.ORGANIZATIONS}
    viewer_key = secrets.token_hex(24)

    write_private_json(config.SERVER_SECRETS_PATH,
                       {"org_api_keys": org_keys, "viewer_api_key": viewer_key})
    # The server must never read this file: the hashing secret would reveal the IPs.
    write_private_json(config.ORG_SECRETS_PATH,
                       {"org_api_keys": org_keys, "sharing_secret": secrets.token_hex(32)})

    print(f"Secrets written to {config.KEYS_DIR}")
    print(f"  Viewer key:     'viewer_api_key' in {config.SERVER_SECRETS_PATH.name}")
    print(f"  Sharing secret: 'sharing_secret' in {config.ORG_SECRETS_PATH.name}")


if __name__ == "__main__":
    main()
