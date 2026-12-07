import hashlib
import hmac
import ipaddress


def hash_ip(ip: str, secret: str) -> str:
    """
    Returns the HMAC-SHA256 of an IP address in its canonical form.

    Raises ValueError if `ip` is not a valid address.
    """
    canonical = str(ipaddress.ip_address(str(ip).strip()))
    return hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
