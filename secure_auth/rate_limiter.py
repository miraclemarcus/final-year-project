import config
from time import time

ip_requests = {}

def is_rate_limited(ip):

    if ip not in ip_requests:
        return False
    return ip_requests[ip]["attempts"] >= config.MAX_REQUESTS_PER_WINDOW

def record_request(ip):

    # Initialize new IP
    if ip not in ip_requests:
        ip_requests[ip] = {"attempts": 0, "window_start": int(time())}

    # Check if rate limit timeout over
    if time() - ip_requests[ip]["window_start"] > config.WINDOW_DURATION_SECONDS:
        ip_requests[ip]["window_start"] = time()
        ip_requests[ip]["attempts"] = 0

    ip_requests[ip]["attempts"] += 1
