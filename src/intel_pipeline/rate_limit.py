import logging
import threading
import time

from urllib.parse import urlparse

logger = logging.getLogger(__name__)

def _hostname_from_url(url: str) -> str:
    return (urlparse(url).hostname or "").lower()

class DomainRateLimiter:
    def __init__(self, min_interval_seconds: float) -> None:
        self.min_interval_seconds = max(0.0, float(min_interval_seconds))
        self._last_request_started_at: dict[str, float] = {}
        self._lock = threading.Lock()
    
    def wait(self, url:str) -> None:
        if self.min_interval_seconds <= 0:
            return
        
        domain = _hostname_from_url(url)
        if not domain:
            return
        
        while True:
            with self._lock:
                now = time.monotonic()
                last_started_at = self._last_request_started_at.get(domain)
                
                if last_started_at is None:
                    self._last_request_started_at[domain] = now
                    return
                
                elapsed = now - last_started_at
                remaining = self.min_interval_seconds - elapsed
                
                if remaining <= 0:
                    self._last_request_started_at[domain] = now
                    return
                    
            logger.debug(
            "Rate limiting domain %s; sleeping %.2fs",
                domain,
                remaining,
            )
            time.sleep(remaining)
    