# scripts/providers.py
from __future__ import annotations
import socket, time, functools, threading
from typing import Dict, Any, Optional

# Optional deps; keep imports inside try/except
try:
    import geoip2.database
except Exception:
    geoip2 = None

try:
    from ipwhois import IPWhois
except Exception:
    IPWhois = None

# -------- tiny TTL cache decorator --------
def ttl_cache(seconds: int = 3600):
    def deco(fn):
        lock = threading.Lock()
        cache: Dict[Any, Any] = {}
        expiry: Dict[Any, float] = {}
        @functools.wraps(fn)
        def wrapper(self, key, *a, **kw):
            now = time.time()
            with lock:
                if key in cache and expiry.get(key, 0) > now:
                    return cache[key]
            val = fn(self, key, *a, **kw)
            with lock:
                cache[key] = val
                expiry[key] = now + seconds
            return val
        return wrapper
    return deco

class Enricher:
    def __init__(self, city_db: Optional[str] = None, asn_db: Optional[str] = None, rdns_timeout: float = 1.5):
        self.city_reader = geoip2.database.Reader(city_db) if (geoip2 and city_db) else None
        self.asn_reader  = geoip2.database.Reader(asn_db)  if (geoip2 and asn_db)  else None
        self.rdns_timeout = rdns_timeout

    # ---- GeoIP City ----
    @ttl_cache(24*3600)
    def geoip(self, ip: str) -> Dict[str, Any]:
        if not self.city_reader:
            return {}
        try:
            r = self.city_reader.city(ip)
            return {
                "country": getattr(r.country, "iso_code", None),
                "city":    getattr(r.city, "name", None),
                "lat":     r.location.latitude,
                "lon":     r.location.longitude,
                "tz":      r.location.time_zone,
            }
        except Exception:
            return {}

    # ---- ASN ----
    @ttl_cache(24*3600)
    def asn_lookup(self, ip: str) -> Dict[str, Any]:
        if self.asn_reader:
            try:
                r = self.asn_reader.asn(ip)
                return {"asn": r.autonomous_system_number, "asn_org": r.autonomous_system_organization}
            except Exception:
                pass
        # fallback via IPWhois (slower, optional)
        if IPWhois:
            try:
                data = IPWhois(ip).lookup_rdap(depth=1)
                return {
                    "asn": data.get("asn"),
                    "asn_org": data.get("asn_description") or data.get("asn_registry"),
                    "rir": data.get("nir") or data.get("asn_registry"),
                }
            except Exception:
                return {}
        return {}

    # ---- reverse DNS ----
    @ttl_cache(6*3600)
    def rdns(self, ip: str) -> Dict[str, Any]:
        try:
            socket.setdefaulttimeout(self.rdns_timeout)
            name, _, _ = socket.gethostbyaddr(ip)
            return {"rdns": name}
        except Exception:
            return {}

    # ---- very light WHOIS org (via RDAP in the ASN fallback above). Keep stub for API coherence ----
    @ttl_cache(24*3600)
    def whois_org(self, ip: str) -> Dict[str, Any]:
        # prefer ASN org if present
        asn = self.asn_lookup(ip)
        if asn.get("asn_org"):
            return {"org": asn["asn_org"]}
        return {}
