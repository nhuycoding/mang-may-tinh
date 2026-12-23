"""F2: Local DNS Proxy (`127.0.0.1:53`) with Subdomain Blocking & SafeSearch Enforcement."""

from __future__ import annotations

import logging
import socket
import threading
from typing import Any, Callable

from dnslib import CNAME, QTYPE, RCODE, RR, A, DNSQuestion, DNSRecord
from dnslib.server import BaseResolver, DNSServer

logger = logging.getLogger("ogk.dns_proxy")

# Official SafeSearch VIP/CNAME targets (F2)
SAFESEARCH_CNAME_MAP: dict[str, str] = {
    "google.com": "forcesafesearch.google.com.",
    "www.google.com": "forcesafesearch.google.com.",
    "google.com.vn": "forcesafesearch.google.com.",
    "www.google.com.vn": "forcesafesearch.google.com.",
    "bing.com": "strict.bing.com.",
    "www.bing.com": "strict.bing.com.",
    "duckduckgo.com": "safe.duckduckgo.com.",
    "www.duckduckgo.com": "safe.duckduckgo.com.",
}

# Canary & common DNS-over-HTTPS (DoH) endpoints blocked when filtering is active (F2)
DOH_CANARY_AND_ENDPOINT_DOMAINS: frozenset[str] = frozenset({
    # Browser DoH canary domains
    "use-application-dns.net",
    "mask.icloud.com",
    "mask-h2.icloud.com",
    # Public DoH resolver hostnames
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "chrome.cloudflare-dns.com",
    "1dot1dot1dot1.cloudflare-dns.com",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns10.quad9.net",
    "dns11.quad9.net",
    "doh.opendns.com",
    "doh.familyshield.opendns.com",
    "dns.adguard.com",
    "dns.adguard-dns.com",
    "unfiltered.adguard-dns.com",
    "doh.cleanbrowsing.org",
    "security-filter-dns.cleanbrowsing.org",
    "family-filter-dns.cleanbrowsing.org",
    "dns.nextdns.io",
    "doh.dns.sb",
    "dns.alidns.com",
    "doh.pub",
    "dns.switch.ch",
    "doh.applied-privacy.net",
})

# Background CDN, telemetry, ad-tech, OS/browser update, and OCSP domains excluded from
# "Top visited domains" telemetry so parents see real sites rather than background noise.
INFRASTRUCTURE_NOISE_DOMAINS: frozenset[str] = frozenset({
    # Google / Chrome / YouTube CDN & telemetry
    "gvt1.com", "gvt2.com", "gvt3.com", "gstatic.com", "googleapis.com",
    "googleusercontent.com", "googlevideo.com", "ytimg.com", "ggpht.com",
    "google-analytics.com", "googletagmanager.com", "googlesyndication.com",
    "googleadservices.com", "doubleclick.net", "2mdn.net", "1e100.net",
    "pki.goog", "withgoogle.com", "app-measurement.com",
    # Microsoft / Windows / Edge telemetry & CDN
    "msftconnecttest.com", "msftncsi.com", "windowsupdate.com", "cloud.microsoft",
    "msedge.net", "msocsp.com", "msecnd.net", "azureedge.net",
    "trafficmanager.net", "windows.net", "virtualearth.net", "clarity.ms",
    "skypeassets.com", "bing.net",
    # Meta / TikTok / Zalo background CDNs
    "fbcdn.net", "fbsbx.com", "facebook.net", "cdninstagram.com",
    "tiktokcdn.com", "tiktokv.com", "byteoversea.com", "ibytedtos.com", "muscdn.com",
    "zadn.vn", "zalocdn.com", "zaloapp.com",
    # Gaming / App CDNs (keeps main domains like roblox.com)
    "rbxcdn.com", "steamstatic.com", "steamcontent.com", "epicgames.dev",
    # Major CDNs, cloud, fonts & JS libraries
    "cloudfront.net", "amazonaws.com", "akamai.net", "akamaized.net",
    "akamaihd.net", "akadns.net", "akamaiedge.net", "edgekey.net",
    "edgesuite.net", "fastly.net", "fastlylb.net", "cloudflare.com",
    "cloudflare-dns.com", "cloudflareinsights.com", "jsdelivr.net",
    "unpkg.com", "cdnjs.com", "bootstrapcdn.com", "jquery.com",
    "fontawesome.com", "typekit.net", "gravatar.com", "wp.com",
    # Analytics, tracking & ad networks
    "scorecardresearch.com", "quantserve.com", "criteo.com", "criteo.net",
    "taboola.com", "outbrain.com", "adnxs.com", "rubiconproject.com",
    "pubmatic.com", "openx.net", "casalemedia.com", "adsrvr.org",
    "demdex.net", "omtrdc.net", "nr-data.net", "newrelic.com",
    "sentry.io", "sentry-cdn.com", "bugsnag.com", "datadoghq.com",
    "branch.io", "appsflyer.com", "adjust.com", "onesignal.com",
    "intercom.io", "intercomcdn.com", "hotjar.com", "mixpanel.com",
    "amplitude.com", "segment.io", "segment.com",
    "qccoccocmedia.vn", "adsafeprotected.com", "gist.build",
    "doubleverify.com", "moatads.com", "adform.net",
    # TLS / OCSP / CA / local suffixes
    "digicert.com", "sectigo.com", "comodoca.com", "globalsign.com",
    "globalsign.net", "entrust.net", "letsencrypt.org", "lencr.org",
    "identrust.com", "usertrust.com", "verisign.com", "symcb.com",
    "symcd.com", "thawte.com", "geotrust.com",
    "arpa", "local", "localhost", "localdomain", "lan", "home", "internal",
})


# Subdomain labels that indicate background telemetry, CDN, API, update, or OS traffic
# rather than a direct top-level website visit by the child.
_INFRA_SUBDOMAIN_LABELS: frozenset[str] = frozenset({
    "cdn", "cdn1", "cdn2", "cdn3", "static", "assets", "asset", "media",
    "img", "images", "fonts", "telemetry", "metrics", "metric", "analytics",
    "ads", "ad", "adservice", "track", "tracking", "log", "logs", "logging",
    "stat", "stats", "data", "events", "event", "watson", "settings-win",
    "update", "updates", "autoupdate", "ota", "gfe", "ocsp", "crl", "pki",
    "push", "config", "cfg", "clientservices", "clients1", "clients2",
    "clients3", "clients4", "clients5", "clients6", "safebrowsing", "sb",
    "edge", "ecs", "self", "pipe", "nexus", "mobile", "browser", "dl",
    "download", "downloads", "sync", "ping", "beacon", "collector",
    "connectivity", "ncsi", "detectportal", "time", "ntp", "api",
    "gateway", "ws", "wss", "realtime", "signalr",
    "smartscreen", "suggest", "autocomplete", "widget", "widgets",
    "tile", "tiles", "pixel", "favicon", "favicons", "icon", "icons",
    "avatar", "avatars", "thumb", "thumbs", "diag", "diagnostics",
    "crash", "reporting", "stun", "turn",
})


def is_infrastructure_noise_domain(sld: str) -> bool:
    """Return True if `sld` is a background CDN/telemetry/OCSP/local domain."""
    host = sld.strip().lower().rstrip(".")
    if not host or "." not in host:
        return True
    if host in INFRASTRUCTURE_NOISE_DOMAINS:
        return True
    tld = host.rsplit(".", 1)[-1]
    return tld in ("arpa", "local", "localhost", "localdomain", "lan", "home", "internal")


def is_infrastructure_noise_qname(qname: str) -> bool:
    """Return True if the full queried `qname` is OS/driver telemetry or CDN noise.

    Inspects subdomain labels BEFORE SLD truncation so `cdn.tailwindcss.com`,
    `settings-win.data.microsoft.com`, or `gfe.nvidia.com` are suppressed while
    direct user visits to `tailwindcss.com` or `www.microsoft.com` are preserved.
    """
    host = qname.strip().lower().rstrip(".")
    if not host or "." not in host:
        return True
    sld = extract_sld(host)
    if is_infrastructure_noise_domain(sld):
        return True
    if len(host) > len(sld) + 1 and host.endswith("." + sld):
        sub = host[: -(len(sld) + 1)]
        labels = [lbl for lbl in sub.split(".") if lbl]
        if any(lbl in _INFRA_SUBDOMAIN_LABELS for lbl in labels):
            return True
    return False


def extract_sld(qname: str) -> str:
    """Extract second-level domain ONLY for privacy-preserving logging (F3)."""
    host = qname.strip().lower().rstrip(".")
    parts = [p for p in host.split(".") if p]
    if len(parts) < 2:
        return host
    multi_tlds = {"co.uk", "org.uk", "com.vn", "edu.vn", "gov.vn", "net.vn", "com.au", "co.jp"}
    last_two = ".".join(parts[-2:])
    if len(parts) >= 3 and last_two in multi_tlds:
        return ".".join(parts[-3:])
    return last_two


def domain_matches_set(qname: str, domain_set: set[str]) -> str | None:
    """Return matching rule domain if `qname` equals or is a subdomain of any domain in `domain_set`."""
    host = qname.strip().lower().rstrip(".")
    if not host or not domain_set:
        return None
    parts = host.split(".")
    for i in range(len(parts)):
        candidate = ".".join(parts[i:])
        if candidate in domain_set:
            return candidate
    return None


class OGKDNSResolver(BaseResolver):
    """Policy-aware DNS resolver enforcing exact+subdomain blocking and SafeSearch."""

    def __init__(
        self,
        *,
        upstream_host: str = "1.1.1.1",
        upstream_port: int = 53,
        block_mode: str = "nxdomain",  # "nxdomain" or "zero_ip"
        on_event: Callable[[str, str, str], None] | None = None,
    ) -> None:
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.block_mode = block_mode
        self.on_event = on_event  # callback(event_type, sld_subject, reason)

        self._lock = threading.RLock()
        self._safesearch_enabled = True
        self._parent_paused = False
        self._allowed_domains: set[str] = set()
        self._blocked_domains: set[str] = set()

    def update_policy(self, policy_payload: dict[str, Any], *, parent_paused: bool = False) -> None:
        """Hot-reload DNS rules from a verified policy payload."""
        with self._lock:
            self._safesearch_enabled = bool(policy_payload.get("safesearch_enabled", True))
            self._parent_paused = bool(parent_paused)
            self._allowed_domains = {
                d.strip().lower().rstrip(".")
                for d in policy_payload.get("allowed_domains", [])
                if d.strip()
            }
            blocked = set()
            for key in ("blocked_domains", "category_blocked_domains"):
                for d in policy_payload.get(key, []):
                    if d.strip():
                        blocked.add(d.strip().lower().rstrip("."))
            self._blocked_domains = blocked

    def set_parent_paused(self, paused: bool) -> None:
        with self._lock:
            self._parent_paused = bool(paused)

    def _emit_event(self, event_type: str, sld: str, reason: str = "") -> None:
        if self.on_event is not None:
            try:
                self.on_event(event_type, sld, reason)
            except Exception:
                pass

    def _forward_upstream(self, request: DNSRecord) -> DNSRecord:
        """Forward allowed DNS query to upstream resolver via UDP (with 8.8.8.8 fallback)."""
        raw = request.pack()
        upstreams = [(self.upstream_host, self.upstream_port)]
        if self.upstream_host != "8.8.8.8":
            upstreams.append(("8.8.8.8", 53))
        last_exc: Exception | None = None
        for host, port in upstreams:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(2.5)
                    sock.sendto(raw, (host, port))
                    data, _ = sock.recvfrom(4096)
                return DNSRecord.parse(data)
            except Exception as exc:
                last_exc = exc
        raise last_exc or RuntimeError("Upstream DNS forward failed")

    def resolve(self, request: DNSRecord, handler=None) -> DNSRecord:
        qname = str(request.q.qname).strip().lower().rstrip(".")
        qtype = request.q.qtype
        sld = extract_sld(qname)

        with self._lock:
            safesearch = self._safesearch_enabled
            paused = self._parent_paused
            allowed = self._allowed_domains
            blocked = self._blocked_domains

        if paused:
            self._emit_event("domain_query", sld, "")
            try:
                return self._forward_upstream(request)
            except Exception as exc:
                logger.debug("Upstream DNS forward failed for %s: %s", qname, exc)
                reply = request.reply()
                reply.header.rcode = RCODE.SERVFAIL
                return reply

        # 0. Disable automatic browser DoH & block known DoH endpoints via NXDOMAIN (F2)
        if domain_matches_set(qname, DOH_CANARY_AND_ENDPOINT_DOMAINS) is not None:
            reply = request.reply()
            reply.header.rcode = RCODE.NXDOMAIN
            return reply

        # 1. Explicit allowlist overrides blocklists
        is_explicitly_allowed = domain_matches_set(qname, allowed) is not None

        # 2. Block exact domain and all subdomains (F2)
        if not is_explicitly_allowed:
            matched_block = domain_matches_set(qname, blocked)
            if matched_block is not None:
                reply = request.reply()
                if self.block_mode == "zero_ip" and qtype == QTYPE.A:
                    reply.add_answer(RR(request.q.qname, QTYPE.A, rdata=A("0.0.0.0"), ttl=60))
                else:
                    reply.header.rcode = RCODE.NXDOMAIN
                self._emit_event(
                    "blocked_domain",
                    sld,
                    f"Website '{sld}' is blocked by family safety policy (matched rule: {matched_block}).",
                )
                return reply

        # 3. SafeSearch Enforcement (F2): return CNAME + resolved upstream A/AAAA records
        if safesearch and qname in SAFESEARCH_CNAME_MAP:
            target = SAFESEARCH_CNAME_MAP[qname]
            reply = request.reply()
            self._emit_event("domain_query", sld, f"SafeSearch enforced -> {target}")

            if qtype == QTYPE.CNAME:
                reply.add_answer(RR(request.q.qname, QTYPE.CNAME, rdata=CNAME(target), ttl=300))
                return reply

            if qtype in (QTYPE.A, QTYPE.AAAA):
                reply.add_answer(RR(request.q.qname, QTYPE.CNAME, rdata=CNAME(target), ttl=300))
                try:
                    upstream_req = DNSRecord(q=DNSQuestion(target, qtype))
                    upstream_reply = self._forward_upstream(upstream_req)
                    for rr in upstream_reply.rr:
                        reply.add_answer(rr)
                except Exception as exc:
                    logger.debug("SafeSearch upstream chase failed for %s (%s): %s", target, qtype, exc)
                return reply

            # Other query types (e.g. HTTPS/SVCB type 65): resolve target upstream without dangling CNAME
            try:
                upstream_req = DNSRecord(q=DNSQuestion(target, qtype))
                upstream_reply = self._forward_upstream(upstream_req)
                reply.header.rcode = upstream_reply.header.rcode
                for rr in upstream_reply.rr:
                    reply.add_answer(rr)
            except Exception:
                pass
            return reply

        # 4. Allowed query -> log SLD only for primary A queries that are not background noise
        if qtype == QTYPE.A and not is_infrastructure_noise_qname(qname):
            self._emit_event("domain_query", sld, "")
        try:
            return self._forward_upstream(request)
        except Exception as exc:
            logger.debug("Upstream DNS forward failed for %s: %s", qname, exc)
            reply = request.reply()
            reply.header.rcode = RCODE.SERVFAIL
            return reply


class LocalDNSProxyServer:
    """Wrapper managing background UDP + TCP DNSServer threads on `127.0.0.1:53`."""

    def __init__(
        self,
        *,
        bind_host: str = "127.0.0.1",
        bind_port: int = 53,
        upstream_host: str = "1.1.1.1",
        upstream_port: int = 53,
        on_event: Callable[[str, str, str], None] | None = None,
    ) -> None:
        self.bind_host = bind_host
        self.bind_port = bind_port
        self.resolver = OGKDNSResolver(
            upstream_host=upstream_host,
            upstream_port=upstream_port,
            on_event=on_event,
        )
        self._udp_server: DNSServer | None = None
        self._tcp_server: DNSServer | None = None
        self._udp6_server: DNSServer | None = None
        self._tcp6_server: DNSServer | None = None

    def update_policy(self, policy_payload: dict[str, Any], *, parent_paused: bool = False) -> None:
        self.resolver.update_policy(policy_payload, parent_paused=parent_paused)

    def set_parent_paused(self, paused: bool) -> None:
        self.resolver.set_parent_paused(paused)

    def start(self) -> None:
        self._udp_server = DNSServer(
            self.resolver,
            port=self.bind_port,
            address=self.bind_host,
            tcp=False,
        )
        self._udp_server.start_thread()
        try:
            self._tcp_server = DNSServer(
                self.resolver,
                port=self.bind_port,
                address=self.bind_host,
                tcp=True,
            )
            self._tcp_server.start_thread()
        except OSError as exc:
            logger.warning("Could not bind TCP DNS on %s:%d (UDP active): %s", self.bind_host, self.bind_port, exc)
            self._tcp_server = None

        # Also bind IPv6 loopback (::1) so Windows networks with IPv6 DNS cannot bypass filtering
        if self.bind_host == "127.0.0.1":
            try:
                self._udp6_server = DNSServer(
                    self.resolver,
                    port=self.bind_port,
                    address="::1",
                    tcp=False,
                )
                self._udp6_server.start_thread()
                try:
                    self._tcp6_server = DNSServer(
                        self.resolver,
                        port=self.bind_port,
                        address="::1",
                        tcp=True,
                    )
                    self._tcp6_server.start_thread()
                except OSError:
                    self._tcp6_server = None
                logger.info("Local DNS Proxy IPv6 loopback bound on [::1]:%d", self.bind_port)
            except OSError as exc:
                logger.debug("Could not bind IPv6 DNS on [::1]:%d: %s", self.bind_port, exc)
                self._udp6_server = None

        logger.info("Local DNS Proxy started (UDP+TCP) on %s:%d", self.bind_host, self.bind_port)

    def stop(self) -> None:
        for attr in ("_udp_server", "_tcp_server", "_udp6_server", "_tcp6_server"):
            srv = getattr(self, attr, None)
            if srv is not None:
                srv.stop()
                setattr(self, attr, None)
