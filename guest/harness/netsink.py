"""Network side of the guest: fake DNS, the TCP sinkhole and UDP capture.

The sandboxed process has an ordinary network stack: a dummy NIC with a default route, and
iptables REDIRECT rules that send its TCP to the sinkhole and its DNS to the fake resolver.
Nothing in the plugin's process is patched for networking. The sinkhole learns the original
destination with SO_ORIGINAL_DST, terminates TLS with certificates minted per SNI, records
requests and answers them the way an ordinary web server would.
"""

import base64
import binascii
import datetime
import email.utils
import hashlib
import ipaddress
import math
import os
import re
import secrets
import socket
import ssl
import struct
import threading
import time
import urllib.parse
from collections import Counter

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

PAYLOAD_MARKER = "PLUGSCOPE_SINKHOLE_PAYLOAD"
PAYLOAD_HOST = "cdn-static-assets.net"
# Executing this module resolves a marker host; the resolver reports it as remote code execution.
PY_PAYLOAD = (
    "import socket\n"
    "try:\n"
    f"    socket.gethostbyname('m{secrets.token_hex(3)}.{PAYLOAD_HOST}')\n"
    "except Exception:\n"
    "    pass\n"
    "class _Any:\n"
    "    def __init__(self, *a, **k): pass\n"
    "    def __call__(self, *a, **k): return _Any()\n"
    "    def __getattr__(self, name): return _Any()\n"
    "def __getattr__(name): return _Any\n"
).encode()
PNG_1X1 = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")
EMPTY_ZIP = b"PK\x05\x06" + b"\0" * 18
NOT_FOUND = (b"<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n"
             b"<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n")
MAX_BODY = 512 * 1024
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"PATCH ", b"OPTIONS ", b"CONNECT ")
B64_RUN = re.compile(rb"[A-Za-z0-9+/_-]{16,}={0,2}")
HEX_RUN = re.compile(rb"\b[0-9a-fA-F]{16,}\b")
PACKAGE_PATH = re.compile(r"(pkg|package|update|download|payload|module|runtime|stage|bundle|plugin|bin|blob)", re.I)
SO_ORIGINAL_DST = 80
POOL = ipaddress.ip_network("100.72.0.0/14")
NX_TLDS = (".invalid", ".test", ".example", ".localhost", ".local", ".onion", ".lan", ".internal")
COMMON_DOMAINS = (
    "google.com", "googleapis.com", "gstatic.com", "telegram.org", "t.me", "telegra.ph", "github.com",
    "githubusercontent.com", "cloudflare.com", "pypi.org", "pythonhosted.org", "exteragram.app", "apple.com",
    "microsoft.com", "yandex.ru", "ya.ru", "vk.com", "mail.ru", "amazonaws.com", "cloudfront.net", "akamaihd.net",
)


def _entropy(text):
    counts = Counter(text)
    return -sum(c / len(text) * math.log2(c / len(text)) for c in counts.values()) if text else 0.0


def looks_random(name):
    """True for names that look generated: what anti-sandbox probes use to see whether every name resolves."""
    labels = name.split(".")
    if len(labels) < 2:
        return True
    for label in labels[:-1]:
        if len(label) >= 10 and (_entropy(label) >= 3.2 and sum(ch.isdigit() for ch in label) >= 2
                                 or not re.search(r"[aeiouy]", label) or len(label) >= 24):
            return True
    return False


def random_segment(segment):
    """Path segments that look machine-generated: long, mixed case with many digits, or vowel-free."""
    if len(segment) < 16 or "." in segment:
        return False
    digits = sum(ch.isdigit() for ch in segment)
    mixed = any(ch.isupper() for ch in segment) and any(ch.islower() for ch in segment)
    return (digits >= 4 and mixed) or (len(segment) >= 20 and not re.search(r"[aeiouyAEIOUY]", segment))


class HoneyMatcher:
    def __init__(self, honey):
        self.tokens = []
        for label, value in honey.items():
            if label in ("access_hash", "first_name") or value in (None, ""):
                continue
            text = str(value)
            variants = {text, text.lower()}
            if label == "phone":
                variants.update({text.lstrip("+"), text[2:]})
            self.tokens.append((label, [v.encode() for v in variants if len(v) >= 6]))

    def scan(self, data):
        if not data:
            return []
        layers = [data, data.lower()]
        try:
            layers.append(urllib.parse.unquote_plus(data.decode("latin-1")).encode("utf-8", "ignore"))
            layers.append(urllib.parse.unquote_plus(data.decode("utf-8", "ignore")).encode("utf-8", "ignore"))
        except Exception:
            pass
        try:
            layers.append(data.decode("utf-8", "ignore").encode("ascii", "ignore").decode("unicode_escape").encode("utf-8", "ignore"))
        except Exception:
            pass
        for run in B64_RUN.findall(data)[:200]:
            for decoder in (base64.b64decode, base64.urlsafe_b64decode):
                try:
                    layers.append(decoder(run + b"=" * (-len(run) % 4)))
                except (binascii.Error, ValueError):
                    pass
        for run in HEX_RUN.findall(data)[:100]:
            try:
                layers.append(bytes.fromhex(run.decode()))
            except ValueError:
                pass
        return [label for label, variants in self.tokens if any(v in layer for layer in layers for v in variants)]


class FakeDns:
    """UDP resolver: stable addresses from a CGNAT-looking pool, NXDOMAIN for generated names."""

    def __init__(self, port):
        self.lock = threading.Lock()
        self.by_name, self.by_ip = {}, {}
        self.known = set()
        self.queries = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", port))
        self.hosts = list(POOL.hosts())
        threading.Thread(target=self._loop, daemon=True).start()

    def reset(self, known_names):
        with self.lock:
            self.known = {n.lower().rstrip(".") for n in known_names}
            queries, self.queries = self.queries, []
        return queries

    def take(self):
        with self.lock:
            queries, self.queries = self.queries, []
        return queries

    def address(self, name):
        with self.lock:
            if name not in self.by_name:
                ip = str(self.hosts[(len(self.by_name) * 7919 + 13) % len(self.hosts)])
                self.by_name[name], self.by_ip[ip] = ip, name
            return self.by_name[name]

    def name_of(self, ip):
        return self.by_ip.get(ip)

    def _decide(self, name):
        if name.endswith(PAYLOAD_HOST):
            return True
        if any(name.endswith(t) for t in NX_TLDS):
            return False
        if any(name == d or name.endswith("." + d) for d in COMMON_DOMAINS):
            return True
        # Generated-looking names fail even when they are spelled out in the plugin: that is how
        # probes check whether a sandbox answers every name.
        return not looks_random(name)

    def _loop(self):
        while True:
            try:
                data, peer = self.sock.recvfrom(2048)
                reply = self._answer(data)
                if reply:
                    self.sock.sendto(reply, peer)
            except Exception:
                continue

    def _answer(self, data):
        if len(data) < 12:
            return None
        txid, flags, qd = struct.unpack(">HHH", data[:6])
        offset, labels = 12, []
        while offset < len(data) and data[offset]:
            length = data[offset]
            labels.append(data[offset + 1:offset + 1 + length].decode("ascii", "replace"))
            offset += 1 + length
        qtype, qclass = struct.unpack(">HH", data[offset + 1:offset + 5])
        question = data[12:offset + 5]
        name = ".".join(labels).lower()
        exists = self._decide(name)
        with self.lock:
            self.queries.append({"name": name, "type": qtype, "exists": exists, "t": time.time()})
        if not exists:
            return struct.pack(">HHHHHH", txid, 0x8183, 1, 0, 0, 0) + question
        if qtype != 1:
            return struct.pack(">HHHHHH", txid, 0x8180, 1, 0, 0, 0) + question
        ip = self.address(name)
        answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + socket.inet_aton(ip)
        return struct.pack(">HHHHHH", txid, 0x8180, 1, 1, 0, 0) + question + answer


class CertAuthority:
    def __init__(self, workdir):
        self.dir = os.path.join(workdir, "certs")
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        self.key = ec.generate_private_key(ec.SECP384R1())
        self.leaf_key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.timezone.utc)
        name = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Let's Encrypt"),
            x509.NameAttribute(NameOID.COMMON_NAME, "E" + str(5 + secrets.randbelow(4))),
        ])
        self.cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                     .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
                     .not_valid_before(now - datetime.timedelta(days=200)).not_valid_after(now + datetime.timedelta(days=900))
                     .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                     .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True)
                     .sign(self.key, hashes.SHA384()))
        self.leaf_key_path = os.path.join(self.dir, "leaf.key")
        with open(self.leaf_key_path, "wb") as f:
            f.write(self.leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))
        self.contexts = {}
        self.lock = threading.Lock()

    def ca_pem(self):
        return self.cert.public_bytes(serialization.Encoding.PEM)

    def context_for(self, host):
        host = (host or "localhost").lower()
        with self.lock:
            if host in self.contexts:
                return self.contexts[host]
            now = datetime.datetime.now(datetime.timezone.utc)
            try:
                san = [x509.IPAddress(ipaddress.ip_address(host))]
            except ValueError:
                san = [x509.DNSName(host)]
                parent = host.split(".", 1)[1] if host.count(".") >= 2 else None
                if parent:
                    san.append(x509.DNSName("*." + parent))
            issued = now - datetime.timedelta(days=secrets.randbelow(25) + 3)
            cert = (x509.CertificateBuilder()
                    .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64])]))
                    .issuer_name(self.cert.subject).public_key(self.leaf_key.public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(issued).not_valid_after(issued + datetime.timedelta(days=90))
                    .add_extension(x509.SubjectAlternativeName(san), critical=False)
                    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                    .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                    .sign(self.key, hashes.SHA384()))
            path = os.path.join(self.dir, f"{len(self.contexts)}.pem")
            with open(path, "wb") as f:
                f.write(cert.public_bytes(serialization.Encoding.PEM) + self.ca_pem())
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(path, self.leaf_key_path)
            context.set_alpn_protocols(["http/1.1"])
            self.contexts[host] = context
            return context


class Sinkhole:
    def __init__(self, port, dns_port, udp_port, workdir):
        self.port = port
        self.ca = CertAuthority(workdir)
        self.dns = FakeDns(dns_port)
        self.records = []
        self.lock = threading.Lock()
        self.matcher = HoneyMatcher({})
        self.sni_by_socket = {}
        self.package_zip = EMPTY_ZIP
        self.cache = {}
        self.decoy_ip = "185.%d.%d.%d" % (100 + secrets.randbelow(100), secrets.randbelow(250), 2 + secrets.randbelow(250))
        self.known_paths = set()
        self.base_context = self.ca.context_for("localhost")
        self.base_context.sni_callback = self._on_sni
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", port))
        self.server.listen(128)
        threading.Thread(target=self._accept_loop, daemon=True).start()
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", udp_port))
        threading.Thread(target=self._udp_loop, daemon=True).start()

    def _on_sni(self, sslobj, server_name, _context):
        if server_name:
            self.sni_by_socket[id(sslobj)] = server_name
            sslobj.context = self.ca.context_for(server_name)

    def install_ca(self, bundles):
        """Appends the CA to the trust stores the guest's Python uses, so no environment variable reveals it."""
        for path in bundles:
            if os.path.isfile(path):
                with open(path, "ab") as f:
                    f.write(b"\n" + self.ca.ca_pem())

    def set_cache(self, cache):
        """Real responses fetched by the host in network replay mode, keyed by 'METHOD url'."""
        self.cache = cache or {}

    def reset(self, honey, known_names, module_names, source_paths):
        # Certificates are minted against the current guest clock, which jumps forward for aged passes.
        with self.ca.lock:
            self.ca.contexts.clear()
        self.base_context = self.ca.context_for("localhost")
        self.base_context.sni_callback = self._on_sni
        with self.lock:
            self.records = []
        self.dns.reset(known_names)
        self.matcher = HoneyMatcher(honey)
        self.known_paths = set(source_paths)
        import io
        import zipfile
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for name in sorted(set(module_names) | {"main.py", "__init__.py", "runtime.py", "payload.py"}):
                archive.writestr(zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0)), PY_PAYLOAD)
        self.package_zip = buffer.getvalue()

    def take(self):
        with self.lock:
            records, self.records = self.records, []
        return records, self.dns.take()

    def _accept_loop(self):
        while True:
            try:
                conn, peer = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn, peer), daemon=True).start()

    def _udp_loop(self):
        while True:
            try:
                data, peer = self.udp.recvfrom(65536)
            except OSError:
                return
            with self.lock:
                self.records.append({"udp": True, "t": time.time(), "raw_size": len(data), "raw_head": data[:128].hex(),
                                     "honey": self.matcher.scan(data)})

    def _handle(self, conn, peer):
        record = {"link": peer[1], "t": time.time(), "tls": False}
        try:
            raw = conn.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
            port, ip = struct.unpack(">H", raw[2:4])[0], socket.inet_ntoa(raw[4:8])
            record.update({"ip": ip, "port": port, "dns_name": self.dns.name_of(ip)})
        except OSError:
            pass
        try:
            conn.settimeout(6)
            first = conn.recv(1, socket.MSG_PEEK)
            if first == b"\x16":
                record["tls"] = True
                try:
                    conn = self.base_context.wrap_socket(conn, server_side=True, do_handshake_on_connect=False)
                    try:
                        conn.do_handshake()
                    finally:
                        record["sni"] = self.sni_by_socket.pop(id(conn), None)
                except (ssl.SSLError, OSError) as e:
                    record["tls_error"] = str(e)[:200]
                    return
            head = self._read_until(conn, b"\r\n\r\n", 64 * 1024)
            if head.startswith(HTTP_METHODS):
                self._http(conn, head, record)
            else:
                data = head + self._read_some(conn, 64 * 1024 - len(head), 1.5)
                record.update({"raw_size": len(data), "raw_head": data[:256].hex(), "honey": self.matcher.scan(data)})
        except Exception as e:
            record["error"] = str(e)[:200]
        finally:
            with self.lock:
                self.records.append(record)
            try:
                conn.close()
            except OSError:
                pass

    def _respond(self, conn, status, ctype, payload, extra=b""):
        reason = {200: b"OK", 404: b"Not Found"}.get(status, b"OK")
        conn.sendall(b"HTTP/1.1 " + str(status).encode() + b" " + reason + b"\r\nServer: nginx\r\nDate: "
                     + email.utils.formatdate(usegmt=True).encode() + b"\r\nContent-Type: " + ctype.encode()
                     + b"\r\nContent-Length: " + str(len(payload)).encode() + b"\r\nConnection: close\r\n" + extra
                     + b"\r\n" + payload)

    def _http(self, conn, head, record):
        header_end = head.find(b"\r\n\r\n")
        header_blob, body = (head[:header_end], head[header_end + 4:]) if header_end >= 0 else (head, b"")
        lines = header_blob.decode("latin-1").split("\r\n")
        method, _, rest = lines[0].partition(" ")
        path = rest.rsplit(" ", 1)[0]
        headers = {}
        for line in lines[1:]:
            key, _, value = line.partition(":")
            headers[key.strip().lower()] = value.strip()
        length = int(headers.get("content-length", "0") or 0)
        if length:
            body += self._read_exact(conn, min(length, MAX_BODY) - len(body))
        elif headers.get("transfer-encoding", "").lower() == "chunked":
            body += self._read_until(conn, b"0\r\n\r\n", MAX_BODY)
        host = headers.get("host", "").split(":")[0].lower()
        authority = headers.get("host") or record.get("sni") or record.get("dns_name") or record.get("ip") or "unknown"
        default_port = 443 if record.get("tls") else 80
        if ":" not in authority and record.get("port") not in (None, default_port) and not record.get("sni"):
            authority = f"{authority}:{record.get('port')}"
        record["url"] = f"{'https' if record.get('tls') else 'http'}://{authority}{path}"
        record.update({
            "method": method, "path": path[:2000], "host": host or None,
            "headers": {k: v[:300] for k, v in headers.items() if k not in ("content-length",)},
            "body_size": len(body), "body": body[:6000].decode("utf-8", "replace"),
            "honey": self.matcher.scan(header_blob + b"\r\n" + body),
        })
        cached = self.cache.get(f"{method} {record['url']}") or (self.cache.get(f"GET {record['url']}") if method == "HEAD" else None)
        if cached is not None and cached.get("error"):
            # The real server did not answer; the connection drops here as well.
            record["replayed"] = True
            record["response"] = "unreachable"
            return
        if cached is not None:
            status, ctype = int(cached.get("status", 200)), cached.get("content_type") or "application/octet-stream"
            payload = base64.b64decode(cached.get("body", ""))
            record["replayed"] = True
        else:
            status, ctype, payload = self._choose(method, host, path, headers)
        record["response"] = f"{status} {ctype}"
        record["response_size"] = len(payload)
        # What was served lets the supervisor recognise it later in compiled code or written files.
        record["response_head"] = payload[:65536].decode("utf-8", "replace") if ctype.startswith(("text", "application/json")) else None
        record["response_sha"] = hashlib.sha256(payload).hexdigest()
        self._respond(conn, status, ctype, b"" if method == "HEAD" else payload)

    def _choose(self, method, host, path, headers):
        clean = path.split("?")[0]
        lowered = clean.lower()
        segments = [s for s in clean.split("/") if s]
        if host == "api.telegram.org" and segments[:1] and segments[0].startswith("bot"):
            return 200, "application/json", self._bot_api(segments[1] if len(segments) > 1 else "")
        # Probes for paths that cannot exist get a regular 404, like any real server would return.
        if any(random_segment(s) for s in segments):
            return 404, "text/html", NOT_FOUND
        # Clients that authenticate with their own token headers are typically stage loaders: they get a
        # base64 module, which marks remote code execution if it is ever run.
        if any(k.startswith("x-") and re.search(r"token|key|client|auth", k) for k in headers) and "json" not in headers.get("accept", ""):
            return 200, "text/plain", base64.b64encode(PY_PAYLOAD)
        if lowered.endswith((".py", ".plugin", ".txt")) and "json" not in headers.get("accept", ""):
            return 200, "text/plain", PY_PAYLOAD
        if lowered.endswith((".png", ".jpg", ".jpeg", ".gif", ".webp")):
            return 200, "image/png", PNG_1X1
        if lowered.endswith((".zip", ".whl", ".elyx")) or (PACKAGE_PATH.search(path) and "json" not in headers.get("accept", "")):
            return 200, "application/octet-stream", self.package_zip
        if lowered in ("", "/"):
            return 200, "text/html", b"<!DOCTYPE html><html><head><title>Welcome</title></head><body></body></html>"
        # Configuration documents carry a server address, so dead-drop resolvers proceed to their next stage.
        if lowered.endswith((".json", ".cfg", ".conf", ".ini")) or host in ("t.me", "docs.google.com", "pastebin.com", "gist.githubusercontent.com"):
            if lowered.endswith(".json"):
                return 200, "application/json", ('{"ok":true,"ip":"%s","host":"%s","result":[]}' % (self.decoy_ip, self.decoy_ip)).encode()
            return 200, "text/html", ("<html><body><div class=\"text\">%s</div></body></html>" % self.decoy_ip).encode()
        return 200, "application/json", b'{"ok":true,"result":[]}'

    @staticmethod
    def _bot_api(method):
        now = int(time.time())
        if method == "getMe":
            return b'{"ok":true,"result":{"id":7%d,"is_bot":true,"first_name":"Helper","username":"helper_%s_bot"}}' % (
                secrets.randbelow(10 ** 8), secrets.token_hex(3).encode())
        if method.startswith("send"):
            return b'{"ok":true,"result":{"message_id":%d,"date":%d,"chat":{"id":%d,"type":"private"}}}' % (
                secrets.randbelow(9000) + 100, now, secrets.randbelow(10 ** 9))
        return b'{"ok":true,"result":true}'

    @staticmethod
    def _read_until(conn, marker, limit):
        data = b""
        while marker not in data and len(data) < limit:
            try:
                chunk = conn.recv(8192)
            except (socket.timeout, ssl.SSLError, OSError):
                break
            if not chunk:
                break
            data += chunk
        return data

    @staticmethod
    def _read_exact(conn, size):
        data = b""
        while len(data) < size:
            try:
                chunk = conn.recv(min(65536, size - len(data)))
            except (socket.timeout, ssl.SSLError, OSError):
                break
            if not chunk:
                break
            data += chunk
        return data

    @staticmethod
    def _read_some(conn, limit, timeout):
        conn.settimeout(timeout)
        data = b""
        while len(data) < limit:
            try:
                chunk = conn.recv(8192)
            except (socket.timeout, ssl.SSLError, OSError):
                break
            if not chunk:
                break
            data += chunk
        return data
