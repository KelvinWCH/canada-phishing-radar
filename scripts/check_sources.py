import argparse
import base64
import concurrent.futures as cf
import json
import os
import re
import socket
import ssl
import sys
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib import error, request

UA = "source-check/0.1 (portfolio research project)"
CTX = ssl.create_default_context()
NOW = datetime.now(timezone.utc)
JETSON_PY = "cp310"
OK, KEY, WARN, FAIL = "OK", "KEY", "WARN", "FAIL"


def get(url, headers=None, max_bytes=2_000_000, timeout=45, method="GET"):
    """Return (status, headers, body, final_url)."""
    h = {"User-Agent": UA}
    h.update(headers or {})
    try:
        req = request.Request(url, headers=h, method=method)
        with request.urlopen(req, timeout=timeout, context=CTX) as r:
            body = b"" if method == "HEAD" else r.read(max_bytes)
            return r.status, r.headers, body, r.geturl()
    except error.HTTPError as e:
        return e.code, e.headers, (e.read(4000) if e.fp else b""), url
    except Exception as e:
        return None, {}, f"{type(e).__name__}: {e}".encode(), url


def get_json(url, **kw):
    code, hdrs, body, _ = get(url, **kw)
    if code is None:
        raise RuntimeError(body.decode(errors="replace")[:120])
    if code >= 400:
        raise RuntimeError(f"HTTP {code}")
    return json.loads(body), hdrs


def days_since(ts):
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(re.sub(r"\.\d+", "", str(ts)).replace("Z", "+00:00"))
    except ValueError:
        try:
            dt = parsedate_to_datetime(ts)
        except Exception:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return max(0, (NOW - dt).days)


def ago(ts):
    d = days_since(ts)
    return "?" if d is None else ("today" if d == 0 else f"{d}d ago")


def mb(n):
    try:
        return f"{int(n) / 1e6:.1f} MB"
    except (TypeError, ValueError):
        return "? MB"


def feed(url, timeout=45):
    """A plain-text list of URLs or domains, one per line."""
    code, hdrs, body, _ = get(url, headers={"Range": "bytes=0-262143"}, max_bytes=262144, timeout=timeout)
    if code is None:
        return FAIL, body.decode(errors="replace")[:120]
    if code >= 400:
        return FAIL, f"HTTP {code}"
    text = body.decode("utf-8", "replace")
    if "<html" in text[:500].lower():
        return WARN, f"HTTP {code} but returned a web page, not a list"
    n = sum(1 for line in text.splitlines() if line.strip() and not line.startswith(("#", "!")))
    total = (hdrs.get("Content-Range") or "").rpartition("/")[2] or hdrs.get("Content-Length")
    lm = hdrs.get("Last-Modified")
    detail = f"{n} entries in first 256 KB, file {mb(total)}" + (f", updated {ago(lm)}" if lm else "")
    return (OK if n else WARN), detail


def head_size(url):
    code, hdrs, body, _ = get(url, method="HEAD")
    if code is None:
        return FAIL, body.decode(errors="replace")[:120]
    if code >= 400:
        return FAIL, f"HTTP {code}"
    lm = hdrs.get("Last-Modified")
    return OK, f"HTTP {code}, {mb(hdrs.get('Content-Length'))}" + (f", updated {ago(lm)}" if lm else "")


def blocked(hdrs):
    return (hdrs.get("Cf-Mitigated") or "").lower() == "challenge"


BOT_WALL = "blocked by a Cloudflare bot check: not usable from scripts (don't try to get around it)"


def page(url, need=None):
    """An HTML page: report its title and any RSS/Atom feeds it advertises."""
    code, hdrs, body, final = get(url, max_bytes=3_000_000)
    if code is None:
        return FAIL, body.decode(errors="replace")[:120]
    if blocked(hdrs):
        return FAIL, BOT_WALL
    if code >= 400:
        return FAIL, f"HTTP {code}"
    html = body.decode("utf-8", "replace")
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.S | re.I)
    title = re.sub(r"\s+", " ", m.group(1)).strip()[:60] if m else "no title"
    feeds = re.findall(r'<link[^>]+application/(?:rss|atom)\+xml[^>]+href="([^"]+)"', html, re.I)
    feeds += re.findall(r'href="([^"]+(?:rss|feed)[^"]*)"', html, re.I)
    feeds = sorted({f for f in feeds if "comments" not in f})[:4]
    detail = f'"{title}"' + (f"; feeds: {', '.join(feeds)}" if feeds else "; no RSS link found")
    if need and need.lower() not in html.lower():
        return WARN, detail + f"; text '{need}' not found"
    return OK, detail


def rss(url):
    code, hdrs, body, _ = get(url, max_bytes=5_000_000)
    if code is None:
        return FAIL, body.decode(errors="replace")[:120]
    if blocked(hdrs):
        return FAIL, BOT_WALL
    if code >= 400:
        return FAIL, f"HTTP {code}"
    text = body.decode("utf-8", "replace")
    items = len(re.findall(r"<item[\s>]|<entry[\s>]", text))
    dates = re.findall(r"<(?:pubDate|updated|dc:date)>([^<]+)<", text)
    newest = min((days_since(d) for d in dates if days_since(d) is not None), default=None)
    if not items:
        return WARN, f"HTTP {code} but no feed items"
    return OK, f"{items} items, newest {'?' if newest is None else str(newest) + 'd ago'}"


def json_api(url, summarize, key_codes=(401, 403), timeout=45):
    code, hdrs, body, _ = get(url, timeout=timeout, headers={"Accept": "application/json"})
    if code is None:
        return FAIL, body.decode(errors="replace")[:120]
    if code in key_codes:
        return KEY, f"HTTP {code}: reachable, needs an API key"
    if code == 429:
        return WARN, "HTTP 429: rate limited right now"
    if code >= 400:
        return FAIL, f"HTTP {code}"
    return summarize(json.loads(body), hdrs)


def certstream(host="certstream.calidog.io", path="/domains-only", seconds=15):
    """Open the WebSocket, then count messages for a few seconds."""
    t = time.time()
    try:
        s = CTX.wrap_socket(socket.create_connection((host, 443), timeout=20), server_hostname=host)
    except Exception as e:
        return FAIL, f"{type(e).__name__}: {e}"[:120]
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nUser-Agent: {UA}\r\n\r\n").encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    head, _, data = buf.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n")[0].decode(errors="replace")
    if " 101 " not in status_line:
        s.close()
        return FAIL, f"handshake refused: {status_line}"
    s.settimeout(5)
    msgs = domains = 0
    while time.time() - t < seconds and msgs < 50:
        while len(data) >= 2:
            n, off = data[1] & 0x7F, 2
            if n == 126:
                if len(data) < 4:
                    break
                n, off = int.from_bytes(data[2:4], "big"), 4
            elif n == 127:
                if len(data) < 10:
                    break
                n, off = int.from_bytes(data[2:10], "big"), 10
            if len(data) < off + n:
                break
            opcode, payload, data = data[0] & 0x0F, data[off:off + n], data[off + n:]
            if opcode == 1:
                msgs += 1
                try:
                    domains += len(json.loads(payload).get("data", []))
                except ValueError:
                    pass
        try:
            chunk = s.recv(65536)
        except (socket.timeout, TimeoutError):
            continue
        if not chunk:
            break
        data += chunk
    s.close()
    secs = time.time() - t
    if not msgs:
        return WARN, f"handshake OK but no messages in {secs:.0f}s"
    return OK, f"{msgs} messages, {domains} domains in {secs:.0f}s"


def ct_log_list():
    """Google's list of trusted CT logs, then ask one usable log for its latest tree head."""
    d, _ = get_json("https://www.gstatic.com/ct/log_list/v3/log_list.json", max_bytes=20_000_000)
    usable, tiled = [], 0
    for op in d.get("operators", []):
        for log in op.get("logs", []):
            end = (log.get("temporal_interval") or {}).get("end_exclusive")
            still_open = not end or datetime.fromisoformat(re.sub(r"\.\d+", "", end).replace("Z", "+00:00")) > NOW
            if "usable" in (log.get("state") or {}) and still_open:
                usable.append((op["name"], log))
        tiled += sum(1 for log in op.get("tiled_logs", []) if "usable" in (log.get("state") or {}))
    detail = f"{len(usable)} usable classic logs, {tiled} usable tiled logs"
    for op_name, log in usable:
        try:
            sth, _ = get_json(log["url"].rstrip("/") + "/ct/v1/get-sth", timeout=20)
            age_min = (time.time() * 1000 - sth["timestamp"]) / 60000
            return OK, detail + f"; {op_name} log has {sth['tree_size']:,} certs, head {age_min:.0f} min old"
        except Exception:
            continue
    return WARN, detail + "; could not read any log's tree head"


PLUMBERSARMS_2027H1 = "https://storage.googleapis.com/plumbersarms2027h1.prod.certificate.transparency.goog/"


def static_ct_log(log_url=PLUMBERSARMS_2027H1):
    """The backfill's source: a tiled log's checkpoint, then the size of its newest full data tile."""
    code, _, body, _ = get(log_url + "checkpoint", timeout=20, max_bytes=4096)
    if code != 200:
        return FAIL, f"checkpoint HTTP {code}"
    lines = body.decode(errors="replace").splitlines()
    if len(lines) < 2 or not lines[1].isdigit():
        return FAIL, "checkpoint has no tree size"
    tile_index = int(lines[1]) // 256 - 1
    digits = str(tile_index).zfill(-(-len(str(tile_index)) // 3) * 3)
    parts = [digits[i : i + 3] for i in range(0, len(digits), 3)]
    path = "/".join(["x" + part for part in parts[:-1]] + [parts[-1]])
    code, _, tile, _ = get(log_url + "tile/data/" + path, timeout=30, max_bytes=8_000_000)
    if code != 200:
        return WARN, f"{int(lines[1]):,} entries, but tile {tile_index} gave HTTP {code}"
    return OK, f"{int(lines[1]):,} entries; newest full tile {len(tile):,} bytes"


def crtsh(domain="example.com"):
    code, hdrs, body, _ = get(f"https://crt.sh/?q={domain}&output=json", timeout=90, max_bytes=20_000_000)
    if code is None:
        return FAIL, body.decode(errors="replace")[:120]
    if code >= 400:
        return WARN, f"HTTP {code} (crt.sh is often overloaded; retry later)"
    try:
        rows = json.loads(body)
    except ValueError:
        return WARN, "answered, but not valid JSON (crt.sh is often overloaded; retry later)"
    newest = max((r.get("entry_timestamp") or r.get("not_before") or "" for r in rows), default="")
    return OK, f"{len(rows)} certificates for {domain}, newest {ago(newest)}"


def pypi(name):
    d, _ = get_json(f"https://pypi.org/pypi/{name}/json", max_bytes=30_000_000)
    info, files = d["info"], d["urls"]
    names = [f["filename"] for f in files]
    newest = max((f["upload_time_iso_8601"] for f in files), default=None)
    lic = info.get("license_expression") or ""
    if not lic or len(lic) > 30:
        cls = [c.split(" :: ")[-1] for c in info.get("classifiers", []) if c.startswith("License ::")]
        lic = cls[0] if cls else (info.get("license") or "license ?")[:30].split("\n")[0]
    arm_wheels = [n for n in names if "aarch64" in n]
    if any(n.endswith("-none-any.whl") for n in names):
        arm, status = "pure Python", OK
    elif any(JETSON_PY in n or "abi3" in n or "-py3-" in n for n in arm_wheels):
        arm, status = "ARM wheel works on Py3.10", OK
    elif arm_wheels:
        arm, status = f"ARM wheels need Python {info.get('requires_python') or '?'}", WARN
    elif names == [n for n in names if n.endswith(".tar.gz")]:
        arm, status = "source only (fine if pure Python)", WARN
    else:
        arm, status = "no ARM wheel, compiles from source", WARN
    age = days_since(newest)
    if age is not None and age > 730:
        status = WARN
    return status, f"v{info['version']}, released {ago(newest)}, {lic}; Jetson: {arm}"


def npm(pkg):
    latest, _ = get_json(f"https://registry.npmjs.org/{pkg}/latest")
    meta, _ = get_json("https://registry.npmjs.org/" + pkg.replace("/", "%2F"),
                       headers={"Accept": "application/vnd.npm.install-v1+json"}, max_bytes=80_000_000)
    lic = latest.get("license") if isinstance(latest.get("license"), str) else "license ?"
    age = days_since(meta.get("modified"))
    return (WARN if age and age > 730 else OK), f"v{latest['version']}, published {ago(meta.get('modified'))}, {lic}"


def hf(model_id):
    code, _, body, _ = get(f"https://huggingface.co/api/models/{model_id}")
    if code is None:
        return FAIL, body.decode(errors="replace")[:120]
    if code in (401, 404):
        return FAIL, f"HTTP {code}: model not found"
    d = json.loads(body)
    lic = (d.get("cardData") or {}).get("license") or next(
        (t.split(":", 1)[1] for t in d.get("tags", []) if t.startswith("license:")), "license ?")
    gated = d.get("gated")
    restrictive = lic in ("other", "license ?") or any(w in str(lic) for w in ("research", "amlr", "-nc"))
    status = WARN if gated or restrictive else OK
    return status, (f"{lic}, {d.get('downloads', 0):,} downloads/month, updated {ago(d.get('lastModified'))}"
                    + (f", GATED ({gated})" if gated else ""))


def hf_search(author, query):
    d, _ = get_json(f"https://huggingface.co/api/models?author={author}&search={query}&limit=20")
    ids = sorted(m["id"] for m in d)
    return (OK if ids else FAIL), (f"{len(ids)} found: " + ", ".join(i.split("/")[1] for i in ids[:8])) if ids else "none found"


def github(repo):
    d, _ = get_json(f"https://api.github.com/repos/{repo}", headers={"Accept": "application/vnd.github+json"})
    lic = (d.get("license") or {}).get("spdx_id") or "no license"
    if lic == "NOASSERTION":
        code, _, body, _ = get(f"https://api.github.com/repos/{d['full_name']}/license")
        if code == 200:
            text = base64.b64decode(json.loads(body).get("content", "")).decode("utf-8", "replace")
            first = next((ln.strip(" /*#") for ln in text.splitlines() if ln.strip(" /*#")), "")
            lic = f"custom ({first[:30]})"
    age = days_since(d.get("pushed_at"))
    moved = f", now at {d['full_name']}" if d["full_name"].lower() != repo.lower() else ""
    status = WARN if d.get("archived") or (age and age > 365) or lic in ("NOASSERTION", "no license") else OK
    return status, (f"{lic}, {d.get('stargazers_count', 0):,} stars, last push {ago(d.get('pushed_at'))}"
                    + (", ARCHIVED" if d.get("archived") else "") + moved)


def dockerhub(repo, tag):
    ns = repo if "/" in repo else "library/" + repo
    d, _ = get_json(f"https://hub.docker.com/v2/repositories/{ns}/tags/{tag}")
    archs = sorted({i["architecture"] + ("/" + i["variant"] if i.get("variant") else "")
                    for i in d.get("images", []) if i.get("architecture") not in (None, "unknown")})
    arm = any(a.startswith("arm64") for a in archs)
    return (OK if arm else WARN), f"{repo}:{tag} updated {ago(d.get('last_updated'))}, platforms: {', '.join(archs)}"


def dockerhub_recent(repo, n=4):
    d, _ = get_json(f"https://hub.docker.com/v2/repositories/{repo}/tags?page_size={n}&ordering=last_updated")
    tags = [f"{t['name']} ({ago(t.get('last_updated'))})" for t in d.get("results", [])]
    return (OK if tags else FAIL), "recent tags: " + ", ".join(tags)


def mcr_playwright():
    ver = get_json("https://pypi.org/pypi/playwright/json", max_bytes=30_000_000)[0]["info"]["version"]
    tag = f"v{ver}-noble"
    d, _ = get_json(f"https://mcr.microsoft.com/v2/playwright/python/manifests/{tag}", headers={
        "Accept": "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json"})
    archs = sorted({m["platform"]["architecture"] for m in d.get("manifests", []) if m.get("platform")})
    return (OK if "arm64" in archs else WARN), f"{tag} platforms: {', '.join(archs) or '?'}"


def s_urlscan(d, h):
    left = h.get("X-Rate-Limit-Remaining")
    return OK, f"search works without a key ({d.get('total', '?')} hits)" + (f"; {left} searches left this window" if left else "")


def s_quotas(d, h):
    lim = d.get("limits", {})
    parts = [f"{k} {v['day']['limit']}/day ({v['hour']['limit']}/h, {v['minute']['limit']}/min)"
             for k, v in lim.items() if isinstance(v, dict) and "day" in v]
    return OK, f"scope {d.get('scope')}: " + "; ".join(parts)


def s_rdap(d, h):
    reg = next((e["eventDate"] for e in d.get("events", []) if e.get("eventAction") == "registration"), "?")
    return OK, f"{d.get('ldhName', '?')} registered {reg[:10]}"


def s_bootstrap(d, h):
    return OK, f"{len(d.get('services', []))} registry groups, published {d.get('publication', '?')[:10]}"


def s_opensanctions(d, h):
    keys = [k for k in ("updated_at", "last_change", "last_export") if d.get(k)]
    count = d.get("entity_count") or d.get("target_count") or "?"
    return OK, f"{count} entities; " + ", ".join(f"{k} {ago(d[k])}" for k in keys)


def mullvad_relays(cities=("Montreal", "Vancouver")):
    """Mullvad's public WireGuard relay list: active relays in the cities the VPN sidecars use."""
    code, _, body, _ = get("https://api.mullvad.net/www/relays/wireguard/", max_bytes=5_000_000)
    if code is None:
        return FAIL, body.decode(errors="replace")[:120]
    if code >= 400:
        return FAIL, f"HTTP {code}"
    relays = [r for r in json.loads(body) if isinstance(r, dict) and r.get("active") is True]
    per_city = {c: sum(r.get("city_name") == c for r in relays) for c in cities}
    detail = f"{len(relays)} active relays; " + ", ".join(f"{c} {n}" for c, n in per_city.items())
    return (OK if all(per_city.values()) else WARN), detail


def mullvad_exit():
    """am.i.mullvad.net answers; reports only whether this exit is Mullvad's, never the address."""
    code, _, body, _ = get("https://am.i.mullvad.net/json")
    if code is None:
        return FAIL, body.decode(errors="replace")[:120]
    if code >= 400:
        return FAIL, f"HTTP {code}"
    is_mullvad = json.loads(body).get("mullvad_exit_ip")
    return OK, f"answers; this exit {'is' if is_mullvad else 'is not'} a Mullvad relay"


PD = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/"
CHECKS = [
    ("1 Live phishing feeds", "Phishunt feed", lambda: feed("https://phishunt.io/feed.txt")),
    ("1 Live phishing feeds", "OpenPhish community feed", lambda: feed("https://openphish.com/feed.txt")),
    ("1 Live phishing feeds", "PhishTank online-valid (no key)", lambda: feed("https://data.phishtank.com/data/online-valid.csv")),
    ("1 Live phishing feeds", "Phishing.Database active domains", lambda: feed(PD + "phishing-domains-ACTIVE.txt")),
    ("1 Live phishing feeds", "Phishing.Database new links today", lambda: feed(PD + "phishing-links-NEW-today.txt")),

    ("2 Certificate Transparency", "CertStream public stream", certstream),
    ("2 Certificate Transparency", "certstream-server-go image", lambda: dockerhub("0rickyy0/certstream-server-go", "latest")),
    ("2 Certificate Transparency", "Google CT log list + live log", ct_log_list),
    ("2 Certificate Transparency", "PlumbersArms 2027h1 tiles (backfill)", static_ct_log),
    ("2 Certificate Transparency", "crt.sh search (fallback)", crtsh),

    ("3 Enrichment APIs", "urlscan.io search", lambda: json_api("https://urlscan.io/api/v1/search/?q=domain:example.com&size=1", s_urlscan)),
    ("3 Enrichment APIs", "urlscan.io quotas (this IP, no key)", lambda: json_api("https://urlscan.io/api/v1/quotas", s_quotas)),
    ("3 Enrichment APIs", "urlscan.io screenshot (brand reference)", lambda: head_size("https://urlscan.io/screenshots/01a243e3-a8d2-70d8-90c0-7561ab36f6fc.png")),
    ("3 Enrichment APIs", "RDAP via rdap.org", lambda: json_api("https://rdap.org/domain/example.com", s_rdap)),
    ("3 Enrichment APIs", "IANA RDAP bootstrap", lambda: json_api("https://data.iana.org/rdap/dns.json", s_bootstrap)),

    ("4 Regulators and sanctions", "CSA investor alerts page", lambda: page("https://www.securities-administrators.ca/investor-alerts/")),
    ("4 Regulators and sanctions", "CSA investor alerts RSS", lambda: rss("https://www.securities-administrators.ca/investor-alerts/feed/")),
    ("4 Regulators and sanctions", "OSC warnings and alerts page", lambda: page("https://www.osc.ca/en/investors/investor-warnings-and-alerts")),
    ("4 Regulators and sanctions", "OSC investor warnings RSS", lambda: rss("https://feeds.feedburner.com/InvestorWarnings")),
    ("4 Regulators and sanctions", "OSC investor alerts RSS", lambda: rss("https://feeds.feedburner.com/rss_osc_investor_alerts_en")),
    ("4 Regulators and sanctions", "OpenSanctions bulk data", lambda: json_api("https://data.opensanctions.org/datasets/latest/default/index.json", s_opensanctions)),
    ("4 Regulators and sanctions", "OpenSanctions API (needs key)", lambda: json_api("https://api.opensanctions.org/search/default?q=test", lambda d, h: (OK, "answered without a key"))),

    ("5 Training and test data", "PhiUSIIL dataset page (UCI)", lambda: page("https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset", need="PhiUSIIL")),
    ("5 Training and test data", "PhiUSIIL download (size only)", lambda: head_size("https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip")),
    ("5 Training and test data", "CIRCL phishing screenshots", lambda: page("https://www.circl.lu/opendata/datasets/circl-phishing-dataset-01/")),

    ("6 Reference lists", "Public Suffix List", lambda: feed("https://publicsuffix.org/list/public_suffix_list.dat")),
    ("6 Reference lists", "Tranco top 1M (allow-list)", lambda: head_size("https://tranco-list.eu/top-1m.csv.zip")),
    ("6 Reference lists", "Tranco current list ID", lambda: feed("https://tranco-list.eu/top-1m-id")),
    ("6 Reference lists", "Unicode confusables (UTS #39)", lambda: feed("https://www.unicode.org/Public/security/latest/confusables.txt")),
    ("6 Reference lists", "Cloudflare IPv4 ranges", lambda: feed("https://www.cloudflare.com/ips-v4")),

    ("12 VPN", "Mullvad WireGuard relay list", mullvad_relays),
    ("12 VPN", "am.i.mullvad.net exit check", mullvad_exit),
]

for pkg in ["tldextract", "dnstwist", "pyahocorasick", "rapidfuzz", "confusable-homoglyphs", "lightgbm", "scikit-learn",
            "shap", "networkx", "igraph", "leidenalg", "splink", "gliner", "bertopic", "keybert",
            "sentence-transformers", "open-clip-torch", "transformers", "imagehash", "pillow", "playwright",
            "lacuscore", "pylacus", "pylookyloo", "duckdb", "pyarrow", "polars", "certstream", "websockets",
            "dagster", "neo4j", "requests", "onnxruntime"]:
    CHECKS.append(("7 Python packages", pkg, lambda p=pkg: pypi(p)))

for mid in ["sentence-transformers/all-MiniLM-L6-v2", "Xenova/all-MiniLM-L6-v2", "openai/clip-vit-base-patch32",
            "laion/CLIP-ViT-B-32-laion2B-s34B-b79K", "Xenova/clip-vit-base-patch32", "apple/MobileCLIP2-S0",
            "timm/MobileCLIP2-S0-OpenCLIP", "Xenova/mobileclip_s0", "urchade/gliner_medium-v2.1",
            "urchade/gliner_multi-v2.1", "Qwen/Qwen2.5-3B-Instruct", "Qwen/Qwen3-4B", "meta-llama/Llama-3.2-3B-Instruct"]:
    CHECKS.append(("8 Models (Hugging Face)", mid, lambda m=mid: hf(m)))
CHECKS.append(("8 Models (Hugging Face)", "apple MobileCLIP2 (search)", lambda: hf_search("apple", "MobileCLIP2")))

for pkg in ["sigma", "graphology", "graphology-layout-forceatlas2", "graphology-communities-louvain", "cytoscape",
            "@observablehq/framework", "@duckdb/duckdb-wasm", "@huggingface/transformers"]:
    CHECKS.append(("9 Website packages (npm)", pkg, lambda p=pkg: npm(p)))

for repo in ["Lookyloo/lookyloo", "ail-project/lacus", "ail-project/LacusCore", "Lookyloo/PlaywrightCapture",
             "d-Rickyy-b/certstream-server-go", "CaliDog/certstream-python", "Phishing-Database/Phishing.Database",
             "elceef/dnstwist", "qdm12/gluetun", "dusty-nv/jetson-containers", "apple/ml-mobileclip",
             "urchade/GLiNER", "MaartenGr/BERTopic", "moj-analytical-services/splink", "jacomyal/sigma.js",
             "observablehq/framework"]:
    CHECKS.append(("10 Code repos", repo, lambda r=repo: github(r)))

CHECKS += [
    ("11 Container images", "gluetun VPN", lambda: dockerhub("qmcgaw/gluetun", "latest")),
    ("11 Container images", "Neo4j", lambda: dockerhub("neo4j", "latest")),
    ("11 Container images", "Playwright Python (MCR)", mcr_playwright),
    ("11 Container images", "jetson-containers PyTorch", lambda: dockerhub_recent("dustynv/pytorch")),
]


def run(check):
    group, name, fn = check
    t = time.time()
    try:
        status, detail = fn()
    except Exception as e:
        status, detail = FAIL, f"{type(e).__name__}: {e}"[:140]
    return {"group": group, "name": name, "status": status, "detail": detail, "seconds": round(time.time() - t, 1)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", help="run only groups whose name contains this text")
    args = ap.parse_args()
    checks = [c for c in CHECKS if not args.only or args.only.lower() in c[0].lower()]
    with cf.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(run, checks))
    group = None
    for r in results:
        if r["group"] != group:
            group = r["group"]
            print(f"\n== {group}")
        print(f"  {r['status']:<4}  {r['name'][:38]:<38}  {r['detail']}")
    counts = {s: sum(r["status"] == s for r in results) for s in (OK, KEY, WARN, FAIL)}
    print("\n" + ", ".join(f"{k}: {v}" for k, v in counts.items()), f"(checked {NOW:%Y-%m-%d %H:%M} UTC)")
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "check_results.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump({"checked_at": NOW.isoformat(), "results": results}, f, indent=2)
    return 1 if counts[FAIL] else 0


if __name__ == "__main__":
    sys.exit(main())
