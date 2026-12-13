"""Ask a public link shortener where a short link points. No model call.

    py -m detector.live.resolve <link>      one link, printed (a manual check)

What this module will and will not do:

- It contacts only hosts on the detector's own list of public link shorteners
  (``facts/urls.py``). Where a short link points is read from the shortener's
  redirect. The site it points to is never contacted, and a message's ordinary
  links are never opened.
- A request is one HTTPS GET. The status line and the headers are read; the
  body is not. No cookie is kept and nothing that comes back is run. The
  shortener's certificate is always checked.
- The shortener's name must resolve to public addresses only.
- Every answer is stored with the time it was obtained
  (``artifacts/live/shortlinks.json``, gitignored: it holds links from
  messages) and replayed from there, so a result can be recomputed after a link
  has died.

A shortener's redirect is fixed by whoever made the short link and is the same
for every visitor, which is why it can be trusted as "where this link goes". A
redirect issued by any other site is not followed: such a site can send a
checker to a real organisation's page and a victim to a fake one.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import socket
import ssl
import sys
import time
import urllib.parse

from .. import psl as psl_mod
from ..facts import urls as urls_mod
from ..paths import artifact

CACHE = ("live", "shortlinks.json")
MAX_HOPS = 5
TIMEOUT_S = 10
PAUSE_S = 0.7  # between two requests to the same shortener
USER_AGENT = "link-destination-check/1.0"
REDIRECTS = (301, 302, 303, 307, 308)
RESOLVED, DEAD, NOT_A_REDIRECT, ERROR, TOO_MANY_HOPS, REFUSED = "resolved", "dead", "not a redirect", "error", "too many hops", "refused"


def normalise(raw: str) -> str:
    """A link as written in a message, as an https address. Used as the key of the stored answers."""

    text = raw.strip()
    lowered = text.lower()
    for prefix in ("hxxps://", "hxxp://", "https://", "http://"):
        if lowered.startswith(prefix):
            text = text[len(prefix):]
            break
    return "https://" + text


def is_shortener(host: str, suffix_list: psl_mod.PublicSuffixList) -> bool:
    return host in urls_mod.SHORTENERS or suffix_list.registered_domain(host) in urls_mod.SHORTENERS


def public_host(host: str) -> bool:
    """True when the name resolves and every address it resolves to is a public one."""

    try:
        found = {info[4][0] for info in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)}
    except OSError:
        return False
    return bool(found) and all(ipaddress.ip_address(address.split("%")[0]).is_global for address in found)


def tls_context() -> ssl.SSLContext:
    """A context that checks certificates.

    Python on Windows knows only the root certificates Windows has already used, so a site whose root this machine has
    not met fails the check for no fault of its own. When the ``certifi`` list of roots is installed (it comes with
    ``requests``), certificates are checked against it; otherwise against the system's.
    """

    try:
        import certifi
    except ImportError:
        return ssl.create_default_context()
    return ssl.create_default_context(cafile=certifi.where())


def fetch(host: str, target: str) -> tuple[int, str | None]:
    """One HTTPS GET to a shortener. Returns the status and the Location header; the body is not read."""

    connection = http.client.HTTPSConnection(host, timeout=TIMEOUT_S, context=tls_context())
    try:
        connection.request("GET", target, headers={"User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close"})
        response = connection.getresponse()
        return response.status, response.getheader("Location")
    finally:
        connection.close()


def resolve_one(raw: str, *, fetch=fetch, public=public_host, suffix_list: psl_mod.PublicSuffixList | None = None) -> dict:
    """Follow a short link through shorteners only. Returns the outcome and, when resolved, where the link points."""

    suffix_list = suffix_list or psl_mod.default()
    url, hops = normalise(raw), []
    for _ in range(MAX_HOPS + 1):
        try:
            parts = urllib.parse.urlsplit(url)
            host, port = (parts.hostname or "").lower().rstrip("."), parts.port
        except ValueError:
            return {"outcome": ERROR, "detail": "an address that cannot be read", "hops": hops}
        if parts.scheme not in ("http", "https") or not host:
            return {"outcome": ERROR, "detail": "not a web address", "hops": hops}
        if not is_shortener(host, suffix_list):
            if not hops:
                return {"outcome": REFUSED, "detail": "not on the list of public shorteners", "hops": hops}
            # This is where the link points. It is recorded and not contacted.
            try:
                ipaddress.ip_address(host)
                registered = None  # an address, not a domain
            except ValueError:
                try:
                    registered = suffix_list.registered_domain(host)
                except (UnicodeError, ValueError):
                    return {"outcome": ERROR, "detail": "a destination whose name cannot be read", "hops": hops}
                if registered is None:
                    return {"outcome": ERROR, "detail": "a destination with no registered domain", "hops": hops}
            return {"outcome": RESOLVED, "destination_host": host, "destination_registered_domain": registered, "hops": hops}
        if len(hops) >= MAX_HOPS:
            break
        if parts.username or parts.password or port not in (None, 80, 443):
            return {"outcome": REFUSED, "detail": "a shortener address with a login or an unusual port", "hops": hops}
        if not public(host):
            return {"outcome": REFUSED, "detail": "the shortener's name does not resolve to a public address", "hops": hops}
        target = urllib.parse.quote((parts.path or "/") + ("?" + parts.query if parts.query else ""), safe="/?&=%:@+,;~!$'()*-._")
        try:
            status, location = fetch(host, target)
        except (OSError, http.client.HTTPException) as error:  # ssl errors and timeouts are OSError
            return {"outcome": ERROR, "detail": type(error).__name__, "hops": hops}
        hops.append({"host": host, "status": int(status)})
        if status in REDIRECTS and location:
            url = urllib.parse.urljoin(url, location.strip())
            continue
        return {"outcome": DEAD if status in (404, 410) else NOT_A_REDIRECT, "hops": hops}
    return {"outcome": TOO_MANY_HOPS, "hops": hops}


def load() -> dict[str, dict]:
    path = artifact(*CACHE)
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def _save(answers: dict[str, dict]) -> None:
    artifact(*CACHE).write_text(json.dumps(answers, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def resolve_many(raws: list[str], *, log=print, resolver=resolve_one, pause: float = PAUSE_S,
                 again: tuple[str, ...] = ()) -> dict[str, dict]:
    """Stored answers for every link, asking the shorteners only about links not asked before. Keyed by ``normalise(raw)``.

    ``again``: outcomes to ask about once more, for example ``(ERROR,)`` after a fault on this side has been fixed.
    """

    answers = load()
    wanted = sorted({normalise(raw) for raw in raws})
    todo = [url for url in wanted if url not in answers or answers[url]["outcome"] in again]
    last: dict[str, float] = {}
    for done, url in enumerate(todo, start=1):
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
        wait = last.get(host, 0.0) + pause - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        answers[url] = {**resolver(url), "asked_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        last[host] = time.monotonic()
        if done % 25 == 0 or done == len(todo):
            _save(answers)
            log(f"  short links: {done}/{len(todo)} asked")
    return {url: answers[url] for url in wanted}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    print(json.dumps(resolve_one(sys.argv[1]), indent=1))
