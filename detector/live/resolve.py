"""Ask a public link shortener where a short link points. No model call.

    py -m detector.live.resolve <link>      one link, printed (a manual check)

What this module will and will not do:

- It contacts a host only if the host, or the registered domain it belongs to,
  is on the detector's own list of public link shorteners (``facts/urls.py``).
  Where a short link points is read from the shortener's redirect. The site it
  points to is never contacted, and a message's ordinary links are never opened.
- A request is one HTTPS GET. The status line and the headers are read; the
  body is not. No cookie is kept and nothing that comes back is run. The
  shortener's certificate is always checked.
- The shortener's name must resolve to public addresses only.
- Every answer is stored with the time it was obtained
  (``artifacts/live/shortlinks.json``, gitignored: it holds links from
  messages) and replayed from there, so a result can be recomputed after a link
  has died.

A shortener's redirect is set by whoever made the short link, and for most
services it is the same for every visitor, which is why it is read as "where
this link goes". Some services on the list can send visitors to different
places by device or country; the check sees where a plain request is sent. A
redirect issued by any other site is not followed: such a site can send a
checker to a real organisation's page and a victim to a fake one.

An address is used only if every program would read it the same way. One with
a backslash or a control character anywhere, a login part, or a host part with
any character outside letters, digits, hyphen, underscore and dot (a space
included) is "unreadable": a browser and this code could disagree about which
site it names, so nothing is concluded from it. A redirect is followed only in
three plain forms: ``http(s)://host...``, ``//host...`` and ``/path``. Any other
form (three slashes, ``https:/host``, a bare relative path) is unreadable too,
and one that names an app instead of a site is "not a web address".

A destination that is an address in any spelling (``203.0.113.7``, ``0x7f.0.0.1``,
``3232235777``), or a name under no public suffix, has no registered domain: it
is no organisation's domain.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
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
UNREADABLE = "unreadable"  # an address that programs could read in different ways; nothing is concluded from it
NOT_A_WEB_ADDRESS = "not a web address"  # the shortener points to an app or another kind of address, not to a site
# ERROR is a fault on the way to the shortener (network, certificate): worth asking again. The others are answers.
OUTCOMES = (RESOLVED, DEAD, NOT_A_REDIRECT, ERROR, TOO_MANY_HOPS, REFUSED, UNREADABLE, NOT_A_WEB_ADDRESS)
_ABSOLUTE = re.compile(r"(?i)^https?://[^/?#]")
_OTHER_SCHEME = re.compile(r"(?i)^(?!https?:)[a-z][a-z0-9+.-]*:")
_NUMBER_LABEL = re.compile(r"^(?:[0-9]+|0x[0-9a-f]*)$")  # a host that ends like this is read as an address by a browser
_SCHEME = re.compile(r"(?i)^h(?:tt|xx)ps?\s?:\s?//\s?")
_AUTHORITY = re.compile(r"^(?:[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\.?|\[[0-9a-f:.]+\])(?::[0-9]{1,5})?$")


def normalise(raw: str) -> str:
    """A link as written in a message, as an https address. Used as the key of the stored answers."""

    # Collections write some links so that they cannot be clicked ("bit[.]ly/x", "hxxp://"). They are put back the way
    # the detector's own link reader does it, so that both mean the same link.
    text = urls_mod._DEFANG.sub(".", raw.strip())
    return "https://" + _SCHEME.sub("", text, count=1)


def is_shortener(host: str, suffix_list: psl_mod.PublicSuffixList) -> bool:
    return host in urls_mod.SHORTENERS or suffix_list.registered_domain(host) in urls_mod.SHORTENERS


def public_host(host: str) -> bool:
    """True when the name resolves and every address it resolves to is a public one."""

    try:
        found = {info[4][0] for info in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)}
    except (OSError, ValueError):  # a name that cannot be looked up at all raises a ValueError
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


def root_certificates() -> str:
    """Which list of root certificates ``tls_context`` checks against: "certifi" or "system"."""

    try:
        import certifi  # noqa: F401
    except ImportError:
        return "system"
    return "certifi"


def fetch(host: str, target: str) -> tuple[int, str | None]:
    """One HTTPS GET to a shortener. Returns the status and the Location header; the body is not read."""

    connection = http.client.HTTPSConnection(host, timeout=TIMEOUT_S, context=tls_context())
    try:
        connection.request("GET", target, headers={"User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close"})
        response = connection.getresponse()
        return response.status, response.getheader("Location")
    finally:
        connection.close()


def plain(text: str) -> bool:
    """No backslash and no control character: the characters that programs treat differently in an address.

    A space is allowed here because it is harmless after the host (in a path or a query); a space in the host part is
    refused by ``read_address``.
    """

    return "\\" not in text and not any(ord(c) < 0x20 or ord(c) == 0x7F for c in text)


def read_address(url: str):
    """``(parts, host, port)`` for a web address that every program reads the same way, else None."""

    if not plain(url):
        return None
    try:
        url.encode("utf-8")
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:  # includes text that cannot be encoded
        return None
    if parts.scheme not in ("http", "https") or not _AUTHORITY.match(parts.netloc.lower()):
        return None  # a login part, a percent sign or any unusual character in the host
    host = (parts.hostname or "").lower().rstrip(".")
    if not host or len(host) > 253 or any(not label or len(label) > 63 for label in host.split(".") if ":" not in host):
        return None
    return parts, host, port


def follow(parts, location: str) -> tuple[str | None, str]:
    """``(address, "")`` for the address a redirect names, or ``(None, outcome)`` when nothing can be concluded from it.

    Only three plain forms are followed. Python and a browser read others differently: a browser takes
    ``///host/x`` as the site ``host``, Python as a path on the shortener.
    """

    location = location.strip(" ")
    if not plain(location):
        return None, UNREADABLE
    if _ABSOLUTE.match(location):
        return location, ""
    if location.startswith("//") and not location.startswith("///"):
        return parts.scheme + ":" + location, ""
    if location.startswith("/") and not location.startswith("//"):
        return f"{parts.scheme}://{parts.netloc}{location}", ""
    return None, (NOT_A_WEB_ADDRESS if _OTHER_SCHEME.match(location) else UNREADABLE)


def destination_domain(host: str, suffix_list: psl_mod.PublicSuffixList) -> str | None:
    """The registered domain a destination belongs to. None for an address in any spelling and for a name under no
    public suffix: neither is any organisation's domain."""

    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    if _NUMBER_LABEL.match(host.rsplit(".", 1)[-1]):
        return None  # a browser reads "0x7f.0.0.1" and "3232235777" as addresses
    _, registered, listed = suffix_list.split(host)
    return registered if listed else None


def resolve_one(raw: str, *, fetch=fetch, public=public_host, suffix_list: psl_mod.PublicSuffixList | None = None) -> dict:
    """Follow a short link through shorteners only. Returns the outcome and, when resolved, where the link points."""

    suffix_list = suffix_list or psl_mod.default()
    url, hops = normalise(raw), []
    unreadable = {"outcome": UNREADABLE, "detail": "an address that programs could read in different ways", "hops": hops}
    for _ in range(MAX_HOPS + 1):
        read = read_address(url)
        if read is None:
            return unreadable
        parts, host, port = read
        try:
            shortener = is_shortener(host, suffix_list)
            registered = None if shortener else destination_domain(host, suffix_list)
        except ValueError:
            return unreadable
        if not shortener:
            if not hops:
                return {"outcome": REFUSED, "detail": "not on the list of public shorteners", "hops": hops}
            # This is where the link points. It is recorded and not contacted.
            return {"outcome": RESOLVED, "destination_host": host, "destination_registered_domain": registered, "hops": hops}
        if len(hops) >= MAX_HOPS:
            break
        if port not in (None, 80, 443):
            return {"outcome": REFUSED, "detail": "a shortener address with an unusual port", "hops": hops}
        try:
            reachable = public(host)
            target = urllib.parse.quote((parts.path or "/") + ("?" + parts.query if parts.query else ""), safe="/?&=%:@+,;~!$'()*-._")
        except ValueError:
            return unreadable
        if not reachable:
            return {"outcome": REFUSED, "detail": "the shortener's name does not resolve to a public address", "hops": hops}
        try:
            status, location = fetch(host, target)
        except http.client.InvalidURL:
            return unreadable
        except (OSError, http.client.HTTPException) as error:  # ssl errors and timeouts are OSError
            return {"outcome": ERROR, "detail": type(error).__name__, "hops": hops}
        except ValueError:
            return unreadable
        hops.append({"host": host, "status": int(status)})
        if status in REDIRECTS and location:
            url, why_not = follow(parts, location)
            if url is None:
                return unreadable if why_not == UNREADABLE else {"outcome": why_not, "hops": hops}
            continue
        return {"outcome": DEAD if status in (404, 410) else NOT_A_REDIRECT, "hops": hops}
    return {"outcome": TOO_MANY_HOPS, "hops": hops}


def load(cache: tuple[str, ...] = CACHE) -> dict[str, dict]:
    path = artifact(*cache)
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def _save(answers: dict[str, dict], cache: tuple[str, ...] = CACHE) -> None:
    artifact(*cache).write_text(json.dumps(answers, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def resolve_many(raws: list[str], *, log=print, resolver=resolve_one, pause: float = PAUSE_S,
                 again: tuple[str, ...] = (), cache: tuple[str, ...] = CACHE, every: int = 25) -> dict[str, dict]:
    """Stored answers for every link, asking the shorteners only about links not asked before. Keyed by ``normalise(raw)``.

    ``again``: outcomes to ask about once more, for example ``(ERROR,)`` after a fault on this side has been fixed.
    ``cache``: the file the answers are kept in; ``every``: how many answers between two saves.
    """

    answers = load(cache)
    wanted = sorted({normalise(raw) for raw in raws})
    todo = [url for url in wanted if url not in answers or answers[url]["outcome"] in again]
    last: dict[str, float] = {}
    for done, url in enumerate(todo, start=1):
        try:
            host = (urllib.parse.urlsplit(url).hostname or "").lower()
        except ValueError:
            host = ""
        wait = last.get(host, 0.0) + pause - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        try:
            answer = resolver(url)
        except Exception as error:  # one link must never stop a run; a fault is stored and asked about again
            answer = {"outcome": ERROR, "detail": type(error).__name__, "hops": []}
        answers[url] = {**answer, "asked_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        last[host] = time.monotonic()
        if done % every == 0 or done == len(todo):
            _save(answers, cache)
            log(f"  short links: {done}/{len(todo)} asked")
    return {url: answers[url] for url in wanted}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    print(json.dumps(resolve_one(sys.argv[1]), indent=1))
