"""An organisation's official websites from Wikidata: a public, maintained source in place of a model's memory.

    py -m detector.live.wikidata "<organisation name>"      one name, printed (a manual check)

Only ``www.wikidata.org`` is contacted, with the organisation's name and
nothing else from the message. For a name as written in a message:

1. Wikidata's search returns up to five items.
2. An item counts only if its label or one of its aliases *is* the name
   (ignoring case and punctuation). A name that merely starts the same does not count.
3. The registered domain of each official website (property P856) of a counted item goes on the list.

If two organisations share the name, both their websites are listed, so
"verified" here means "the link goes to a website of an organisation of that
name". A name with no counted item gets no list, and the message stays "not checked".

Two limits to keep in mind. Wikidata can be edited by anyone, so an entry is
evidence and not proof; a deployed system would use a reviewed copy, or only
entries that have stood for some time. And the requests are sent without
contact details, so Wikidata allows ten a minute: a full pass over a few
hundred names takes about an hour.

Answers are stored with the time they were obtained
(``artifacts/live/wikidata.json``) and replayed from there. Development only.
"""

from __future__ import annotations

import http.client
import json
import sys
import time
import urllib.parse

from .. import psl as psl_mod
from ..dev import sender
from ..paths import artifact
from . import resolve

HOST = "www.wikidata.org"
CACHE = ("live", "wikidata.json")
SOURCE = "wikidata"
WEBSITE = "P856"
MAX_ITEMS = 5
BATCH = 50  # items per request for their websites (the API's limit)
MAX_BYTES = 8_000_000
PAUSE_S = 7.0  # a client that sends no contact details is allowed ten requests a minute
RETRIES = 4
MAX_WAIT_S = 120
USER_AGENT = "organisation-website-lookup/1.0"


class Busy(OSError):
    """Wikidata asked the client to slow down and kept asking."""


def get(params: dict[str, str], *, sleep=time.sleep) -> dict:
    """One HTTPS GET to Wikidata's API. The certificate is checked; the answer is JSON of a bounded size.

    When Wikidata says "too many requests" (429) or "busy" (503), waits as long as it asks and tries again, a few times.
    """

    query = urllib.parse.urlencode({**params, "format": "json", "formatversion": "2"})
    for attempt in range(RETRIES + 1):
        connection = http.client.HTTPSConnection(HOST, timeout=20, context=resolve.tls_context())
        try:
            connection.request("GET", "/w/api.php?" + query, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
            response = connection.getresponse()
            body = response.read(MAX_BYTES + 1)
            if response.status in (429, 503):
                asked = response.getheader("Retry-After") or ""
                wait = min(MAX_WAIT_S, max(5, int(asked) if asked.isdigit() else 5) * (attempt + 1))
            elif response.status != 200 or len(body) > MAX_BYTES:
                raise OSError(f"Wikidata answered {response.status} with {len(body)} bytes")
            else:
                return json.loads(body.decode("utf-8"))
        finally:
            connection.close()
        if attempt < RETRIES:
            sleep(wait)
    raise Busy("Wikidata kept asking the client to slow down")


def search(name: str, *, get=get) -> dict:
    """``{"searched": hits, "ids": [...]}``: the items whose label or alias is this name."""

    found = get({"action": "wbsearchentities", "search": name.strip(), "language": "en", "uselang": "en", "type": "item",
                 "limit": str(MAX_ITEMS)})
    wanted = sender.org_key(name)
    hits = found.get("search", [])
    ids = [hit["id"] for hit in hits
           if isinstance(hit.get("match"), dict) and sender.org_key(str(hit["match"].get("text", ""))) == wanted][:MAX_ITEMS]
    return {"searched": len(hits), "ids": ids}


def websites(ids: list[str], *, get=get) -> dict[str, list[str]]:
    """Each item's official websites, for up to ``BATCH`` items in one request. A withdrawn (deprecated) entry is left out."""

    if not ids:
        return {}
    entities = get({"action": "wbgetentities", "ids": "|".join(ids), "props": "claims"}).get("entities", {})
    out = {}
    for item in ids:
        claims = (entities.get(item) or {}).get("claims", {}).get(WEBSITE, [])
        out[item] = [claim["mainsnak"]["datavalue"]["value"] for claim in claims
                     if claim.get("rank") != "deprecated" and isinstance(claim.get("mainsnak", {}).get("datavalue", {}).get("value"), str)]
    return out


def lookup(name: str, *, get=get) -> dict:
    """The items whose label or alias is this name, each with its official websites."""

    found = search(name, get=get)
    sites = websites(found["ids"], get=get)
    return {"searched": found["searched"], "items": [{"id": item, "websites": sites[item]} for item in found["ids"]]}


def domains(answer: dict | None, suffix_list: psl_mod.PublicSuffixList) -> frozenset[str]:
    if not answer or "items" not in answer:
        return frozenset()
    found = {sender.registered(site, suffix_list) for item in answer["items"] for site in item["websites"]}
    return frozenset(domain for domain in found if domain)


def load() -> dict[str, dict]:
    path = artifact(*CACHE)
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def _save(answers: dict[str, dict]) -> None:
    artifact(*CACHE).write_text(json.dumps(answers, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def complete(answer: dict | None) -> bool:
    return bool(answer) and "items" in answer


def lookup_many(names: dict[str, str], *, log=print, search=search, websites=websites, pause: float = PAUSE_S,
                sleep=time.sleep) -> dict[str, dict]:
    """Stored answers for ``{key: name}``, asking Wikidata only about names with no complete stored answer.

    First one search per name, then the websites of every counted item, fifty items to a request. Progress is saved as
    it goes, so a run that is stopped picks up where it left off.
    """

    answers = load()
    now = lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    errors = (OSError, http.client.HTTPException, ValueError, KeyError)
    todo = [key for key in sorted(names) if not complete(answers.get(key)) and "ids" not in answers.get(key, {})]
    for done, key in enumerate(todo, start=1):
        try:
            answers[key] = {**search(names[key]), "name": names[key], "asked_utc": now()}
        except Busy:
            _save(answers)
            raise SystemExit("Wikidata keeps asking for fewer requests; run this again later, it picks up where it stopped")
        except errors as error:
            answers[key] = {"error": type(error).__name__, "name": names[key], "asked_utc": now()}
        if done % 10 == 0 or done == len(todo):
            _save(answers)
            log(f"  wikidata: {done}/{len(todo)} names searched")
        sleep(pause)
    waiting = [key for key in sorted(names) if "ids" in answers.get(key, {}) and not complete(answers[key])]
    wanted = sorted({item for key in waiting for item in answers[key]["ids"]})
    sites: dict[str, list[str]] = {}
    for start in range(0, len(wanted), BATCH):
        try:
            sites.update(websites(wanted[start:start + BATCH]))
        except errors:
            pass  # these names stay incomplete and are asked about on the next run
        sleep(pause)
    for key in waiting:
        if all(item in sites for item in answers[key]["ids"]):
            answers[key]["items"] = [{"id": item, "websites": sites[item]} for item in answers[key]["ids"]]
    if todo or waiting:
        _save(answers)
        log(f"  wikidata: websites read for {len(sites)} of {len(wanted)} items")
    return {key: answers[key] for key in names if key in answers}


def lists_from(names: dict[str, str], answers: dict[str, dict], registry, suffix_list: psl_mod.PublicSuffixList) -> dict[str, sender.OrgDomains]:
    """Each organisation's list: the frozen registry's when it holds the organisation, otherwise Wikidata's. No model's memory."""

    out = {}
    for key, name in names.items():
        org = registry.resolve(name)
        if org is not None:
            out[key] = sender.OrgDomains(org.canonical_name, "registry", frozenset(org.official_domains))
        else:
            out[key] = sender.OrgDomains(name, SOURCE, domains(answers.get(key), suffix_list))
    return out


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    answer = lookup(sys.argv[1])
    print(json.dumps({**answer, "domains": sorted(domains(answer, psl_mod.default()))}, indent=1))
