"""Public suffix list: split a host into public suffix and registered domain.

``example.co.uk`` has the suffix ``co.uk`` and the registered domain
``example.co.uk``; ``a.b.example.com`` has the registered domain
``example.com``. Guessing this from the last two labels is wrong for every
multi-label suffix, which is why the list is used.

The list is a data file (publicsuffix.org, Mozilla Public License 2.0) kept in
the gitignored artefact store; its SHA-256 is recorded in the freeze file.
"""

from __future__ import annotations

import functools

from .paths import artifact

PSL_PATH = ("psl", "public_suffix_list.dat")


def to_ascii(host: str) -> str:
    """Lower-case a host and put every label in its ASCII (punycode) form."""

    labels = []
    for label in host.strip().strip(".").lower().split("."):
        if label.isascii():
            labels.append(label)
            continue
        try:
            labels.append(label.encode("idna").decode("ascii"))
        except UnicodeError:
            try:
                labels.append("xn--" + label.encode("punycode").decode("ascii"))
            except UnicodeError:
                labels.append(label)
    return ".".join(labels)


def to_unicode(host: str) -> str:
    """Decode punycode labels; a label that does not decode is left as written."""

    labels = []
    for label in host.lower().split("."):
        if label.startswith("xn--"):
            try:
                labels.append(label[4:].encode("ascii").decode("punycode"))
                continue
            except UnicodeError:
                pass
        labels.append(label)
    return ".".join(labels)


class PublicSuffixList:
    def __init__(self, text: str):
        self.rules: set[str] = set()
        self.wildcards: set[str] = set()  # "ck" for the rule "*.ck"
        self.exceptions: set[str] = set()  # "www.ck" for the rule "!www.ck"
        for line in text.splitlines():
            rule = line.split("//")[0].strip().split(" ")[0] if not line.lstrip().startswith("//") else ""
            if not rule:
                continue
            if rule.startswith("!"):
                self.exceptions.add(to_ascii(rule[1:]))
            elif rule.startswith("*."):
                self.wildcards.add(to_ascii(rule[2:]))
            else:
                self.rules.add(to_ascii(rule))

    def split(self, host: str) -> tuple[str, str | None, bool]:
        """Return ``(public_suffix, registered_domain, listed)``.

        ``registered_domain`` is None when the host is itself a public suffix.
        ``listed`` is False when no rule matched and the last label was taken
        as the suffix by default, which is how a made-up top-level domain shows.
        """

        labels = to_ascii(host).split(".")
        suffix_length, listed = 1, False
        for start in range(len(labels)):
            candidate = ".".join(labels[start:])
            if candidate in self.exceptions:
                suffix_length, listed = len(labels) - start - 1, True
                break
            if candidate in self.rules:
                suffix_length, listed = len(labels) - start, True
                break
            parent = ".".join(labels[start + 1 :])
            if parent and parent in self.wildcards:
                suffix_length, listed = len(labels) - start, True
                break
        suffix = ".".join(labels[len(labels) - suffix_length :])
        if len(labels) <= suffix_length:
            return suffix, None, listed
        return suffix, ".".join(labels[len(labels) - suffix_length - 1 :]), listed

    def registered_domain(self, host: str) -> str | None:
        return self.split(host)[1]

    def is_known_suffix(self, host: str) -> bool:
        return self.split(host)[2]


@functools.lru_cache(maxsize=1)
def default() -> PublicSuffixList:
    return PublicSuffixList(artifact(*PSL_PATH).read_text(encoding="utf-8"))
