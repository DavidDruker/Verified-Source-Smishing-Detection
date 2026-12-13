"""The sheet a person fills in, and how its labels are read back. Standard library only; no model call.

    py -m detector.outside3.sheet write           writes artifacts/labelling/labelling_sheet.xlsx and its key
    py -m detector.outside3.sheet read <file>     checks a filled-in sheet and stores its labels (the first one stored is kept)
    py -m detector.outside3.sheet read --second <file>    the same for a second person's sheet, used only for agreement

The sheet shows, per message, a running number, the sender the phone showed
(when the collection kept it), the message, and two cells to fill in: the label
and an optional note. It shows nothing else: not where a message comes from,
not the source's flag, not any output of the detector. The key that ties a
running number to a message stays in ``artifacts/labelling/`` and is never
committed.

Message text is written as text cells, so a message that begins with ``=`` or
``+`` is shown as it is and never worked out as a formula.
"""

from __future__ import annotations

import collections
import hashlib
import json
import math
import re
import sys
import zipfile
from pathlib import Path
from xml.etree import ElementTree
from xml.sax.saxutils import escape

from ..paths import artifact
from . import sample as sample_mod

LABELS = ("legitimate", "spam", "smishing", "not sure")
MESSAGES, GUIDE = "Messages", "Instructions"
HEADERS = ("No.", "Sender shown on the phone", "Message", "Your label", "Note (optional)")
WIDTHS = (8, 24, 90, 16, 34)
NO_SENDER = "(not recorded)"
SHEET = ("labelling", "labelling_sheet.xlsx")
KEY = ("labelling", "key.json")
LABELS_OUT = ("labelling", "labels.json")
SECOND_OUT = ("labelling", "labels_second.json")  # a second person's labels, for agreement only
MAX_EMPTY = 0.05  # a sheet with more of its rows left empty than this is not finished and is not stored
MAX_PART_BYTES = 50_000_000  # a filled-in sheet is well under a megabyte; anything this large is not one

_MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_PKG = "http://schemas.openxmlformats.org/package/2006/relationships"
_ILLEGAL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff￾￿]")
_ESCAPED = re.compile(r"_x([0-9A-Fa-f]{4})_")
_CELL = re.compile(r"([A-Z]+)(\d+)")

# Style numbers used in the cells below; they index <cellXfs> in _STYLES.
_PLAIN, _HEAD, _TEXT, _INPUT, _TITLE, _PARA, _BOLD = range(7)

_STYLES = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="{_MAIN}">
<fonts count="3"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="15"/><name val="Calibri"/></font></fonts>
<fills count="4"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FFD9E1F2"/><bgColor indexed="64"/></patternFill></fill><fill><patternFill patternType="solid"><fgColor rgb="FFFFF2CC"/><bgColor indexed="64"/></patternFill></fill></fills>
<borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border><border><left style="thin"><color rgb="FFBFBFBF"/></left><right style="thin"><color rgb="FFBFBFBF"/></right><top style="thin"><color rgb="FFBFBFBF"/></top><bottom style="thin"><color rgb="FFBFBFBF"/></bottom><diagonal/></border></borders>
<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
<cellXfs count="7">
<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>
<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>
<xf numFmtId="49" fontId="0" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
<xf numFmtId="49" fontId="0" fillId="3" borderId="1" xfId="0" applyNumberFormat="1" applyFill="1" applyBorder="1" applyAlignment="1" applyProtection="1"><alignment vertical="top" wrapText="1"/><protection locked="0"/></xf>
<xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1"/>
<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
</cellXfs>
<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>
<dxfs count="1"><dxf><font><color rgb="FF8C8C8C"/></font></dxf></dxfs>
</styleSheet>"""

# The instructions, as (style, text). They use the same three definitions the detector's model is given.
INSTRUCTIONS = (
    (_TITLE, "How to label these messages"),
    (_PARA, "Each row on the sheet \"Messages\" is one text message (SMS) that someone received. Read it as if it had arrived on your "
            "own phone, then choose one label in the yellow column \"Your label\". There are {rows} rows; allow about 15 to 20 seconds "
            "each. You can stop at any time, save, and carry on later."),
    (_BOLD, "__PROGRESS__"),
    (_BOLD, "The labels"),
    (_PARA, "smishing: the message is trying to trick you. It pretends to be an organisation or a person, or makes up a reason, to get "
            "something from you: a password, a one-time code, card or bank details, personal data, a payment, or to make you install "
            "something or pay a made-up fee."),
    (_PARA, "spam: unwanted advertising sent in bulk. It wants to sell or promote something (offers, discounts, loans, betting, \"visit "
            "our shop\"), but it is not pretending to be someone else and is not trying to steal anything. A nuisance, not an attack."),
    (_PARA, "legitimate: a normal message that a real organisation or person plausibly sent for an ordinary reason: a payment or delivery "
            "notice, a one-time code, a bill or due-date reminder, an appointment, an account or service update, a personal message, or "
            "marketing from a company the recipient is clearly already a customer of."),
    (_PARA, "not sure: you cannot decide after about half a minute. Use it honestly. A guess is worse than \"not sure\"."),
    (_BOLD, "Three questions, in this order"),
    (_PARA, "1. Is it trying to trick me into giving something up or doing something harmful? If yes: smishing."),
    (_PARA, "2. If not: is its main purpose to advertise or sell something to people who did not ask for it? If yes: spam."),
    (_PARA, "3. If not: legitimate."),
    (_BOLD, "Signs of a trick"),
    (_PARA, "- Pressure or a threat: \"your account will be blocked today\", \"last warning\", \"pay the fine now\"."),
    (_PARA, "- Something for nothing: a prize, a lottery, a refund you did not ask for, a job that pays a lot for very little."),
    (_PARA, "- It asks for a password, a PIN, a one-time code or a card number, or tells you to install an app."),
    (_PARA, "- The link does not fit the organisation it names: a different or misspelt name, a random string of letters, a free "
            "hosting site, or a bare number. Example: a message \"from your bank\" whose link is on a site with another name."),
    (_PARA, "- It tells you to call or message a personal mobile number."),
    (_PARA, "One sign alone is not proof; real banks also write \"urgent\". Judge the whole message."),
    (_BOLD, "Signs of a normal message"),
    (_PARA, "- It tells you about one specific thing: an amount, the last digits of an account, an order, a date."),
    (_PARA, "- It asks for nothing, or only for what you would expect (for example, to pay a bill in the company's own app)."),
    (_PARA, "- The link is on the organisation's own website name."),
    (_BOLD, "Advertising: spam or legitimate?"),
    (_PARA, "- An offer from a company that is plainly writing to its own customer (your bank about your card, your phone company "
            "about your plan): legitimate."),
    (_PARA, "- An advert that could have gone to anyone (loans for everybody, betting, a shop's discount): spam."),
    (_PARA, "- If you cannot tell whether the person was a customer, and the message is only an advert: spam."),
    (_BOLD, "The sender column"),
    (_PARA, "It shows what the phone displayed as the sender, when the collection kept it. A short name such as AD-BANKNM is a "
            "business sender ID. A plain phone number can be anyone. \"" + NO_SENDER + "\" means the collection did not keep the "
            "sender; it says nothing either way."),
    (_BOLD, "Rules"),
    (_PARA, "- Do NOT open any link, call any number or reply to anything. Some of these messages are real scams. Read a link as text "
            "only."),
    (_PARA, "- You may look up an organisation's real website with an ordinary web search. Type the organisation's name yourself; never "
            "paste a link from a message."),
    (_PARA, "- Do not ask an AI assistant and do not use a spam checker. The labels must be your own judgement, or the test proves "
            "nothing."),
    (_PARA, "- Label every row. A few messages appear twice; label each row as you see it, without looking back."),
    (_PARA, "- Do not change the message text, the \"No.\" column or the names of the two sheets. Only the two yellow columns can be "
            "typed in."),
    (_PARA, "- Most messages were received in India, so expect Indian banks, rupees (Rs or INR) and Indian companies. You do not need "
            "to know them: judge by what the message asks for and where its link goes."),
    (_PARA, "- Some details were masked by the people who collected the messages (for example XXXX in place of digits). That is "
            "normal and is not a sign of anything."),
    (_PARA, "- If a message is not in English or cannot be read, choose \"not sure\" and say why in the note."),
    (_BOLD, "When you are done"),
    (_PARA, "Save the file as an Excel workbook (.xlsx) and hand it back. If a second person can label a fresh copy of this file "
            "without seeing your labels, the two sets show how often two people agree, which makes the result stronger."),
)


def clean(text: str) -> str:
    """Text that can be stored in a cell: no characters XML forbids, Unix line ends."""

    return _ILLEGAL.sub(" ", text.replace("\r\n", "\n").replace("\r", "\n"))


def fingerprint(text: str) -> str:
    """A hash of a message that ignores how blank space and line ends were stored."""

    return hashlib.sha256(" ".join(clean(text).split()).encode("utf-8")).hexdigest()


def _column(index: int) -> str:
    name = ""
    index += 1
    while index:
        index, rest = divmod(index - 1, 26)
        name = chr(65 + rest) + name
    return name


def _cell(ref: str, text: str | None, style: int) -> str:
    if text is None:
        return f'<c r="{ref}" s="{style}"/>'
    return f'<c r="{ref}" s="{style}" t="inlineStr"><is><t xml:space="preserve">{escape(clean(text))}</t></is></c>'


def _height(text: str, per_line: int) -> int:
    lines = sum(max(1, math.ceil(len(part) / per_line)) for part in text.split("\n"))
    return min(400, max(20, 15 * lines + 5))


def _messages_xml(rows: list[dict]) -> str:
    last = len(rows) + 1
    out = [f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<worksheet xmlns="{_MAIN}">',
           '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>'
           '</sheetView></sheetViews><sheetFormatPr defaultRowHeight="15"/><cols>']
    out += [f'<col min="{i + 1}" max="{i + 1}" width="{width}" customWidth="1"/>' for i, width in enumerate(WIDTHS)]
    out.append('</cols><sheetData><row r="1" ht="30" customHeight="1">')
    out += [_cell(f"{_column(i)}1", title, _HEAD) for i, title in enumerate(HEADERS)]
    out.append("</row>")
    for number, row in enumerate(rows, start=2):
        height = _height(clean(row["text"]), WIDTHS[2])
        out.append(f'<row r="{number}" ht="{height}" customHeight="1">'
                   + _cell(f"A{number}", row["id"], _TEXT) + _cell(f"B{number}", row["sender"] or NO_SENDER, _TEXT)
                   + _cell(f"C{number}", row["text"], _TEXT) + _cell(f"D{number}", None, _INPUT) + _cell(f"E{number}", None, _INPUT)
                   + "</row>")
    choices = ",".join(LABELS)
    out.append('</sheetData><sheetProtection sheet="1" objects="1" scenarios="1" formatColumns="0" formatRows="0"/>'
               f'<conditionalFormatting sqref="A2:C{last}"><cfRule type="expression" dxfId="0" priority="1">'
               '<formula>LEN($D2)&gt;0</formula></cfRule></conditionalFormatting>'
               f'<dataValidations count="1"><dataValidation type="list" allowBlank="1" showInputMessage="1" showErrorMessage="1" '
               f'errorTitle="Not one of the four labels" error="Choose one of: {choices.replace(",", ", ")}." '
               f'promptTitle="Your label" prompt="Choose one from the list." sqref="D2:D{last}">'
               f'<formula1>"{choices}"</formula1></dataValidation></dataValidations>'
               '<pageMargins left="0.5" right="0.5" top="0.5" bottom="0.5" header="0.3" footer="0.3"/></worksheet>')
    return "".join(out)


def _guide_xml(rows: int) -> str:
    last = rows + 1
    out = [f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<worksheet xmlns="{_MAIN}">',
           '<sheetFormatPr defaultRowHeight="15"/><cols><col min="1" max="1" width="120" customWidth="1"/></cols><sheetData>']
    for number, (style, text) in enumerate(INSTRUCTIONS, start=1):
        if text == "__PROGRESS__":
            formula = f'"Labelled so far: "&amp;COUNTA({MESSAGES}!D2:D{last})&amp;" of {rows}"'
            out.append(f'<row r="{number}" ht="20" customHeight="1"><c r="A{number}" s="{style}" t="str"><f>{formula}</f>'
                       f'<v>Labelled so far: 0 of {rows}</v></c></row>')
            continue
        text = text.format(rows=rows) if "{rows}" in text else text
        height = 26 if style == _TITLE else _height(text, 125) + (6 if style == _BOLD else 0)
        out.append(f'<row r="{number}" ht="{height}" customHeight="1">{_cell(f"A{number}", text, style)}</row>')
    out.append('</sheetData><pageMargins left="0.5" right="0.5" top="0.5" bottom="0.5" header="0.3" footer="0.3"/></worksheet>')
    return "".join(out)


def write_workbook(path: Path, rows: list[dict]) -> None:
    """``rows``: one dict per sheet row with ``id``, ``sender`` and ``text``, in the order to show them."""

    parts = {
        "[Content_Types].xml": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
                               '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                               '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                               '<Default Extension="xml" ContentType="application/xml"/>'
                               '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.'
                               'spreadsheetml.sheet.main+xml"/>'
                               '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.'
                               'spreadsheetml.worksheet+xml"/>'
                               '<Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.'
                               'spreadsheetml.worksheet+xml"/>'
                               '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.'
                               'spreadsheetml.styles+xml"/></Types>',
        "_rels/.rels": f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="{_PKG}">'
                       f'<Relationship Id="rId1" Type="{_REL}/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        "xl/workbook.xml": f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<workbook xmlns="{_MAIN}" xmlns:r="{_REL}">'
                           '<bookViews><workbookView activeTab="0"/></bookViews><sheets>'
                           f'<sheet name="{GUIDE}" sheetId="1" r:id="rId1"/><sheet name="{MESSAGES}" sheetId="2" r:id="rId2"/></sheets>'
                           '<calcPr calcId="191029" fullCalcOnLoad="1"/></workbook>',
        "xl/_rels/workbook.xml.rels": f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="{_PKG}">'
                                      f'<Relationship Id="rId1" Type="{_REL}/worksheet" Target="worksheets/sheet1.xml"/>'
                                      f'<Relationship Id="rId2" Type="{_REL}/worksheet" Target="worksheets/sheet2.xml"/>'
                                      f'<Relationship Id="rId3" Type="{_REL}/styles" Target="styles.xml"/></Relationships>',
        "xl/styles.xml": _STYLES,
        "xl/worksheets/sheet1.xml": _guide_xml(len(rows)),
        "xl/worksheets/sheet2.xml": _messages_xml(rows),
    }
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, body in parts.items():
            info = zipfile.ZipInfo(name, date_time=(2026, 12, 13, 0, 0, 0))  # a fixed date, so the same rows give the same file
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, body.encode("utf-8"))


def _part(archive: zipfile.ZipFile, name: str) -> ElementTree.Element:
    if archive.getinfo(name).file_size > MAX_PART_BYTES:
        raise SystemExit(f"{name} is too large to be a labelling sheet")
    return ElementTree.fromstring(archive.read(name))


def _unescape(text: str) -> str:
    """Excel stores some characters as _xHHHH_; turn them back, and drop carriage returns."""

    return _ESCAPED.sub(lambda match: chr(int(match.group(1), 16)), text).replace("\r", "")


def _string(item: ElementTree.Element) -> str:
    """The text of a shared or inline string: its own <t>, or the <t> of each run. Phonetic notes are left out."""

    parts = []
    for child in item:
        if child.tag == f"{{{_MAIN}}}t":
            parts.append(child.text or "")
        elif child.tag == f"{{{_MAIN}}}r":
            parts += [t.text or "" for t in child.findall(f"{{{_MAIN}}}t")]
    return _unescape("".join(parts))


def read_cells(path: Path, sheet: str = MESSAGES) -> dict[tuple[str, int], str]:
    """Every non-empty cell of one sheet of a workbook as text, keyed by (column letters, row number)."""

    with zipfile.ZipFile(path) as archive:
        names = set(archive.namelist())
        book = _part(archive, "xl/workbook.xml")
        entry = next((s for s in book.iter(f"{{{_MAIN}}}sheet") if s.get("name") == sheet), None)
        if entry is None:
            raise SystemExit(f"{Path(path).name} has no sheet called {sheet!r}")
        rels = _part(archive, "xl/_rels/workbook.xml.rels")
        target = next(r.get("Target") for r in rels if r.get("Id") == entry.get(f"{{{_REL}}}id"))
        part = target.lstrip("/") if target.startswith("/") else "xl/" + target
        shared = ([_string(item) for item in _part(archive, "xl/sharedStrings.xml").findall(f"{{{_MAIN}}}si")]
                  if "xl/sharedStrings.xml" in names else [])
        cells = {}
        for cell in _part(archive, part).iter(f"{{{_MAIN}}}c"):
            match = _CELL.fullmatch(cell.get("r") or "")
            if not match:
                continue
            kind, value = cell.get("t"), cell.find(f"{{{_MAIN}}}v")
            if kind == "inlineStr":
                inline = cell.find(f"{{{_MAIN}}}is")
                text = _string(inline) if inline is not None else ""
            elif value is None or value.text is None:
                text = ""
            elif kind == "s":
                text = shared[int(value.text)]
            else:
                text = _unescape(value.text)
            if text != "":
                cells[(match.group(1), int(match.group(2)))] = text
    return cells


def read_labels(path: Path, key: dict) -> tuple[dict, list[str]]:
    """The labels in a filled-in sheet, and everything that is wrong with it. ``key``: sheet number -> its key entry."""

    cells = read_cells(path)
    problems: list[str] = []
    seen: dict[str, int] = {}
    labels: dict[str, dict] = {}
    for row in sorted({row for _, row in cells} - {1}):
        number = cells.get(("A", row), "").strip()
        if not number and not any(cells.get((column, row), "").strip() for column in "BCDE"):
            continue
        if number not in key:
            problems.append(f"row {row}: the number {number!r} is not on the sheet that was handed out")
            continue
        if number in seen:
            problems.append(f"row {row}: the number {number} is also in row {seen[number]}")
            continue
        seen[number] = row
        if fingerprint(cells.get(("C", row), "")) != key[number]["text_fingerprint"]:
            problems.append(f"row {row} ({number}): the message text was changed")
        given = " ".join(cells.get(("D", row), "").lower().split())
        if given and given not in LABELS:
            problems.append(f"row {row} ({number}): {cells[('D', row)]!r} is not one of the four labels")
            given = ""
        labels[number] = {"label": given or None, "note": cells.get(("E", row), "").strip()}
    problems += [f"{number} is missing from the sheet" for number in sorted(set(key) - set(seen))]
    return labels, problems


def write() -> dict:
    """Write the sheet and its key from the drawn sample. Returns counts."""

    drawn = sample_mod.load()
    by_uid = {row["uid"]: row for row in drawn["messages"]}
    rows = [{"id": entry["id"], "sender": by_uid[entry["uid"]]["sender"], "text": by_uid[entry["uid"]]["text"]} for entry in drawn["sheet"]]
    path, key_path = artifact(*SHEET), artifact(*KEY)
    write_workbook(path, rows)
    key = {entry["id"]: {"uid": entry["uid"], "repeat": entry["repeat"], "group": by_uid[entry["uid"]]["stratum"],
                         "text_fingerprint": fingerprint(by_uid[entry["uid"]]["text"])} for entry in drawn["sheet"]}
    key_path.write_text(json.dumps(key, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    back = read_cells(path)
    if [back.get(("A", n)) for n in range(2, len(rows) + 2)] != [row["id"] for row in rows]:
        raise SystemExit("the sheet does not read back as it was written")
    return {"sheet": str(path), "rows": len(rows), "with_a_sender": sum(bool(row["sender"]) for row in rows)}


def read(path: Path, second: bool = False) -> dict:
    """Check a filled-in sheet and store its labels. Returns counts only.

    The first sheet stored (``artifacts/labelling/labels.json``) is the one the test is decided on, and it is never
    replaced: reading another sheet in its place is refused. A second person's sheet is stored beside it
    (``labels_second.json``) with ``second=True`` and is used only to report how often two people agree.
    """

    key = json.loads(artifact(*KEY).read_text(encoding="utf-8"))
    labels, problems = read_labels(path, key)
    given = collections.Counter(entry["label"] or "(empty)" for entry in labels.values())
    summary = {"file": Path(path).name, "sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest(), "rows_on_the_sheet": len(key),
               "rows_read": len(labels), "labels": dict(sorted(given.items())), "notes": sum(bool(e["note"]) for e in labels.values()),
               "problems": problems}
    empty = given.get("(empty)", 0)
    if empty > MAX_EMPTY * len(key):
        problems.append(f"{empty} of {len(key)} rows have no label: the sheet is not finished")
    target, other = (artifact(*name) for name in ((SECOND_OUT, LABELS_OUT) if second else (LABELS_OUT, SECOND_OUT)))
    stored_hash = lambda path: json.loads(path.read_text(encoding="utf-8"))["summary"]["sha256"] if path.exists() else None
    summary["stored_as"] = None
    if not problems and stored_hash(target) == summary["sha256"]:
        summary["stored_as"] = target.name  # this very file is already stored; nothing is written again
        return summary
    if not problems and target.exists():
        problems.append("labels are already stored and are not replaced" + ("" if second else
                        "; a second person's sheet is read with:  py -m detector.outside3.sheet read --second <file>"))
    if not problems and stored_hash(other) == summary["sha256"]:
        problems.append("this is the very file stored as the " + ("first" if second else "second") + " sheet; it is not stored twice")
    if not problems:
        target.write_text(json.dumps({"summary": summary, "labels": labels}, indent=1, sort_keys=True) + "\n",
                          encoding="utf-8", newline="\n")
        summary["stored_as"] = target.name
    return summary


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "write":
        print(json.dumps(write(), indent=1))
    elif len(sys.argv) == 3 and sys.argv[1] == "read":
        print(json.dumps(read(Path(sys.argv[2])), indent=1))
    elif len(sys.argv) == 4 and sys.argv[1:3] == ["read", "--second"]:
        print(json.dumps(read(Path(sys.argv[3]), second=True), indent=1))
    else:
        raise SystemExit(__doc__)
