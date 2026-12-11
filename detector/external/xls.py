"""Read the text and number cells of an old Excel file (.xls, BIFF8) with the standard library only.

Written because no spreadsheet reader is installed here. It reads cell values
and nothing else: no formulas are evaluated and no macro is touched. The caller
checks the result against the counts the dataset's authors published.
"""

from __future__ import annotations

import struct
from pathlib import Path

_END = 0xFFFFFFFE
_SIGNATURE = bytes.fromhex("D0CF11E0A1B11AE1")


def _chain(table: list[int], start: int) -> list[int]:
    out, seen = [], set()
    while start < 0xFFFFFFFA and start not in seen:
        if start >= len(table):
            raise ValueError("sector chain leaves the file")
        seen.add(start)
        out.append(start)
        start = table[start]
    return out


def workbook_stream(data: bytes) -> bytes:
    """The bytes of the 'Workbook' stream inside the OLE2 container."""

    if data[:8] != _SIGNATURE:
        raise ValueError("not an OLE2 (.xls) file")
    sector = 1 << struct.unpack_from("<H", data, 30)[0]
    mini = 1 << struct.unpack_from("<H", data, 32)[0]
    _n_fat, dir_start, _txn, cutoff, minifat_start, _n_minifat, difat_start, _n_difat = struct.unpack_from("<8I", data, 44)
    at = lambda n: data[(n + 1) * sector:(n + 2) * sector]
    ints = lambda block: list(struct.unpack(f"<{len(block) // 4}I", block[:len(block) // 4 * 4]))

    fat_sectors = [s for s in struct.unpack_from("<109I", data, 76) if s < 0xFFFFFFFA]
    seen = set()
    while difat_start < 0xFFFFFFFA and difat_start not in seen:
        seen.add(difat_start)
        entries = ints(at(difat_start))
        fat_sectors += [s for s in entries[:-1] if s < 0xFFFFFFFA]
        difat_start = entries[-1]
    fat = [value for s in fat_sectors for value in ints(at(s))]
    read = lambda start: b"".join(at(s) for s in _chain(fat, start))

    directory = read(dir_start)
    entries = {}
    for offset in range(0, len(directory) - 127, 128):
        entry = directory[offset:offset + 128]
        length = struct.unpack_from("<H", entry, 64)[0]
        if not 2 <= length <= 64 or entry[66] not in (1, 2, 5):
            continue
        name = entry[:length - 2].decode("utf-16-le", "replace")
        entries[name.lower() if entry[66] != 5 else "\x00root"] = (struct.unpack_from("<I", entry, 116)[0], struct.unpack_from("<I", entry, 120)[0])
    for wanted in ("workbook", "book"):
        if wanted in entries:
            start, size = entries[wanted]
            break
    else:
        raise ValueError("no Workbook stream")
    if size >= cutoff:
        return read(start)[:size]
    minifat = [value for s in _chain(fat, minifat_start) for value in ints(at(s))]
    ministream = read(entries["\x00root"][0])
    return b"".join(ministream[s * mini:(s + 1) * mini] for s in _chain(minifat, start))[:size]


class _Chunks:
    """Reads across a record and its CONTINUE records. A string that crosses a boundary restates its character width."""

    def __init__(self, chunks: list[bytes]):
        self.chunks, self.i, self.pos = chunks, 0, 0

    def _next(self) -> None:
        self.i += 1
        self.pos = 0
        if self.i >= len(self.chunks):
            raise ValueError("string table ends early")

    def read(self, n: int) -> bytes:
        out = b""
        while n:
            if self.pos >= len(self.chunks[self.i]):
                self._next()
            piece = self.chunks[self.i][self.pos:self.pos + n]
            self.pos += len(piece)
            n -= len(piece)
            out += piece
        return out

    def chars(self, count: int, wide: bool) -> str:
        out = []
        while count:
            chunk = self.chunks[self.i]
            size = 2 if wide else 1
            n = min(count, (len(chunk) - self.pos) // size)
            if n <= 0:
                self._next()
                wide = bool(self.chunks[self.i][0] & 1)
                self.pos = 1
                continue
            out.append(chunk[self.pos:self.pos + n * size].decode("utf-16-le" if wide else "latin-1", "replace"))
            self.pos += n * size
            count -= n
        return "".join(out)

    def string(self) -> str:
        count, flags = struct.unpack("<HB", self.read(3))
        runs = struct.unpack("<H", self.read(2))[0] if flags & 8 else 0
        extra = struct.unpack("<I", self.read(4))[0] if flags & 4 else 0
        text = self.chars(count, bool(flags & 1))
        self.read(4 * runs + extra)
        return text


def _rk(value: int) -> float:
    if value & 2:
        number = float(struct.unpack("<i", struct.pack("<I", value))[0] >> 2)
    else:
        number = struct.unpack("<d", b"\x00\x00\x00\x00" + struct.pack("<I", value & 0xFFFFFFFC))[0]
    return number / 100 if value & 1 else number


def sheets(path: Path) -> list[list[list]]:
    """Every worksheet as a list of rows; an empty cell is ``None``."""

    stream = workbook_stream(Path(path).read_bytes())
    records, pos = [], 0
    while pos + 4 <= len(stream):
        kind, length = struct.unpack_from("<HH", stream, pos)
        records.append((kind, stream[pos + 4:pos + 4 + length]))
        pos += 4 + length

    strings: list[str] = []
    for index, (kind, body) in enumerate(records):
        if kind == 0x00FC:  # shared string table
            chunks, follow = [body], index + 1
            while follow < len(records) and records[follow][0] == 0x003C:
                chunks.append(records[follow][1])
                follow += 1
            reader = _Chunks(chunks)
            unique = struct.unpack("<II", reader.read(8))[1]
            strings = [reader.string() for _ in range(unique)]
            break

    out: list[dict] = []
    current = None
    for kind, body in records:
        if kind == 0x0809:  # start of a substream; 0x0010 is a worksheet
            current = {} if struct.unpack_from("<H", body, 2)[0] == 0x0010 else None
            if current is not None:
                out.append(current)
        elif current is None:
            continue
        elif kind == 0x00FD:  # a cell holding a shared string
            row, col, _xf, sst = struct.unpack_from("<HHHI", body)
            current[(row, col)] = strings[sst]
        elif kind == 0x0204:  # a cell holding its own string
            row, col = struct.unpack_from("<HH", body)
            current[(row, col)] = _Chunks([body[6:]]).string()
        elif kind == 0x0203:
            row, col = struct.unpack_from("<HH", body)
            current[(row, col)] = struct.unpack_from("<d", body, 6)[0]
        elif kind == 0x027E:
            row, col = struct.unpack_from("<HH", body)
            current[(row, col)] = _rk(struct.unpack_from("<I", body, 6)[0])
        elif kind == 0x00BD:  # several numbers in one row
            row, col = struct.unpack_from("<HH", body)
            for k in range((len(body) - 6) // 6):
                current[(row, col + k)] = _rk(struct.unpack_from("<I", body, 4 + 6 * k + 2)[0])
    tables = []
    for cells in out:
        if not cells:
            tables.append([])
            continue
        height, width = max(r for r, _ in cells) + 1, max(c for _, c in cells) + 1
        tables.append([[cells.get((r, c)) for c in range(width)] for r in range(height)])
    return tables
