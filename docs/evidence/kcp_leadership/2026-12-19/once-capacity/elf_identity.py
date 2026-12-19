"""Compare executable ELF contents while preserving debug-only differences."""
import hashlib
import struct
from pathlib import Path

def identity(path):
    data = Path(path).read_bytes()
    h = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    if h[0][:6] != b"\x7fELF\x02\x01":
        raise ValueError("ELF64 little-endian image required")
    headers = [struct.unpack_from("<IIQQQQQQ", data, h[5] + i*h[9]) for i in range(h[10])]
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, h[6] + i*h[11]) for i in range(h[12])]
    names_section = sections[h[13]]
    names = data[names_section[4]:names_section[4]+names_section[5]]
    allocated = {}
    for item in sections:
        if not item[2] & 2:
            continue
        name = names[item[0]:].split(b"\0", 1)[0].decode()
        allocated[name] = dict(type=item[1], flags=item[2], address=item[3], size=item[5], alignment=item[8], entry_size=item[9],
            sha256=hashlib.sha256(data[item[4]:item[4]+item[5]]).hexdigest() if item[1] != 8 else None)
    segments = []
    for p in headers:
        if p[0] != 1:
            continue
        loaded = bytearray(data[p[2]:p[2]+p[5]])
        if p[2] == 0:
            loaded[40:48] = b"\0"*8
            loaded[58:64] = b"\0"*6
        segments.append(dict(header=p, sha256=hashlib.sha256(loaded).hexdigest()))
    return dict(elf_header=[h[i] for i in [1,2,3,4,5,7,8,9,10]], program_headers=headers,
        allocated_sections=allocated, load_segments=segments)

def compare(qualified, rebuilt):
    a, b = identity(qualified), identity(rebuilt)
    if a != b:
        raise ValueError("loaded runtime image differs; requalification required")
    return dict(qualified=str(qualified), rebuilt=str(rebuilt), loaded_runtime_identical=True,
        qualified_sha256=hashlib.sha256(Path(qualified).read_bytes()).hexdigest(),
        rebuilt_sha256=hashlib.sha256(Path(rebuilt).read_bytes()).hexdigest(),
        identity=a, ignored_metadata="Only ELF section-table location/count fields; all allocated sections, entrypoint, program headers and normalized PT_LOAD bytes must match")
