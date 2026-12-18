"""Builds small but structurally valid PE32+ files for tests (never executed)."""
import struct

FILE_ALIGN = 0x200
SECT_ALIGN = 0x1000

SCN_CODE_EXEC_READ = 0x60000020
SCN_DATA_RW = 0xC0000040
SCN_DATA_R = 0x40000040
SCN_RWX = 0xE0000020


def _align(n, a):
    return (n + a - 1) // a * a


def _build_import_blob(base_rva, imports):
    """imports: {dll_name: [func, ...]} -> (blob_bytes, import_dir_size)."""
    ndll = len(imports)
    desc_size = (ndll + 1) * 20
    body = bytearray()
    layouts = []
    cursor = desc_size
    for dll, funcs in imports.items():
        ilt_off = cursor
        cursor += (len(funcs) + 1) * 8
        iat_off = cursor
        cursor += (len(funcs) + 1) * 8
        hn_offs = []
        for f in funcs:
            hn_offs.append(cursor)
            cursor += 2 + len(f) + 1 + ((len(f) + 1) % 2)
        name_off = cursor
        cursor += len(dll) + 1
        layouts.append((dll, funcs, ilt_off, iat_off, hn_offs, name_off))
    blob = bytearray(cursor)
    for i, (dll, funcs, ilt_off, iat_off, hn_offs, name_off) in enumerate(layouts):
        struct.pack_into("<IIIII", blob, i * 20, base_rva + ilt_off, 0, 0, base_rva + name_off, base_rva + iat_off)
        for j, f in enumerate(funcs):
            struct.pack_into("<Q", blob, ilt_off + j * 8, base_rva + hn_offs[j])
            struct.pack_into("<Q", blob, iat_off + j * 8, base_rva + hn_offs[j])
            blob[hn_offs[j] + 2: hn_offs[j] + 2 + len(f)] = f.encode()
        blob[name_off: name_off + len(dll)] = dll.encode()
    return bytes(blob), desc_size


def build_pe(sections=None, imports=None, dll_chars=0x8160, entry_in_first_section=True,
             signed=False, overlay=b""):
    """sections: list of (name:str, data:bytes, characteristics:int)."""
    sections = list(sections or [(".text", b"\xC3" * 16, SCN_CODE_EXEC_READ)])
    sections = [(n, d, c) for n, d, c in sections]
    import_blob = None
    if imports:
        # reserve an .idata section placed after the user sections
        idata_rva = SECT_ALIGN * (len(sections) + 1)
        import_blob, import_size = _build_import_blob(idata_rva, imports)
        sections.append((".idata", import_blob, SCN_DATA_R))

    nsec = len(sections)
    headers_size = _align(0x80 + 4 + 20 + 240 + nsec * 40, FILE_ALIGN)

    raw_offsets, rvas = [], []
    off = headers_size
    for i, (_, data, _) in enumerate(sections):
        raw_offsets.append(off)
        rvas.append(SECT_ALIGN * (i + 1))
        off += _align(max(len(data), 1), FILE_ALIGN)
    size_of_image = SECT_ALIGN * (nsec + 1)

    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    coff = struct.pack("<HHIIIHH", 0x8664, nsec, 0, 0, 0, 240, 0x22)
    entry = rvas[0] if entry_in_first_section else 0x50000
    opt = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x20B, 14, 0, 0x200, 0x200, 0, entry, rvas[0],
        0x140000000, SECT_ALIGN, FILE_ALIGN, 6, 0, 0, 0, 6, 0, 0,
        size_of_image, headers_size, 0, 3, dll_chars,
        0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    )
    dirs = bytearray(16 * 8)
    if imports:
        struct.pack_into("<II", dirs, 1 * 8, rvas[-1], import_size)
    pe_end_off = headers_size + sum(_align(max(len(d), 1), FILE_ALIGN) for _, d, _ in sections)
    if signed:
        sig = b"\x00" * 64
        struct.pack_into("<II", dirs, 4 * 8, pe_end_off, len(sig))
        overlay = sig

    sect_hdrs = bytearray()
    for i, (name, data, chars) in enumerate(sections):
        sect_hdrs += struct.pack(
            "<8sIIIIIIHHI", name.encode()[:8].ljust(8, b"\x00"), len(data), rvas[i],
            _align(max(len(data), 1), FILE_ALIGN), raw_offsets[i], 0, 0, 0, 0, chars,
        )

    out = bytearray(dos) + b"PE\x00\x00" + coff + opt + dirs + sect_hdrs
    out += b"\x00" * (headers_size - len(out))
    for (_, data, _) in sections:
        out += data + b"\x00" * (_align(max(len(data), 1), FILE_ALIGN) - len(data))
    out += overlay
    return bytes(out)
