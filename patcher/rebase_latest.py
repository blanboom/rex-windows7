"""Rebase the Win7 patch chain onto a new rex preview binary.

Fully mechanical reproduction of the manual 671 patch chain:
 1. outer rex.exe: import redirections, IDXGIFactory2->1 GUID substitution,
    GetParent lea redirection (located by byte pattern, not hardcoded rva),
    cert table zeroing
 2. embedded zip: extract, patch inner rex.exe (server) + OpenConsole.exe,
    recompress, pad to identical length, splice back at same offset

usage: python rebase_latest.py rex-latest.exe rex-patched.exe
"""
import io
import re
import struct
import sys
import zipfile

import pefile

MAIN_IMPORT_REPLS = {
    b'KERNEL32.dll': b'k32w7.dll',
    b'USER32.dll': b'u32w7.dll',
    b'uiautomationcore.dll': b'uiaw7.dll',
    b'api-ms-win-core-synch-l1-2-0.dll': b'k32w7.dll',
    b'ntdll.dll': b'ntw7.dll',
    b'combase.dll': b'ole32.dll',
}

SERVER_REPLS = [
    (b'bcryptprimitives.dll', b'w7bcryptprimitiv.dll'),
    (b'KERNEL32.dll', b'k32w7.dll'),
    (b'ntdll.dll', b'ntw7.dll'),
]

GUID2 = bytes.fromhex('1c3ac85072e0484c87b03630fa36a6d0')
GUID1 = bytes.fromhex('ec66717bc721ae44b21ac9ae321ae369')
SITE_PREFIX = bytes.fromhex('488b4c2450488b01488d15')
SITE_TAIL = bytes.fromhex('4c8d442468ff5030')
# rex only retries D3D11 device creation without the debug layer for
# DXGI_ERROR_SDK_COMPONENT_MISSING. Win7's d3d11.dll instead returns E_FAIL
# when D3D11_1SDKLayers.dll is absent. Replace the cmp with a jump to a small
# .text-padding trampoline which accepts either error and then enters the
# existing guarded retry path once without D3D11_CREATE_DEVICE_DEBUG.
D3D11_DEBUG_CMP = bytes.fromhex('3d2d007a88')


def subst_bytes(data, old, new):
    """replace all occurrences of old with new, null-padding to len(old)"""
    assert len(new) <= len(old), (old, new)
    pos = 0
    n = 0
    while True:
        pos = data.find(old, pos)
        if pos < 0:
            break
        data[pos:pos + len(new)] = new
        data[pos + len(new):pos + len(old)] = b'\0' * (len(old) - len(new))
        pos += len(old)
        n += 1
    return n


def zero_cert_table(data, pe):
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_SECURITY']])
    cert = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    if cert.VirtualAddress or cert.Size:
        struct_off = pe.OPTIONAL_HEADER.get_file_offset() + 16 * 8 + 4 * 8
        data[struct_off:struct_off + 8] = b'\0' * 8
        return True
    return False


def patch_server(data):
    data = bytearray(data)
    # PE import redirections ONLY (import descriptor names). The Go runtime
    # lazy-loads ntdll.dll/kernel32 by string elsewhere in the binary and those
    # strings must stay intact -- the .51 chain patched exactly one occurrence.
    pe_imp = pefile.PE(data=bytes(data))
    imp_repls = {b'KERNEL32.dll': b'k32w7.dll', b'ntdll.dll': b'ntw7.dll'}
    for dd in pe_imp.DIRECTORY_ENTRY_IMPORT:
        new = imp_repls.get(dd.dll)
        if new is None:
            continue
        off = pe_imp.get_offset_from_rva(dd.struct.Name)
        width = len(dd.dll) + 1
        data[off:off + width] = new + b'\0' * (width - len(new))
        print('  server import redirect', dd.dll.decode(), '->', new.decode())
    # Go-string substitutions (lazy-load targets missing on win7). Do not
    # rewrite advapi32.dll to the app-local k32w7xxx.dll here: x/sys/windows
    # uses NewLazySystemDLL, which deliberately loads only from System32, so
    # that rewrite makes even existing Win7 advapi32 entry points fail to load.
    # The security/SDDL functions needed by wireguard-go exist in Win7 advapi32.
    for old, new in [(b'bcryptprimitives.dll', b'w7bcryptprimitiv.dll')]:
        n = subst_bytes(data, old, new)
        print('  server subst', old.decode(), '->', new.decode(), 'count', n)
    # wide-char bcryptprimitives
    wide_old = 'bcryptprimitives.dll'.encode('utf-16-le')
    wide_new = 'w7bcryptprimitiv.dll'.encode('utf-16-le')
    assert len(wide_old) == len(wide_new)
    pos = 0
    n = 0
    while True:
        pos = data.find(wide_old, pos)
        if pos < 0:
            break
        data[pos:pos + len(wide_new)] = wide_new
        pos += len(wide_old)
        n += 1
    print('  server wide bcrypt subst count', n)
    pe = pefile.PE(data=bytes(data))
    if zero_cert_table(data, pe):
        print('  server cert table zeroed')
    return bytes(data)


def patch_openconsole(data):
    """import redirections per patch_openconsole_win7.py"""
    data = bytearray(data)
    pe = pefile.PE(data=bytes(data))
    repls = {
        b'USER32.dll': b'u32w7.dll',
        b'dxgi.dll': b'dxw7.dll',
    }
    changed = 0
    for dd in pe.DIRECTORY_ENTRY_IMPORT:
        old = dd.dll
        low = old.lower()
        new = repls.get(old)
        if new is None and (low.startswith(b'api-ms-win-core-') or low.startswith(b'api-ms-win-shcore-')
                            or low.startswith(b'api-ms-win-ntuser-') or low.startswith(b'api-ms-win-shell-')
                            or low.startswith(b'ext-ms-win-uiacore-') or low.startswith(b'api-ms-win-eventing-')):
            if not low.startswith(b'api-ms-win-crt-'):
                new = b'k32w7.dll'
        if new is None:
            continue
        off = pe.get_offset_from_rva(dd.struct.Name)
        width = len(old) + 1
        if len(new) + 1 > width:
            raise RuntimeError((old, new, width))
        data[off:off + width] = new + b'\0' * (width - len(new))
        changed += 1
    print('  openconsole imports redirected:', changed)
    if zero_cert_table(data, pe):
        print('  openconsole cert table zeroed')
    return bytes(data)


def find_embedded_zip(data):
    """locate the big embedded zip (the one containing rex.exe)"""
    best = None
    for m in re.finditer(rb'PK\x05\x06', data):
        e = m.start()
        cdoff = int.from_bytes(data[e + 16:e + 20], 'little')
        cdsize = int.from_bytes(data[e + 12:e + 16], 'little')
        est = e - cdsize - cdoff
        if 0 <= est < len(data) and data[est:est + 4] == b'PK\x03\x04':
            try:
                zf = zipfile.ZipFile(io.BytesIO(data[est:e + 22]))
                if 'rex.exe' in zf.namelist():
                    return est, e + 22, zf
            except Exception:
                pass
    raise RuntimeError('embedded zip not found')


def rebuild_zip(entries, total_len):
    """rebuild zip with same entry order; pad.bin fills to exactly total_len.
    entries: list of (name, bytes) - pad.bin must NOT be included."""
    # iterate: pad size depends on central dir layout which is fixed given names
    def build(padlen):
        buf = io.BytesIO()
        zf = zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED)
        for name, content in entries:
            zf.writestr(name, content, compress_type=zipfile.ZIP_DEFLATED)
        if padlen is not None:
            zf.writestr('pad.bin', b'\0' * padlen, compress_type=zipfile.ZIP_STORED)
        zf.close()
        return buf.getvalue()

    trial = build(0)
    overhead = len(trial)  # zip with empty pad.bin
    padlen = total_len - overhead
    if padlen < 0:
        raise RuntimeError('rebuilt zip larger than original by %d bytes' % (-padlen))
    out = build(padlen)
    assert len(out) == total_len, (len(out), total_len)
    return out


def find_text_padding(data, pe, needed):
    """Return the file offset of a zero padding run in an executable section."""
    best = None
    for sec in pe.sections:
        if not (sec.Characteristics & 0x20000000):  # IMAGE_SCN_MEM_EXECUTE
            continue
        start = sec.PointerToRawData
        end = start + sec.SizeOfRawData
        pos = start
        while pos < end:
            if data[pos]:
                pos += 1
                continue
            run_end = pos + 1
            while run_end < end and not data[run_end]:
                run_end += 1
            if run_end - pos >= needed:
                best = pos
            pos = run_end
    return best


def patch_d3d11_debug_fallback(data, pe):
    pos = data.find(D3D11_DEBUG_CMP)
    if pos < 0 or data.find(D3D11_DEBUG_CMP, pos + 1) >= 0:
        raise RuntimeError('D3D11 debug-layer fallback patch site not unique/found')
    cave = find_text_padding(data, pe, 64)
    if cave is None:
        raise RuntimeError('executable padding for D3D11 fallback trampoline not found')

    site_rva = pe.get_rva_from_offset(pos)
    cave_rva = pe.get_rva_from_offset(cave)
    back_rva = site_rva + 8  # original test cl,dl; the overwritten sete bytes are skipped
    tramp = bytearray()
    tramp += bytes.fromhex('3d2d007a88')  # cmp eax, DXGI_ERROR_SDK_COMPONENT_MISSING
    tramp += b'\x74\x0e'                 # je retry
    tramp += bytes.fromhex('3d05400080')  # cmp eax, E_FAIL
    tramp += b'\x74\x07'                 # je retry
    tramp += b'\x31\xd2'                 # xor edx,edx
    tramp += b'\xe9' + struct.pack('<i', back_rva - (cave_rva + 21))
    tramp += b'\xb2\x01'                 # retry: mov dl,1
    tramp += b'\xe9' + struct.pack('<i', back_rva - (cave_rva + 28))
    data[cave:cave + len(tramp)] = tramp
    data[pos:pos + 5] = b'\xe9' + struct.pack('<i', cave_rva - (site_rva + 5))
    print('patched D3D11 debug-layer fallback at fileoff', hex(pos), 'trampoline', hex(cave))


def main(inp, outp):
    data = bytearray(open(inp, 'rb').read())
    pe = pefile.PE(inp, fast_load=True)

    # ---- outer binary patches ----
    for old, new in MAIN_IMPORT_REPLS.items():
        n = subst_bytes(data, old, new)
        print('main subst', old.decode(), '->', new.decode(), 'count', n)

    # remember the FIRST GUID2 occurrence rva before substitution: that is the
    # immutable .rdata copy which becomes IID_IDXGIFactory after substitution
    firstg = data.find(GUID2)
    if firstg < 0:
        raise RuntimeError('IDXGIFactory2 GUID not found')
    factory_iid_rva = pe.get_rva_from_offset(firstg)
    print('first GUID2 at fileoff', hex(firstg), 'rva', hex(factory_iid_rva))

    pos = 0
    nguid = 0
    while True:
        pos = data.find(GUID2, pos)
        if pos < 0:
            break
        data[pos:pos + 16] = GUID1
        pos += 16
        nguid += 1
    print('patched IDXGIFactory2 GUIDs', nguid)

    # GetParent lea redirection, located by byte pattern
    site_fileoff = -1
    pos = 0
    while True:
        p = data.find(SITE_PREFIX, pos)
        if p < 0:
            break
        if bytes(data[p + len(SITE_PREFIX) + 4:p + len(SITE_PREFIX) + 4 + len(SITE_TAIL)]) == SITE_TAIL:
            site_fileoff = p
            break
        pos = p + 1
    if site_fileoff < 0:
        raise RuntimeError('GetParent patch site not found')
    site_rva = pe.get_rva_from_offset(site_fileoff)
    print('GetParent site fileoff', hex(site_fileoff), 'rva', hex(site_rva))
    disp = factory_iid_rva - (site_rva + 15)
    data[site_fileoff + 11:site_fileoff + 15] = struct.pack('<i', disp)
    print('patched adapter GetParent IID target, disp', hex(disp & 0xffffffff))

    if zero_cert_table(data, pe):
        print('main cert table zeroed')

    patch_d3d11_debug_fallback(data, pe)

    # ---- embedded zip surgery ----
    zstart, zend, zf = find_embedded_zip(bytes(data))
    zlen = zend - zstart
    print('embedded zip at', hex(zstart), 'len', hex(zlen))
    orig_entries = []
    for zi in zf.infolist():
        if zi.filename == 'pad.bin':
            continue
        content = zf.read(zi.filename)
        if zi.filename == 'rex.exe':
            print(' patching embedded server rex.exe', len(content))
            content = patch_server(content)
        elif zi.filename == 'OpenConsole.exe':
            print(' patching OpenConsole.exe', len(content))
            content = patch_openconsole(content)
        orig_entries.append((zi.filename, content))

    newzip = rebuild_zip(orig_entries, zlen)
    data[zstart:zend] = newzip
    print('embedded zip rebuilt and spliced, len', len(newzip))

    open(outp, 'wb').write(bytes(data))
    print('wrote', outp, len(data))


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
