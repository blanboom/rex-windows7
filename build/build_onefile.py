import struct, os, hashlib, sys

base = 'RexWin7'
files = []

def add(src, arcname):
    files.append((src, arcname.replace('/', '\\')))

# --- root layout: the real patched binary is rex.exe itself, plus shims ---
add(base + '/rex.exe', 'rex.exe')
for f in ['k32w7.dll','ntw7.dll','u32w7.dll','uiaw7.dll','k32w7xxx.dll','w7bcryptprimitiv.dll','api-ms-win-core-synch-l1-2-0.dll','api-ms-win-core-winrt-l1-1-0.dll','api-ms-win-core-winrt-string-l1-1-0.dll']:
    p = base + '/server/' + f
    if not os.path.exists(p):
        p = base + '/' + f
    if not os.path.exists(p):
        p = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'shims', 'prebuilt', f)
    if os.path.exists(p):
        add(p, f)
    else:
        print('MISSING root shim', f)

# Optional GPU translation/runtime DLLs. They are external redistributables and
# therefore not required for a base package, but when present in RexWin7 they
# must stay beside rex.exe; deleting them breaks DXVK/Vulkan rendering.
for f in ['d3d11.dll','dxgi.dll','vulkan-1.dll']:
    p = base + '/' + f
    if os.path.exists(p):
        add(p, f)

# --- bin layout: server runtime + patched server/OpenConsole + stock ssh suite ---
sd = base + '/server'
srvcount = 0
for fn in sorted(os.listdir(sd)):
    if fn in ('rex-server.exe', 'rex-server.hash', 'OpenConsole.exe'):
        continue  # self-extracted by rex.exe from its embedded (patched) zip

    if fn.lower() in ('d3d11.dll','d3d11kb.dll','dxgi.dll','dxgikb.dll'):
        continue
    add(sd + '/' + fn, 'bin/' + fn)
    srvcount += 1

od = base + '/openssh'
osshcount = 0
if os.path.isdir(od):
    for fn in sorted(os.listdir(od)):
        add(od + '/' + fn, 'bin/' + fn)
        osshcount += 1
else:
    print('no openssh dir!')

# the CLI (bin\rex.exe) — normally self-materialized by rex.exe at startup, but
# on Win7 that self-deployment is exactly what the k32w7 MoveFileExW hook must
# block (it eats the running root executables), so ship the CLI in the payload.
for cli in ['bin/rex.exe']:
    p = base + '/' + cli
    if os.path.exists(p) and not any(a == cli.replace('/', '\\') for _, a in files):
        add(p, cli)

# winpty lives in bin too (already in server dir listing if present)
for f in ['winpty.dll','winpty-agent.exe']:
    p = base + '/' + f
    bp = 'bin/' + f
    if os.path.exists(p) and not any(a == bp for _, a in files):
        add(p, bp)

blob = bytearray()
seen = set()
for src, arc in files:
    if arc in seen:
        print('dup arcname', arc)
        continue
    seen.add(arc)
    data = open(src, 'rb').read()
    if arc.lower() == 'rex.exe':
        # PowerShell 2.0 compatibility for the embedded shell integration
        # script: ::new/.Contains are PS5+/PS3+ syntax, and the OSC 9;9 cwd
        # report can never survive the winpty bridge so it renders as garbage.
        import sys as _sys
        _sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'patcher'))
        from patch_shell_integration import patch_bytes
        data, _ = patch_bytes(data)
    if arc.lower() == 'bin\\api-ms-win-core-synch-l1-2-0.dll':
        # The stock Win8+ API-set forwarder sends WaitOnAddress/WakeByAddress*
        # to kernel32, where these exports do not exist on Win7. k32w7.dll is
        # already part of the payload and implements the Win8 replacements.
        patched = bytearray(data)
        for name in (b'WaitOnAddress', b'WakeByAddressAll', b'WakeByAddressSingle'):
            old = b'kernel32.' + name + b'\0'
            new = b'k32w7.' + name + b'\0'
            pos = patched.find(old)
            if pos < 0:
                print('missing synch forwarder string', name)
                continue
            patched[pos:pos + len(old)] = new + b'\0' * (len(old) - len(new))
        data = bytes(patched)
    nb = arc.encode('utf-8')
    blob += struct.pack('<I', len(nb)) + nb + struct.pack('<Q', len(data)) + data

launcher = sys.argv[1] if len(sys.argv) > 1 else 'win7compat/rexonefile_r24.exe'
outname = sys.argv[2] if len(sys.argv) > 2 else 'Rex-Win7-onefile-r24.exe'
ldata = open(launcher, 'rb').read()
out = ldata + bytes(blob) + struct.pack('<I', len(blob)) + b'RW7O' + b'NE1x'
open(outname, 'wb').write(out)
print('onefile size', len(out), 'files', len(seen), 'server', srvcount, 'openssh', osshcount)
print('rex exe md5 in payload', hashlib.md5(open(base + '/rex.exe', 'rb').read()).hexdigest())
