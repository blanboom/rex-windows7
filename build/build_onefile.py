import struct, os, hashlib, sys

base = 'RexWin7'
files = []

def add(src, arcname):
    files.append((src, arcname.replace('/', '\\')))

# --- root layout: thin proxy as rex.exe + real patched binary as rex-core.exe + shims ---
add('rexwin7proxy/rexproxy.exe', 'rex.exe')
add(base + '/rex.exe', 'rex-core.exe')
for f in ['k32w7.dll','ntw7.dll','u32w7.dll','uiaw7.dll','k32w7xxx.dll','w7bcryptprimitiv.dll']:
    p = base + '/server/' + f
    if not os.path.exists(p):
        p = base + '/' + f
    if os.path.exists(p):
        add(p, f)
    else:
        print('MISSING root shim', f)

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
    nb = arc.encode('utf-8')
    blob += struct.pack('<I', len(nb)) + nb + struct.pack('<Q', len(data)) + data

launcher = sys.argv[1] if len(sys.argv) > 1 else 'win7compat/rexonefile_r24.exe'
outname = sys.argv[2] if len(sys.argv) > 2 else 'Rex-Win7-onefile-r24.exe'
ldata = open(launcher, 'rb').read()
out = ldata + bytes(blob) + struct.pack('<I', len(blob)) + b'RW7O' + b'NE1x'
open(outname, 'wb').write(out)
print('onefile size', len(out), 'files', len(seen), 'server', srvcount, 'openssh', osshcount)
print('rex exe md5 in payload', hashlib.md5(open(base + '/rex.exe', 'rb').read()).hexdigest())
