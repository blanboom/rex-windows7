"""Patch rex.exe shell integration for Windows 7 PowerShell 2.0.

Three strictly length-preserving in-place binary edits:

1. [Text.UTF8Encoding]::new($false) uses PowerShell 5+ ::new syntax, which does
   not parse on Win7's PowerShell 2.0. Replaced with the static
   [Text.Encoding]::UTF8 property (valid since .NET 2.0), padded with spaces.

2. $PSDefaultParameterValues.Contains(...) does not exist in PS2.0 (the
   hashtable method is ContainsKey). Replaced, recovering the 3 extra bytes
   by dropping two spaces around '=' and one before '{'.

3. The prompt hook emits OSC 9;9 (cwd report) on every prompt. The Win7 PTY
   path (winpty) cannot deliver OSC sequences, so they render as garbage
   "leftarrow]9;9;..." in every pane. The sequence can never work on Win7,
   so the 'FileSystem' provider-name check is neutralized one byte at a time
   ('xileSystem' never matches), disabling emission with no length change.
"""

O1 = b"[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)"
N1 = b"[Console]::OutputEncoding = [Text.Encoding]::UTF8" + b" " * (
    len(O1) - len(b"[Console]::OutputEncoding = [Text.Encoding]::UTF8"))

O2 = (b"PSDefaultParameterValues.Contains('Get-Content:Encoding')) { "
      b"$global:PSDefaultParameterValues['Get-Content:Encoding'] = 'UTF8' }")
N2 = (b"PSDefaultParameterValues.ContainsKey('Get-Content:Encoding')){ "
      b"$global:PSDefaultParameterValues['Get-Content:Encoding']='UTF8' }")

O3 = b"Provider.Name -eq 'FileSystem'"
N3 = b"Provider.Name -eq 'xileSystem'"


def patch_bytes(data):
    data = bytearray(data)
    total = 0
    for old, new in ((O1, N1), (O2, N2), (O3, N3)):
        assert len(old) == len(new), (old, len(old), len(new))
        count = data.count(old)
        if count == 0:
            if data.count(new):
                print(f"  already patched: {old[:40]}")
                continue
            raise ValueError(f"pattern not found: {old[:60]}")
        data = data.replace(old, new)
        total += count
        print(f"  patched x{count}: {old[:40]}")
    return bytes(data), total


def patch(path):
    with open(path, "rb") as f:
        data = f.read()
    data, total = patch_bytes(data)
    with open(path, "wb") as f:
        f.write(data)
    return total


if __name__ == "__main__":
    import sys
    patch(sys.argv[1])
