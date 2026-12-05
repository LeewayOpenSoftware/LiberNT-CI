#!/bin/sh
# PROJECT:     LiberNT NTFS library tests
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Every attribute list entry written by the library carries the
#              name offset Windows expects, unnamed entries included
# COPYRIGHT:   Copyright 2026 Leeway Open Software

set -eu

driver=$1
python=$2

workdir=$(mktemp -d "${TMPDIR:-/tmp}/ntfslib-alname.XXXXXX")
trap 'rm -rf "$workdir"' EXIT HUP INT TERM
image="$workdir/alname.ntfs"
list="$workdir/list.txt"
payload="$workdir/payload.bin"
tool="$workdir/alname.py"

truncate -s 512M "$image"
"$driver" --format "$image" 1048576 2048 8 ALNAME 512 >/dev/null
head -c 8192 /dev/zero | tr '\0' 'x' >"$payload"

{
    echo "/Orosi=$workdir"
    echo "/Orosi/system32=$workdir"
    echo "/Orosi/inf=$workdir"
    i=0
    while [ "$i" -lt 1500 ]; do
        echo "/Orosi/system32/component_with_a_long_name_$i.dll=$payload"
        echo "/Orosi/inf/setup_information_file_$i.inf=$payload"
        i=$((i + 1))
    done
} >"$list"
"$driver" --addfiles "$image" "$list"

cat >"$tool" <<'EOF'
import struct
import sys

f = open(sys.argv[1], 'rb')
boot = f.read(512)
sector = struct.unpack_from('<H', boot, 0x0B)[0]
cluster = sector * boot[0x0D]
mft_lcn = struct.unpack_from('<Q', boot, 0x30)[0]
raw = struct.unpack_from('<b', boot, 0x40)[0]
size = 1 << -raw if raw < 0 else raw * cluster


def read(offset, length):
    f.seek(offset)
    return f.read(length)


def unfix(r):
    usa_ofs, usa_cnt = struct.unpack_from('<HH', r, 4)
    for i in range(1, usa_cnt):
        r[i * 512 - 2:i * 512] = r[usa_ofs + 2 * i:usa_ofs + 2 * i + 2]
    return r


def runs(attr):
    pos = struct.unpack_from('<H', attr, 0x20)[0]
    lcn = 0
    out = []
    while attr[pos]:
        ls, os_ = attr[pos] & 15, attr[pos] >> 4
        length = int.from_bytes(attr[pos + 1:pos + 1 + ls], 'little')
        lcn += int.from_bytes(attr[pos + 1 + ls:pos + 1 + ls + os_], 'little', signed=True)
        out.append((lcn, length))
        pos += 1 + ls + os_
    return out


def attributes(r):
    pos = struct.unpack_from('<H', r, 0x14)[0]
    while True:
        kind, length = struct.unpack_from('<II', r, pos)
        if kind == 0xFFFFFFFF:
            return
        yield kind, r[pos:pos + length]
        pos += length


def value(attr):
    if attr[8] == 0:
        length, offset = struct.unpack_from('<IH', attr, 0x10)
        return attr[offset:offset + length]
    real = struct.unpack_from('<Q', attr, 0x30)[0]
    data = b''.join(read(lcn * cluster, n * cluster) for lcn, n in runs(attr))
    return data[:real]


record0 = unfix(bytearray(read(mft_lcn * cluster, size)))
mft = value(next(a for k, a in attributes(record0) if k == 0x80))
lists = 0
bad = []
for number in range(len(mft) // size):
    r = bytearray(mft[number * size:(number + 1) * size])
    if r[:4] != b'FILE' or not struct.unpack_from('<H', r, 0x16)[0] & 1:
        continue
    r = unfix(r)
    for kind, attr in attributes(r):
        if kind != 0x20:
            continue
        lists += 1
        data = value(attr)
        pos = 0
        while pos + 0x1A <= len(data):
            entry_type, entry_length, name_length, name_offset = struct.unpack_from('<IHBB', data, pos)
            if entry_length == 0:
                bad.append((number, pos, 'zero length'))
                break
            if name_offset != 0x1A:
                bad.append((number, pos, 'type 0x%x name offset 0x%x' % (entry_type, name_offset)))
            pos += entry_length
if lists == 0:
    print('no attribute list was produced; the test is not exercising the writer')
    sys.exit(1)
for number, pos, what in bad:
    print('record 0x%x entry at %d: %s' % (number, pos, what))
print('attribute lists: %d, bad entries: %d' % (lists, len(bad)))
sys.exit(1 if bad else 0)
EOF

"$python" "$tool" "$image"
"$driver" --check "$image"
