#!/bin/sh
# PROJECT:     LiberNT NTFS library tests
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     A fresh format marks records 0 to 15 in use and leaves 16 to 23
#              free, in the records and in the $MFT bitmap, as Windows does
# COPYRIGHT:   Copyright 2026 Leeway Open Software

set -eu

driver=$1
python=$2

workdir=$(mktemp -d "${TMPDIR:-/tmp}/ntfslib-reserved.XXXXXX")
trap 'rm -rf "$workdir"' EXIT HUP INT TERM
tool="$workdir/reserved.py"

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


def attributes(r):
    pos = struct.unpack_from('<H', r, 0x14)[0]
    while True:
        kind, length = struct.unpack_from('<II', r, pos)
        if kind == 0xFFFFFFFF:
            return
        yield kind, r[pos:pos + length]
        pos += length


def first_run(attr):
    pos = struct.unpack_from('<H', attr, 0x20)[0]
    header = attr[pos]
    ls, os_ = header & 15, header >> 4
    return int.from_bytes(attr[pos + 1 + ls:pos + 1 + ls + os_], 'little', signed=True)


record0 = unfix(bytearray(read(mft_lcn * cluster, size)))
bitmap_attr = next(a for k, a in attributes(record0) if k == 0xB0)
if bitmap_attr[8]:
    bitmap = read(first_run(bitmap_attr) * cluster, 4)
else:
    length, offset = struct.unpack_from('<IH', bitmap_attr, 0x10)
    bitmap = bytes(bitmap_attr[offset:offset + length])

bad = []
for number in range(24):
    r = bytearray(read(mft_lcn * cluster + number * size, size))
    in_use = r[:4] == b'FILE' and bool(struct.unpack_from('<H', r, 0x16)[0] & 1)
    bit = bool(bitmap[number // 8] >> (number % 8) & 1)
    expected = number < 16
    if in_use != expected or bit != expected:
        bad.append('record %d: in use %s, bitmap %s, expected %s' % (number, in_use, bit, expected))
for line in bad:
    print(line)
print('records 0-23 checked, mismatches: %d' % len(bad))
sys.exit(1 if bad else 0)
EOF

for sector in 512 4096; do
    image="$workdir/reserved-$sector.ntfs"
    truncate -s 256M "$image"
    "$driver" --format "$image" $((268435456 / sector)) 2048 $((4096 / sector)) RESERVED "$sector" >/dev/null
    "$python" "$tool" "$image"
    "$driver" --check "$image"
done
