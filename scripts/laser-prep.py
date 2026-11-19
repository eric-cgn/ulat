#!/usr/bin/env python3
"""Make ulat-lwd's procset file from Apple's Laser Prep (LaserWriter driver 5.x).

The LaserWriter 5.2 driver (System 6.0.3) sends documents that need Laser Prep,
"(AppleDict md)" 68 0, to be on the printer already. ulat-lwd keeps procsets in its
state folder's procsets/. Laser Prep is Apple's, so it isn't in this repository: this
script reads it from your copy of the Laser Prep file and writes the PostScript the
driver would send, ready to go in procsets/.

    scripts/laser-prep.py "Laser Prep" -o AppleDict-md-68-0.ps

The file can be the Laser Prep file on a Mac (its resource fork is read), a
MacBinary or AppleDouble file, or a resource fork on its own.

Laser Prep keeps its PostScript in 'POST' resources, in the order its 'PREC' 200
lists them. Each entry of PREC 200 is a POST resource ID and its kind: 1 for text, a
count and then that many Pascal strings, which the driver sends a line each; 0 for
binary (eexec), sent as it is. PREC 202 is the version.
"""

import argparse
import os
import struct
import sys


def resources(fork):
    """{(type, id): data} from a resource fork."""
    data_off, map_off, _, map_len = struct.unpack(">IIII", fork[:16])
    m = fork[map_off:map_off + map_len]
    types_off, _ = struct.unpack(">HH", m[24:28])
    n_types = struct.unpack(">H", m[types_off:types_off + 2])[0] + 1
    out = {}
    for i in range(n_types):
        t, count, refs = struct.unpack(">4sHH", m[types_off + 2 + 8 * i:types_off + 10 + 8 * i])
        for j in range(count + 1):
            r = m[types_off + refs + 12 * j:types_off + refs + 12 * j + 12]
            rid, _, attr_off = struct.unpack(">hHI", r[:8])
            off = data_off + (attr_off & 0xFFFFFF)
            length = struct.unpack(">I", fork[off:off + 4])[0]
            out[(t, rid)] = fork[off + 4:off + 4 + length]
    return out


def resource_fork(path):
    """The resource fork of a Mac file, a MacBinary or AppleDouble file, or a bare fork."""
    named = os.path.join(path, "..namedfork", "rsrc")
    if os.path.exists(named) and os.path.getsize(named) > 0:
        with open(named, "rb") as f:
            return f.read()
    with open(path, "rb") as f:
        b = f.read()
    if b[:4] == b"\x00\x05\x16\x07":  # AppleDouble
        for i in range(struct.unpack(">H", b[24:26])[0]):
            eid, off, length = struct.unpack(">III", b[26 + 12 * i:38 + 12 * i])
            if eid == 2:
                return b[off:off + length]
        sys.exit(f"{path}: an AppleDouble file without a resource fork")
    if len(b) > 128 and b[0] == 0 and b[74] == 0 and 0 < b[1] < 64:  # MacBinary
        data_len, rsrc_len = struct.unpack(">II", b[83:91])
        start = 128 + (data_len + 127) // 128 * 128
        if start + rsrc_len <= len(b):
            return b[start:start + rsrc_len]
    return b


def postscript(res):
    order = res.get((b"PREC", 200))
    if order is None:
        sys.exit("no PREC 200: is this Laser Prep from a LaserWriter 5 driver?")
    out = bytearray()
    for i in range(0, len(order) - 3, 4):
        rid, kind = struct.unpack(">hH", order[i:i + 4])
        post = res.get((b"POST", rid))
        if post is None:
            break  # the list ends with an entry that isn't a POST resource
        if kind == 0:
            out += post
            continue
        count, at = struct.unpack(">H", post[:2])[0], 2
        for _ in range(count):
            s = post[at + 1:at + 1 + post[at]]
            at += 1 + post[at]
            out += s if s.endswith(b"\r") else s + b"\r"
    return bytes(out)


def main():
    a = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    a.add_argument("laser_prep", help="the Laser Prep file")
    a.add_argument("-o", "--output", help="where to write the PostScript (default: standard output)")
    args = a.parse_args()
    res = resources(resource_fork(args.laser_prep))
    ps = postscript(res)
    name = next((l[len(b"%%BeginProcSet:"):].strip() for l in ps.split(b"\r") if l.startswith(b"%%BeginProcSet:")), None)
    if name is None:
        sys.exit("no %%BeginProcSet in what was read: not Laser Prep?")
    version = res.get((b"PREC", 202))
    print(f"{name.decode('mac_roman')}, {len(ps)} bytes"
          + (f" (Laser Prep version {struct.unpack('>H', version)[0]})" if version else ""), file=sys.stderr)
    if args.output:
        with open(args.output, "wb") as f:
            f.write(ps)
    else:
        sys.stdout.buffer.write(ps)


if __name__ == "__main__":
    main()
