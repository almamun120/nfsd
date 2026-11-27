#!/usr/bin/env python3
"""Smoke test: speaks raw ONC RPC to nfsd_cli over TCP and UDP and checks results.
Usage: smoke.py /path/to/nfsd_cli
"""
import os, socket, struct, subprocess, sys, tempfile, time, hashlib

NFS_PORT, PM_PORT = 20490, 11110


def u32(v): return struct.pack(">I", v)
def u64(v): return struct.pack(">Q", v)
def opaque(b):
    return u32(len(b)) + b + b"\0" * (-len(b) % 4)


class Rd:
    def __init__(s, b): s.b, s.p = b, 0
    def u32(s):
        v = struct.unpack_from(">I", s.b, s.p)[0]; s.p += 4; return v
    def u64(s):
        v = struct.unpack_from(">Q", s.b, s.p)[0]; s.p += 8; return v
    def opaque(s):
        n = s.u32(); v = s.b[s.p:s.p + n]; s.p += (n + 3) & ~3; return v


class Rpc:
    def __init__(s, port, tcp=True):
        s.tcp, s.xid = tcp, 1
        s.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
        s.sock.settimeout(5)
        if tcp: s.sock.connect(("127.0.0.1", port))
        else: s.addr = ("127.0.0.1", port)

    def call(s, prog, vers, proc, args=b""):
        s.xid += 1
        msg = u32(s.xid) + u32(0) + u32(2) + u32(prog) + u32(vers) + u32(proc) + u32(0) + u32(0) + u32(0) + u32(0) + args
        if s.tcp:
            s.sock.sendall(u32(0x80000000 | len(msg)) + msg)
            hdr = s.recvn(4); n = struct.unpack(">I", hdr)[0] & 0x7fffffff
            data = s.recvn(n)
        else:
            s.sock.sendto(msg, s.addr); data, _ = s.sock.recvfrom(70000)
        r = Rd(data)
        assert r.u32() == s.xid, "xid mismatch"
        assert r.u32() == 1; assert r.u32() == 0  # reply, accepted
        r.u32(); r.opaque() if False else None
        r.p -= 4; r.u32(); r.u32()  # verf flavor, len
        stat = r.u32()
        return stat, r

    def recvn(s, n):
        b = b""
        while len(b) < n:
            c = s.sock.recv(n - len(b))
            assert c, "closed"
            b += c
        return b


def fattr(r):
    t = r.u32(); mode = r.u32(); r.u32(); r.u32(); r.u32()
    size = r.u64(); r.u64(); r.u32(); r.u32(); r.u64(); fid = r.u64()
    for _ in range(6): r.u32()
    return dict(type=t, mode=mode, size=size, id=fid)


def post_op(r):
    return fattr(r) if r.u32() else None


def fh_of(r): return r.opaque()


def run(proto_tcp, mfh_cache=None):
    name = "TCP" if proto_tcp else "UDP"
    pm = Rpc(PM_PORT, proto_tcp)
    st, r = pm.call(100000, 2, 3, u32(100003) + u32(3) + u32(6) + u32(0))
    assert st == 0 and r.u32() == NFS_PORT, "portmap GETPORT nfs"
    st, r = pm.call(100000, 2, 3, u32(100005) + u32(3) + u32(6) + u32(0))
    assert st == 0 and r.u32() == NFS_PORT, "portmap GETPORT mount"
    st, r = pm.call(100000, 2, 3, u32(100005) + u32(1) + u32(6) + u32(0))
    assert st == 0 and r.u32() == 0, "unsupported version -> 0"

    c = Rpc(NFS_PORT, proto_tcp)
    st, r = c.call(100005, 3, 1, opaque(b"/nope")); assert st == 0 and r.u32() == 2, "MNT unknown -> NOENT"
    st, r = c.call(100005, 3, 1, opaque(b"/test")); assert st == 0 and r.u32() == 0, "MNT ok"
    root = r.opaque(); assert len(root) == 16
    st, r = c.call(100005, 1, 1, opaque(b"/test")); assert st == 2, "mount v1 -> PROG_MISMATCH"
    st, r = c.call(100005, 3, 5); assert st == 0
    assert r.u32() == 1 and r.opaque() == b"/test"

    st, r = c.call(100003, 3, 1, opaque(root)); assert st == 0 and r.u32() == 0
    a = fattr(r); assert a["type"] == 2

    def lookup(dfh, name):
        st, r = c.call(100003, 3, 3, opaque(dfh) + opaque(name.encode()))
        assert st == 0
        s = r.u32()
        if s != 0: return s, None, None
        return 0, fh_of(r), post_op(r)

    s, fh, at = lookup(root, "big.bin"); assert s == 0 and at["size"] == 3_000_000 and at["type"] == 1
    s, _, _ = lookup(root, "missing"); assert s == 2, "NOENT"
    if HAVE_LINK:
        def readlink(fh):
            st, r = c.call(100003, 3, 5, opaque(fh)); assert st == 0
            s = r.u32()
            if s: return s, None
            post_op(r); return 0, r.opaque()
        tgt = os.path.join(os.path.dirname(DATA), "outside").encode()
        if os.name == "nt":
            tgt = tgt.replace(b"\\", b"/")  # the server reports link text with '/' separators
        s, lk, at = lookup(root, "link"); assert s == 0 and at["type"] == 5 and at["size"] == len(tgt), "symlink visible"
        assert readlink(lk) == (0, tgt), "READLINK real symlink"
        s, ev, at = lookup(root, "evil"); assert s == 0 and at["type"] == 5
        st, r = c.call(100003, 3, 6, opaque(ev) + u64(0) + u32(4096)); assert st == 0 and r.u32() == 22, "READ on symlink -> INVAL, never follows"
        s, dl, at = lookup(root, "dirlink"); assert s == 0 and at["type"] == 5
        s, _, _ = lookup(dl, "deep.txt"); assert s == 20, "LOOKUP through symlink -> NOTDIR (server never follows)"
        assert readlink(fh)[0] == 22, "READLINK on a regular file -> INVAL"
    s, _, _ = lookup(root, "a/b"); assert s == 2, "slash rejected"
    s, sub, _ = lookup(root, "sub"); assert s == 0
    s, deep, dat = lookup(sub, "deep.txt"); assert s == 0 and dat["size"] == 5
    s, back, _ = lookup(sub, ".."); assert s == 0 and back == root, ".. returns root"
    s, rr, _ = lookup(root, ".."); assert s == 0 and rr == root, ".. at root stays"

    # READ whole file in chunks and compare hash
    want = open(os.path.join(DATA, "big.bin"), "rb").read()
    got, off = b"", 0
    while True:
        st, r = c.call(100003, 3, 6, opaque(fh) + u64(off) + u32(1 << 20))
        assert st == 0 and r.u32() == 0
        post_op_attr = r.u32(); fattr(r)
        n = r.u32(); eof = r.u32(); d = r.opaque()
        assert len(d) == n
        got += d; off += n
        if eof: break
        assert n > 0
    assert hashlib.sha256(got).digest() == hashlib.sha256(want).digest(), "READ content"
    st, r = c.call(100003, 3, 6, opaque(deep) + u64(1) + u32(100)); r.u32(); r.u32(); fattr(r)
    assert r.u32() == 4 and r.u32() == 1 and r.opaque() == b"ello", "partial read + eof"

    # READDIR / READDIRPLUS
    for proc in (16, 17):
        names, cookie = [], 0
        while True:
            args = opaque(root)[0:0] + u32(16) + u32(FH_MAGIC := 0) if False else opaque(root) + u64(cookie) + u64(0) + u32(512) + (u32(2048) if proc == 17 else b"")
            st, r = c.call(100003, 3, proc, args)
            assert st == 0 and r.u32() == 0, "readdir status"
            post_op(r); r.u64()
            last = cookie
            while r.u32():
                r.u64(); nm = r.opaque().decode(); cookie = r.u64(); names.append(nm)
                if proc == 17:
                    if r.u32(): fattr(r)
                    if r.u32(): r.opaque()
            eof = r.u32()
            if eof: break
            assert cookie != last, "no progress"
        assert names[:2] == [".", ".."], names
        expect = ["big.bin", "small.txt", "sub"] + (["dirlink", "evil", "link"] if HAVE_LINK else [])
        assert names[2:] == sorted(expect), names

    # misc procs
    st, r = c.call(100003, 3, 19, opaque(root)); assert st == 0 and r.u32() == 0
    st, r = c.call(100003, 3, 4, opaque(root) + u32(0x3f)); assert st == 0 and r.u32() == 0
    sattr_none = u32(0) * 4 + u32(0) + u32(0)  # mode uid gid size atime mtime: all "don't set"
    st, r = c.call(100003, 3, 8, opaque(root) + opaque(b"x") + u32(0) + sattr_none); assert st == 0 and r.u32() == 30, "CREATE -> ROFS"
    st, r = c.call(100003, 3, 7, opaque(fh) + u64(0) + u32(1) + u32(2) + opaque(b"x")); assert st == 0 and r.u32() == 30, "WRITE -> ROFS"
    st, r = c.call(100003, 3, 12, opaque(root) + opaque(b"small.txt")); assert st == 0 and r.u32() == 30, "REMOVE -> ROFS"
    st, r = c.call(100003, 3, 9, opaque(root) + opaque(b"d") + sattr_none); assert st == 0 and r.u32() == 30, "MKDIR -> ROFS"
    st, r = c.call(100003, 3, 1, opaque(b"\0" * 16)); assert st == 0 and r.u32() == 10001, "bad handle"
    st, r = c.call(100003, 3, 99); assert st == 3, "PROC_UNAVAIL"
    st, r = c.call(100003, 4, 0); assert st == 2, "NFS v4 -> mismatch"
    st, r = c.call(300000, 1, 0); assert st == 1, "PROG_UNAVAIL"
    print(f"[{name}] OK")


def run_rw(proto_tcp):
    name = "TCP" if proto_tcp else "UDP"
    import shutil
    for e in os.listdir(DATA2):  # fresh folder for every run
        full = os.path.join(DATA2, e)
        shutil.rmtree(full) if os.path.isdir(full) and not os.path.islink(full) else os.remove(full)
    c = Rpc(NFS_PORT, proto_tcp)
    st, r = c.call(100005, 3, 1, opaque(b"/rw")); assert st == 0 and r.u32() == 0
    root = r.opaque()
    NONE = u32(0) * 4 + u32(0) + u32(0)

    def status(proc, args):
        st, r = c.call(100003, 3, proc, args); assert st == 0, f"rpc stat {st}"
        return r.u32(), r

    def create(dfh, nm, how=0, verf=0):
        tail = u64(verf) if how == 2 else NONE
        s, r = status(8, opaque(dfh) + opaque(nm.encode()) + u32(how) + tail)
        if s: return s, None
        assert r.u32() == 1; fh = r.opaque(); post_op(r)
        return 0, fh

    def lookup(dfh, nm):
        s, r = status(3, opaque(dfh) + opaque(nm.encode()))
        return (s, r.opaque()) if s == 0 else (s, None)

    def read_all(fh):
        data = b""
        while True:
            s, r = status(6, opaque(fh) + u64(len(data)) + u32(1 << 20)); assert s == 0
            post_op(r); n = r.u32(); eof = r.u32(); data += r.opaque()
            if eof or n == 0: return data

    def write(fh, off, data, stable=0):
        s, r = status(7, opaque(fh) + u64(off) + u32(len(data)) + u32(stable) + opaque(data))
        if s: return s, 0
        r.u32(); post_op(r) if False else None
        return 0, None

    # attributes advertise writability
    s, r = status(1, opaque(root)); assert s == 0 and fattr(r)["mode"] == 0o777
    s, r = status(4, opaque(root) + u32(0x3f)); assert s == 0; post_op(r); assert r.u32() == 0x3f, "ACCESS rw"

    # CREATE + WRITE + READ back
    s, fh = create(root, "new.txt"); assert s == 0
    payload = os.urandom(300_000)
    for off in range(0, len(payload), 30_000):
        s, r = status(7, opaque(fh) + u64(off) + u32(30_000) + u32(0) + opaque(payload[off:off + 30_000]))
        assert s == 0, f"WRITE status {s}"
        r.u32(); fattr(r) if r.u32() else None  # wcc: pre-op (none) then post-op
    s, r = status(7, opaque(fh) + u64(300_000) + u32(4) + u32(2) + opaque(b"TAIL"))  # FILE_SYNC
    assert s == 0
    r.u32(); fattr(r) if r.u32() else None; assert r.u32() == 4 and r.u32() == 2, "count/committed"
    assert read_all(fh) == payload + b"TAIL"
    assert open(os.path.join(DATA2, "new.txt"), "rb").read() == payload + b"TAIL", "on-disk content"
    s, r = status(21, opaque(fh) + u64(0) + u32(0)); assert s == 0, "COMMIT"

    # guarded / exclusive create
    assert create(root, "new.txt", how=1)[0] == 17, "GUARDED on existing -> EXIST"
    assert create(root, "ex.bin", how=2, verf=77)[0] == 0
    assert create(root, "ex.bin", how=2, verf=77)[0] == 0, "EXCLUSIVE retry with same verf"
    assert create(root, "ex.bin", how=2, verf=78)[0] == 17, "EXCLUSIVE other verf"
    assert create(root, "bad/name")[0] == 22, "slash in name -> INVAL"
    assert create(root, "..")[0] == 22

    # SETATTR: truncate + mtime
    sa = u32(0) * 3 + u32(1) + u64(10) + u32(0) + u32(2) + u32(1_000_000_000) + u32(0)
    s, r = status(2, opaque(fh) + sa + u32(0)); assert s == 0, "SETATTR"
    assert os.path.getsize(os.path.join(DATA2, "new.txt")) == 10
    assert abs(os.path.getmtime(os.path.join(DATA2, "new.txt")) - 1_000_000_000) < 2, "mtime set"
    assert read_all(fh) == payload[:10]

    # MKDIR, nested create, RENAME keeps handle valid, REMOVE / RMDIR
    s, r = status(9, opaque(root) + opaque(b"dir") + NONE); assert s == 0
    assert r.u32() == 1; dfh = r.opaque()
    s, r = status(9, opaque(root) + opaque(b"dir") + NONE); assert s == 17, "MKDIR existing"
    s, f2 = create(dfh, "inner.txt"); assert s == 0
    write(f2, 0, b"inner")
    s, r = status(13, opaque(root) + opaque(b"dir")); assert s == 66, "RMDIR non-empty"
    s, r = status(12, opaque(root) + opaque(b"dir")); assert s == 21, "REMOVE on dir -> ISDIR"
    s, r = status(14, opaque(dfh) + opaque(b"inner.txt") + opaque(root) + opaque(b"moved.txt")); assert s == 0, f"RENAME {s}"
    assert os.path.exists(os.path.join(DATA2, "moved.txt")) and not os.path.exists(os.path.join(DATA2, "dir", "inner.txt"))
    assert read_all(f2) == b"inner", "handle follows renamed file"
    s, mv = lookup(root, "moved.txt"); assert s == 0 and mv == f2, "same handle after rename"
    assert lookup(dfh, "inner.txt")[0] == 2
    # rename replaces an existing file
    s, r = status(14, opaque(root) + opaque(b"moved.txt") + opaque(root) + opaque(b"new.txt")); assert s == 0
    assert open(os.path.join(DATA2, "new.txt"), "rb").read() == b"inner"
    s, r = status(14, opaque(root) + opaque(b"dir") + opaque(dfh) + opaque(b"x")); assert s == 22, "rename dir into itself"
    s, r = status(13, opaque(root) + opaque(b"dir")); assert s == 0, "RMDIR empty"
    assert not os.path.exists(os.path.join(DATA2, "dir"))
    s, r = status(12, opaque(root) + opaque(b"new.txt")); assert s == 0, "REMOVE"
    s, r = status(1, opaque(f2)); assert s == 70, "handle of removed file is STALE"
    assert lookup(root, "new.txt")[0] == 2
    # unsupported
    s, r = status(11, opaque(root) + opaque(b"n")); assert s == 10004, "MKNOD unsupported"
    s, r = status(15, opaque(root) + opaque(root) + opaque(b"h")); assert s == 10004, "LINK unsupported"

    # ---- symlinks ----
    def symlink(dfh, nm, tgt):
        s, r = status(10, opaque(dfh) + opaque(nm.encode()) + NONE + opaque(tgt))
        if s: return s, None, None
        assert r.u32() == 1; f = r.opaque(); at = post_op(r); return 0, f, at

    def readlink(f):
        s, r = status(5, opaque(f))
        if s: return s, None
        post_op(r); return 0, r.opaque()

    def types(dfh):
        s, r = status(17, opaque(dfh) + u64(0) + u64(0) + u32(8192) + u32(65536)); assert s == 0
        post_op(r); r.u64(); out = {}
        while r.u32():
            r.u64(); nm = r.opaque().decode(); r.u64()
            at = fattr(r) if r.u32() else None
            if r.u32(): r.opaque()
            out[nm] = at["type"] if at else None
        return out

    made = {}
    for nm, tgt in [("l1", b"../lib/libfoo.so.1"), ("l2", b"/etc/passwd"), ("l3", "টার্গেট/ফাইল".encode()), ("l4", b"x" * 4000)]:
        s, f, at = symlink(root, nm, tgt)
        assert s == 0 and at["type"] == 5 and at["size"] == len(tgt), (nm, s, at)
        assert readlink(f) == (0, tgt), nm
        s, lf = lookup(root, nm); assert s == 0 and lf == f
        made[nm] = (f, tgt)
        raw = open(os.path.join(DATA2, nm), "rb").read()
        assert raw == b"!<nfsd-symlink>\n" + tgt, "marker file on disk"
    assert symlink(root, "l1", b"y")[0] == 17, "SYMLINK existing -> EXIST"
    assert symlink(root, "e", b"")[0] == 22, "empty target -> INVAL"
    assert symlink(root, "bad/x", b"y")[0] == 22, "slash in name"
    assert symlink(root, "toolong", b"x" * 5000)[0] == 63, "target too long"
    assert not os.path.exists(os.path.join(DATA2, "toolong"))
    t = types(root)
    assert all(t.get(k) == 5 for k in made), t
    l1, tg1 = made["l1"]
    s, r = status(1, opaque(l1)); assert s == 0 and fattr(r)["type"] == 5
    s, r = status(6, opaque(l1) + u64(0) + u32(100)); assert s == 22, "READ on symlink -> INVAL"
    s, r = status(7, opaque(l1) + u64(0) + u32(1) + u32(0) + opaque(b"x")); assert s == 22, "WRITE on symlink -> INVAL"
    s, r = status(2, opaque(l1) + u32(0) * 3 + u32(1) + u64(0) + u32(0) + u32(0) + u32(0)); assert s == 0, "SETATTR on symlink ignored"
    assert readlink(l1) == (0, tg1), "link unchanged"
    assert lookup(l1, "x")[0] == 20, "LOOKUP through symlink -> NOTDIR"
    s, plain = create(root, "plain.txt"); assert s == 0
    assert readlink(plain)[0] == 22, "READLINK on regular file -> INVAL"
    l2, tg2 = made["l2"]
    s, r = status(14, opaque(root) + opaque(b"l2") + opaque(root) + opaque(b"l2b")); assert s == 0
    assert readlink(l2) == (0, tg2), "handle follows renamed symlink"
    s, r = status(13, opaque(root) + opaque(b"l2b")); assert s == 20, "RMDIR on symlink -> NOTDIR"
    s, r = status(12, opaque(root) + opaque(b"l2b")); assert s == 0, "REMOVE symlink"
    assert not os.path.exists(os.path.join(DATA2, "l2b"))
    assert readlink(l2)[0] == 70, "handle of removed symlink is STALE"
    if os.name != "nt":
        assert os.path.exists("/etc/passwd")  # untouched (Linux-only sanity check)
    print(f"[{name} rw] OK")


DATA = None
DATA2 = None
FH_MAGIC = 0
HAVE_LINK = False

if __name__ == "__main__":
    exe = sys.argv[1]
    tmp = tempfile.mkdtemp()
    DATA = os.path.join(tmp, "data")
    DATA2 = os.path.join(tmp, "rwdata")
    os.makedirs(DATA2)
    os.makedirs(os.path.join(DATA, "sub"))
    open(os.path.join(DATA, "big.bin"), "wb").write(os.urandom(3_000_000))
    open(os.path.join(DATA, "small.txt"), "w").write("hi")
    open(os.path.join(DATA, "sub", "deep.txt"), "w").write("hello")
    try:
        os.symlink(os.path.join(tmp, "outside"), os.path.join(DATA, "link"))  # dangling, absolute
        os.symlink("/etc/passwd", os.path.join(DATA, "evil"))                  # points at a real file outside
        os.symlink("sub", os.path.join(DATA, "dirlink"))                       # points at a directory
        HAVE_LINK = True
    except (OSError, NotImplementedError):
        HAVE_LINK = False
    p = subprocess.Popen([exe, "--export", f"/test={DATA}", "--export", f"/rw={DATA2},rw,allowed=127.0.0.0/8", "--port", str(NFS_PORT), "--portmap-port", str(PM_PORT)])
    try:
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", NFS_PORT), timeout=0.2).close(); break
            except OSError: time.sleep(0.1)
        run(True)
        run(False)
        run_rw(True)
        run_rw(False)
        # restricted export must refuse other clients
        print("ALL OK")
    finally:
        p.terminate(); p.wait(5)
