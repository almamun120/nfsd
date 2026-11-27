// NFSv3 server core (read-only or read-write per export): portmapper v2, MOUNT v3, NFS v3 over TCP and UDP.
//
// Design notes
//  * Regular files, directories and symlinks are exposed. Junctions and other
//    reparse points are hidden. The server NEVER follows a symlink itself: it
//    only hands the link text to the client, which resolves it on its own
//    side, so a link cannot lead out of the exported folder.
//  * Symlinks created by clients are stored as small marker files
//    ("!<nfsd-symlink>\n" + target) so no special Windows privilege is needed.
//    Real symlinks already on disk are shown as symlinks as well.
//  * File handles are 16 bytes: magic | export index | 64-bit node id. Node ids
//    are allocated per server run and follow a file when it is renamed, so
//    handles become STALE after a server restart (clients simply remount).
//  * Exports are read-only unless marked read-write. There is no user mapping:
//    every client is treated as the account that runs the server, so only
//    enable writing together with a restrictive allowed-hosts list.
//  * Every NFS operation checks the client IPv4 address against the export's
//    allow-list.
#ifdef _WIN32
#define _CRT_SECURE_NO_WARNINGS
#endif
#include "nfs_server.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <cerrno>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <thread>
#include <unordered_map>

#include "net.h"
#include "xdr.h"

#ifdef _WIN32
#include <io.h>
#endif

namespace fs = std::filesystem;

namespace nfsd {
namespace {

constexpr uint32_t PROG_PORTMAP = 100000;
constexpr uint32_t PROG_NFS = 100003;
constexpr uint32_t PROG_MOUNT = 100005;
constexpr uint32_t FH_MAGIC = 0x574e4653; // "WNFS"
constexpr size_t kMaxRecord = 4u << 20;
constexpr size_t kMaxConnections = 256;

enum : uint32_t {
    NFS3_OK = 0, NFS3ERR_PERM = 1, NFS3ERR_NOENT = 2, NFS3ERR_IO = 5,
    NFS3ERR_ACCES = 13, NFS3ERR_EXIST = 17, NFS3ERR_XDEV = 18, NFS3ERR_NOTDIR = 20, NFS3ERR_ISDIR = 21,
    NFS3ERR_INVAL = 22, NFS3ERR_NOSPC = 28, NFS3ERR_ROFS = 30, NFS3ERR_NAMETOOLONG = 63,
    NFS3ERR_NOTEMPTY = 66, NFS3ERR_STALE = 70, NFS3ERR_BADHANDLE = 10001, NFS3ERR_TOOSMALL = 10005,
    NFS3ERR_NOTSUPP = 10004,
};

enum class Rc { Ok, Garbage, NoProc };

struct Acl { uint32_t net; uint32_t mask; };

struct Export {
    std::string alias;
    fs::path root;
    std::vector<Acl> acl; // empty = allow all
    bool readOnly = true;
};

struct Node {
    uint32_t exp = 0;
    std::string rel; // UTF-8, '/' separated, no leading slash
    uint64_t id = 0;
};

struct Attr {
    bool dir = false;
    bool link = false;
    bool rw = false;
    uint64_t size = 0;
    uint64_t id = 0;
    uint32_t fsid = 0;
    int64_t sec = 0;
    uint32_t nsec = 0;
};

struct DirEnt {
    std::string name;
    bool dir = false;
    bool link = false;
    uint64_t size = 0;
    int64_t sec = 0;
    uint32_t nsec = 0;
};

struct Ctx {
    uint32_t ip = 0;
    uint32_t maxRead = 0;
    uint32_t maxReply = 0;
};

std::string toUtf8(const fs::path& p) {
#if defined(__cpp_char8_t)
    auto s = p.u8string();
    return std::string(s.begin(), s.end());
#else
    return p.u8string();
#endif
}

fs::path fromUtf8(const std::string& s) {
#if defined(__cpp_char8_t)
    return fs::path(std::u8string(s.begin(), s.end()));
#else
    return fs::u8path(s);
#endif
}

std::string ipStr(uint32_t ip) {
    char b[32];
    std::snprintf(b, sizeof b, "%u.%u.%u.%u", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255);
    return b;
}

std::string netErr() {
#ifdef _WIN32
    int e = WSAGetLastError();
    std::string s = "WSA error " + std::to_string(e);
    if (e == WSAEADDRINUSE) s += " (port already in use)";
    else if (e == WSAEACCES) s += " (access denied / port reserved)";
    return s;
#else
    return std::strerror(errno);
#endif
}

void toUnix(fs::file_time_type t, int64_t& sec, uint32_t& nsec) {
    using namespace std::chrono;
    auto sys = system_clock::now() + (t - fs::file_time_type::clock::now());
    long long ns = duration_cast<nanoseconds>(sys.time_since_epoch()).count();
    if (ns < 0) ns = 0;
    sec = ns / 1000000000LL;
    nsec = uint32_t(ns % 1000000000LL);
}

#ifdef _WIN32
bool winReserved(std::string n) {
    size_t dot = n.find('.');
    if (dot != std::string::npos) n.resize(dot);
    while (!n.empty() && n.back() == ' ') n.pop_back();
    for (auto& c : n) c = char(::toupper(static_cast<unsigned char>(c)));
    if (n == "CON" || n == "PRN" || n == "AUX" || n == "NUL") return true;
    if (n.size() == 4 && (n.compare(0, 3, "COM") == 0 || n.compare(0, 3, "LPT") == 0) && n[3] >= '1' && n[3] <= '9') return true;
    return false;
}
#endif

bool validName(const std::string& n) {
    if (n.empty() || n.size() > 255) return false;
    for (unsigned char c : n) {
        if (c == '/' || c == 0) return false;
#ifdef _WIN32
        if (c == '\\' || c == ':' || c == '<' || c == '>' || c == '"' || c == '|' || c == '?' || c == '*' || c < 32) return false;
#endif
    }
#ifdef _WIN32
    if (n.back() == '.' || n.back() == ' ') return false;
    if (winReserved(n)) return false;
#endif
    return true;
}

bool parseAcl(const std::string& s, std::vector<Acl>& out, std::string& err) {
    out.clear();
    std::string tok;
    auto flush = [&]() -> bool {
        if (tok.empty()) return true;
        std::string t = tok;
        tok.clear();
        if (t == "*") { out.clear(); return true; }
        unsigned bits = 32;
        size_t slash = t.find('/');
        if (slash != std::string::npos) {
            try { bits = unsigned(std::stoul(t.substr(slash + 1))); } catch (...) { err = "bad prefix in '" + t + "'"; return false; }
            t.resize(slash);
            if (bits > 32) { err = "bad prefix in '" + tok + "'"; return false; }
        }
        in_addr a{};
        if (inet_pton(AF_INET, t.c_str(), &a) != 1) { err = "bad IPv4 address '" + t + "'"; return false; }
        uint32_t mask = bits == 0 ? 0 : (0xffffffffu << (32 - bits));
        out.push_back({ntohl(a.s_addr) & mask, mask});
        return true;
    };
    bool star = false;
    for (char c : s + ",") {
        if (c == ',' || c == ' ' || c == ';' || c == '\t') {
            if (tok == "*") star = true;
            if (!flush()) return false;
        } else tok.push_back(c);
    }
    if (star) out.clear();
    return true;
}

void putAttr(XdrOut& o, const Attr& a) {
    o.u32(a.dir ? 2 : a.link ? 5 : 1);
    o.u32((a.rw || a.link) ? 0777 : 0555);
    o.u32(a.dir ? 2 : 1);
    o.u32(0);
    o.u32(0);
    o.u64(a.size);
    o.u64((a.size + 4095) & ~uint64_t(4095));
    o.u32(0); o.u32(0); // rdev
    o.u64(a.fsid);
    o.u64(a.id);
    for (int i = 0; i < 3; ++i) { o.u32(uint32_t(a.sec)); o.u32(a.nsec); }
}

void putFh(XdrOut& o, const Node& n) {
    o.u32(16);
    o.u32(FH_MAGIC);
    o.u32(n.exp);
    o.u64(n.id);
}

void accepted(XdrOut& o, uint32_t xid, uint32_t stat) {
    o.u32(xid); o.u32(1); o.u32(0); // REPLY, MSG_ACCEPTED
    o.u32(0); o.u32(0);             // verifier AUTH_NONE, length 0
    o.u32(stat);
}

void resetOut(XdrOut& o) {
    o.bytes().clear();
    o.u32(0); // record-mark placeholder (used for TCP only)
}

fs::file_time_type fromUnix(int64_t sec, uint32_t nsec) {
    using namespace std::chrono;
    auto sys = system_clock::time_point(duration_cast<system_clock::duration>(seconds(sec) + nanoseconds(nsec)));
    auto delta = duration_cast<fs::file_time_type::duration>(sys - system_clock::now());
    return fs::file_time_type::clock::now() + delta;
}

FILE* openFile(const fs::path& p, const char* mode) {
#ifdef _WIN32
    std::wstring m(mode, mode + std::strlen(mode));
    return _wfopen(p.c_str(), m.c_str());
#else
    return std::fopen(p.c_str(), mode);
#endif
}

bool seek64(FILE* f, uint64_t off) {
#ifdef _WIN32
    return _fseeki64(f, static_cast<long long>(off), SEEK_SET) == 0;
#else
    return fseeko(f, static_cast<off_t>(off), SEEK_SET) == 0;
#endif
}

bool syncFile(FILE* f) {
    if (std::fflush(f) != 0) return false;
#ifdef _WIN32
    return _commit(_fileno(f)) == 0;
#else
    return fsync(fileno(f)) == 0;
#endif
}

uint32_t mapEc(const std::error_code& ec) {
    if (ec == std::errc::no_space_on_device) return NFS3ERR_NOSPC;
    if (ec == std::errc::permission_denied || ec == std::errc::operation_not_permitted) return NFS3ERR_ACCES;
    if (ec == std::errc::no_such_file_or_directory) return NFS3ERR_NOENT;
    if (ec == std::errc::file_exists) return NFS3ERR_EXIST;
    if (ec == std::errc::directory_not_empty) return NFS3ERR_NOTEMPTY;
    if (ec == std::errc::is_a_directory) return NFS3ERR_ISDIR;
    if (ec == std::errc::not_a_directory) return NFS3ERR_NOTDIR;
    if (ec == std::errc::read_only_file_system) return NFS3ERR_ROFS;
    if (ec == std::errc::invalid_argument) return NFS3ERR_INVAL;
    if (ec == std::errc::filename_too_long) return NFS3ERR_NAMETOOLONG;
    return NFS3ERR_IO;
}

uint32_t mapErrno(int e) {
    switch (e) {
    case ENOSPC: return NFS3ERR_NOSPC;
    case EACCES: case EPERM: return NFS3ERR_ACCES;
    case ENOENT: return NFS3ERR_NOENT;
    case EEXIST: return NFS3ERR_EXIST;
    case EISDIR: return NFS3ERR_ISDIR;
    default: return NFS3ERR_IO;
    }
}

constexpr char kLinkMagic[] = "!<nfsd-symlink>\n";
constexpr size_t kLinkMagicLen = sizeof(kLinkMagic) - 1;
constexpr size_t kMaxLinkTarget = 4096;

// True if the regular file `p` (of `size` bytes) is a symlink marker file.
bool readLinkMarker(const fs::path& p, uint64_t size, std::string* target) {
    if (size <= kLinkMagicLen || size > kLinkMagicLen + kMaxLinkTarget) return false;
    FILE* f = openFile(p, "rb");
    if (!f) return false;
    std::string buf(size_t(size), '\0');
    size_t got = std::fread(&buf[0], 1, buf.size(), f);
    std::fclose(f);
    if (got != buf.size() || buf.compare(0, kLinkMagicLen, kLinkMagic, kLinkMagicLen) != 0) return false;
    if (target) *target = buf.substr(kLinkMagicLen);
    return true;
}

// Text of a real filesystem symlink (not followed).
bool readRealLink(const fs::path& p, std::string& target) {
    std::error_code ec;
    fs::path t = fs::read_symlink(p, ec);
    if (ec) return false;
    target = toUtf8(t);
#ifdef _WIN32
    for (auto& c : target) if (c == '\\') c = '/';
#endif
    return !target.empty() && target.size() <= kMaxLinkTarget;
}

struct Sattr {
    bool hasSize = false;
    uint64_t size = 0;
    uint32_t mtime = 0; // 0 = keep, 1 = server time, 2 = client time
    int64_t msec = 0;
    uint32_t mnsec = 0;
};

Sattr readSattr(XdrIn& in) {
    Sattr s;
    if (in.boolean()) in.u32();            // mode  (ignored: Windows has no unix modes)
    if (in.boolean()) in.u32();            // uid   (ignored)
    if (in.boolean()) in.u32();            // gid   (ignored)
    if (in.boolean()) { s.hasSize = true; s.size = in.u64(); }
    if (in.u32() == 2) { in.u32(); in.u32(); } // atime (ignored)
    s.mtime = in.u32();
    if (s.mtime == 2) { s.msec = in.u32(); s.mnsec = in.u32(); }
    return s;
}

uint32_t applySattr(const fs::path& p, bool isDir, const Sattr& s) {
    std::error_code ec;
    if (s.hasSize) {
        if (isDir) return NFS3ERR_ISDIR;
        fs::resize_file(p, s.size, ec);
        if (ec) return mapEc(ec);
    }
    if (s.mtime == 1 || s.mtime == 2) {
        auto ft = s.mtime == 1 ? fs::file_time_type::clock::now() : fromUnix(s.msec, s.mnsec);
        fs::last_write_time(p, ft, ec); // best effort
    }
    return NFS3_OK;
}

} // namespace

// ---------------------------------------------------------------------------

struct NfsServer::Impl {
    struct Conn {
        sock_t s = kBadSock;
        bool closed = false;
        std::atomic<bool> done{false};
        std::thread t;
    };

    std::vector<Export> exps;
    Options opt;
    std::function<void(const std::string&)> logfn;
    std::mutex logMu;
    std::mutex nodeMu;
    std::unordered_map<uint64_t, Node> nodes;
    std::unordered_map<std::string, uint64_t> byPath;
    std::unordered_map<uint64_t, uint64_t> exVerf; // EXCLUSIVE create verifiers
    uint32_t bootSec = 0;
    uint32_t nextSeq = 1;
    uint64_t bootVerf = 0;
    std::atomic<bool> run{false};
    std::vector<std::thread> listeners;
    std::vector<sock_t> listenSocks;
    std::mutex connMu;
    std::vector<std::shared_ptr<Conn>> conns;
    bool netUp = false;

    void log(const std::string& s) {
        std::lock_guard<std::mutex> g(logMu);
        if (logfn) logfn(s);
    }

    // ----- node table ------------------------------------------------------
    static std::string pkey(uint32_t exp, const std::string& rel) { return std::to_string(exp) + ":" + rel; }

    Node makeNode(uint32_t exp, const std::string& rel) {
        std::lock_guard<std::mutex> g(nodeMu);
        std::string k = pkey(exp, rel);
        auto it = byPath.find(k);
        if (it != byPath.end()) {
            auto n = nodes.find(it->second);
            if (n != nodes.end()) return n->second;
        }
        Node n;
        n.exp = exp;
        n.rel = rel;
        n.id = (uint64_t(bootSec) << 32) | uint64_t(nextSeq++);
        nodes[n.id] = n;
        byPath[k] = n.id;
        return n;
    }

    // Forget a path and everything below it (after remove / rmdir / replace).
    void dropPath(uint32_t exp, const std::string& rel) {
        std::lock_guard<std::mutex> g(nodeMu);
        std::string k = pkey(exp, rel), pre = k + "/";
        for (auto it = byPath.begin(); it != byPath.end();) {
            if (it->first == k || it->first.compare(0, pre.size(), pre) == 0) {
                nodes.erase(it->second);
                exVerf.erase(it->second);
                it = byPath.erase(it);
            } else ++it;
        }
    }

    // Keep node ids (and so open file handles) valid across a rename.
    void renamePath(uint32_t exp, const std::string& from, const std::string& to) {
        std::lock_guard<std::mutex> g(nodeMu);
        std::string fk = pkey(exp, from), tk = pkey(exp, to), fpre = fk + "/", tpre = tk + "/";
        for (auto it = byPath.begin(); it != byPath.end();) { // replaced destination disappears
            if (it->first == tk || it->first.compare(0, tpre.size(), tpre) == 0) {
                nodes.erase(it->second);
                exVerf.erase(it->second);
                it = byPath.erase(it);
            } else ++it;
        }
        std::vector<std::pair<std::string, uint64_t>> moved;
        for (const auto& kv : byPath)
            if (kv.first == fk || kv.first.compare(0, fpre.size(), fpre) == 0) moved.push_back(kv);
        for (const auto& m : moved) {
            byPath.erase(m.first);
            std::string nk = tk + m.first.substr(fk.size());
            byPath[nk] = m.second;
            auto nit = nodes.find(m.second);
            if (nit != nodes.end()) nit->second.rel = nk.substr(nk.find(':') + 1);
        }
    }

    fs::path localPath(const Node& n) const {
        const Export& e = exps[n.exp];
        return n.rel.empty() ? e.root : e.root / fromUtf8(n.rel);
    }

    bool aclAllows(uint32_t exp, uint32_t ip) const {
        const auto& acl = exps[exp].acl;
        if (acl.empty()) return true;
        for (const auto& a : acl)
            if ((ip & a.mask) == a.net) return true;
        return false;
    }

    // Returns NFS status; sets in.ok() false on malformed XDR.
    uint32_t fhParse(XdrIn& in, uint32_t ip, Node& out) {
        auto v = in.opaque(64);
        if (!in.ok()) return NFS3ERR_BADHANDLE;
        if (v.size() != 16) return NFS3ERR_BADHANDLE;
        XdrIn r(v.data(), v.size());
        uint32_t magic = r.u32(), exp = r.u32();
        uint64_t id = r.u64();
        if (magic != FH_MAGIC || exp >= exps.size()) return NFS3ERR_BADHANDLE;
        {
            std::lock_guard<std::mutex> g(nodeMu);
            auto it = nodes.find(id);
            if (it == nodes.end() || it->second.exp != exp) return NFS3ERR_STALE;
            out = it->second;
        }
        if (!aclAllows(exp, ip)) return NFS3ERR_ACCES;
        return NFS3_OK;
    }

    // ----- filesystem helpers ---------------------------------------------
    bool attrOf(const Node& n, Attr& a) {
        std::error_code ec;
        fs::path p = localPath(n);
        auto st = fs::symlink_status(p, ec);
        if (ec) return false;
        a = Attr();
        a.id = n.id;
        a.fsid = n.exp + 1;
        a.rw = !exps[n.exp].readOnly;
        switch (st.type()) {
        case fs::file_type::directory:
            a.dir = true;
            break;
        case fs::file_type::symlink: {
            std::string t;
            if (!readRealLink(p, t)) return false;
            a.link = true;
            a.size = t.size();
            return true; // times stay 0: last_write_time() would follow the link
        }
        case fs::file_type::regular: {
            a.size = fs::file_size(p, ec);
            if (ec) return false;
            std::string t;
            if (readLinkMarker(p, a.size, &t)) { a.link = true; a.size = t.size(); }
            break;
        }
        default:
            return false;
        }
        auto t = fs::last_write_time(p, ec);
        if (!ec) toUnix(t, a.sec, a.nsec);
        return true;
    }

    void putPostOp(XdrOut& o, const Node& n) {
        Attr a;
        if (attrOf(n, a)) { o.u32(1); putAttr(o, a); }
        else o.u32(0);
    }

    uint32_t lookup(const Node& dir, const std::string& name, Node& out) {
        Attr da;
        if (!attrOf(dir, da)) return NFS3ERR_STALE;
        if (!da.dir) return NFS3ERR_NOTDIR;
        if (name == ".") { out = dir; return NFS3_OK; }
        if (name == "..") {
            size_t pos = dir.rel.rfind('/');
            std::string prel = pos == std::string::npos ? std::string() : dir.rel.substr(0, pos);
            out = makeNode(dir.exp, prel);
            return NFS3_OK;
        }
        if (name.size() > 255) return NFS3ERR_NAMETOOLONG;
        if (!validName(name)) return NFS3ERR_NOENT;
        Node c;
        c.exp = dir.exp;
        c.rel = dir.rel.empty() ? name : dir.rel + "/" + name;
        std::error_code ec;
        auto st = fs::symlink_status(localPath(c), ec);
        if (ec) return NFS3ERR_NOENT;
        if (st.type() != fs::file_type::regular && st.type() != fs::file_type::directory &&
            st.type() != fs::file_type::symlink) return NFS3ERR_NOENT;
        out = makeNode(c.exp, c.rel);
        return NFS3_OK;
    }

    bool listDir(const Node& n, std::vector<DirEnt>& v) {
        std::error_code ec;
        fs::directory_iterator it(localPath(n), fs::directory_options::skip_permission_denied, ec);
        if (ec) return false;
        for (fs::directory_iterator end; it != end; it.increment(ec)) {
            if (ec) break;
            std::error_code e2;
            auto st = it->symlink_status(e2);
            if (e2) continue;
            auto t = st.type();
            if (t != fs::file_type::regular && t != fs::file_type::directory && t != fs::file_type::symlink) continue;
            DirEnt d;
            d.name = toUtf8(it->path().filename());
            if (!validName(d.name)) continue;
            d.dir = (t == fs::file_type::directory);
            if (t == fs::file_type::symlink) {
                std::string tg;
                if (!readRealLink(it->path(), tg)) continue;
                d.link = true;
                d.size = tg.size();
            } else {
                if (!d.dir) {
                    d.size = it->file_size(e2);
                    if (e2) continue;
                    std::string tg;
                    if (readLinkMarker(it->path(), d.size, &tg)) { d.link = true; d.size = tg.size(); }
                }
                auto mt = it->last_write_time(e2);
                if (!e2) toUnix(mt, d.sec, d.nsec);
            }
            v.push_back(std::move(d));
        }
        std::sort(v.begin(), v.end(), [](const DirEnt& a, const DirEnt& b) { return a.name < b.name; });
        return true;
    }

    // ----- NFS v3 write-side procedures -------------------------------------
    // Arguments are always parsed completely before the export's read-only flag
    // is applied, so malformed requests are still reported as garbage.
    Node childOf(const Node& d, const std::string& name) const {
        Node c;
        c.exp = d.exp;
        c.rel = d.rel.empty() ? name : d.rel + "/" + name;
        return c;
    }

    // Checks that `d` is a directory of a writable export.
    uint32_t writableDir(const Node& d) {
        if (exps[d.exp].readOnly) return NFS3ERR_ROFS;
        Attr a;
        if (!attrOf(d, a)) return NFS3ERR_STALE;
        return a.dir ? NFS3_OK : NFS3ERR_NOTDIR;
    }

    Rc writeCall(uint32_t proc, XdrIn& in, XdrOut& out, const Ctx& cx) {
        auto wccFail = [&](uint32_t st) { out.u32(st); out.u32(0); out.u32(0); };
        auto wccOk = [&](const Node& d) { out.u32(0); putPostOp(out, d); }; // no pre-op attrs, post-op attrs
        Node n;
        switch (proc) {
        case 2: { // SETATTR
            uint32_t st = fhParse(in, cx.ip, n);
            Sattr sa = readSattr(in);
            if (in.boolean()) { in.u32(); in.u32(); } // guard
            if (!in.ok()) return Rc::Garbage;
            if (st == NFS3_OK && exps[n.exp].readOnly) st = NFS3ERR_ROFS;
            if (st != NFS3_OK) { wccFail(st); return Rc::Ok; }
            Attr a;
            if (!attrOf(n, a)) { wccFail(NFS3ERR_STALE); return Rc::Ok; }
            if (a.link) { out.u32(NFS3_OK); wccOk(n); return Rc::Ok; } // never touch what a link points to
            out.u32(applySattr(localPath(n), a.dir, sa));
            wccOk(n);
            return Rc::Ok;
        }
        case 7: { // WRITE
            uint32_t st = fhParse(in, cx.ip, n);
            uint64_t off = in.u64();
            in.u32(); // count (the opaque length is authoritative)
            uint32_t stable = in.u32();
            auto data = in.opaque(kMaxRecord);
            if (!in.ok()) return Rc::Garbage;
            if (st == NFS3_OK && exps[n.exp].readOnly) st = NFS3ERR_ROFS;
            if (st != NFS3_OK) { wccFail(st); return Rc::Ok; }
            Attr a;
            if (!attrOf(n, a)) { wccFail(NFS3ERR_STALE); return Rc::Ok; }
            if (a.dir) { wccFail(NFS3ERR_ISDIR); return Rc::Ok; }
            if (a.link) { wccFail(NFS3ERR_INVAL); return Rc::Ok; }
            errno = 0;
            FILE* f = openFile(localPath(n), "r+b");
            if (!f) { wccFail(mapErrno(errno)); return Rc::Ok; }
            bool ok = data.empty() || (seek64(f, off) && std::fwrite(data.data(), 1, data.size(), f) == data.size());
            int werr = errno;
            bool synced = stable ? syncFile(f) : std::fflush(f) == 0;
            if (!synced && ok) werr = errno;
            if (std::fclose(f) != 0 && ok) { ok = false; werr = errno; }
            if (!ok || !synced) { wccFail(mapErrno(werr)); return Rc::Ok; }
            out.u32(NFS3_OK);
            wccOk(n);
            out.u32(uint32_t(data.size()));
            out.u32(stable ? 2 : 0); // FILE_SYNC if we flushed to disk, else UNSTABLE
            out.u64(bootVerf);
            return Rc::Ok;
        }
        case 8: { // CREATE
            uint32_t st = fhParse(in, cx.ip, n);
            std::string name = in.string(1024);
            uint32_t how = in.u32();
            Sattr sa;
            uint64_t verf = 0;
            if (how == 2) verf = in.u64(); else sa = readSattr(in);
            if (!in.ok() || how > 2) return Rc::Garbage;
            if (st == NFS3_OK) st = writableDir(n);
            if (st == NFS3_OK && (name == "." || name == ".." || !validName(name))) st = name.size() > 255 ? NFS3ERR_NAMETOOLONG : NFS3ERR_INVAL;
            if (st != NFS3_OK) { wccFail(st); return Rc::Ok; }
            Node c = childOf(n, name);
            fs::path p = localPath(c);
            std::error_code ec;
            auto fst = fs::symlink_status(p, ec);
            bool exists = !ec && fst.type() != fs::file_type::not_found;
            if (exists) {
                if (fst.type() != fs::file_type::regular) { wccFail(NFS3ERR_EXIST); return Rc::Ok; }
                if (how == 1) { wccFail(NFS3ERR_EXIST); return Rc::Ok; }
                if (how == 2) {
                    Node cn = makeNode(c.exp, c.rel);
                    std::lock_guard<std::mutex> g(nodeMu);
                    auto it = exVerf.find(cn.id);
                    if (it == exVerf.end() || it->second != verf) { wccFail(NFS3ERR_EXIST); return Rc::Ok; }
                } else {
                    uint32_t r = applySattr(p, false, sa);
                    if (r != NFS3_OK) { wccFail(r); return Rc::Ok; }
                }
            } else {
                errno = 0;
                FILE* f = openFile(p, "wb");
                if (!f) { wccFail(mapErrno(errno)); return Rc::Ok; }
                std::fclose(f);
                if (how != 2) applySattr(p, false, sa);
            }
            Node cn = makeNode(c.exp, c.rel);
            if (how == 2) { std::lock_guard<std::mutex> g(nodeMu); exVerf[cn.id] = verf; }
            out.u32(NFS3_OK);
            out.u32(1);
            putFh(out, cn);
            putPostOp(out, cn);
            wccOk(n);
            return Rc::Ok;
        }
        case 9: { // MKDIR
            uint32_t st = fhParse(in, cx.ip, n);
            std::string name = in.string(1024);
            readSattr(in);
            if (!in.ok()) return Rc::Garbage;
            if (st == NFS3_OK) st = writableDir(n);
            if (st == NFS3_OK && (name == "." || name == ".." || !validName(name))) st = name.size() > 255 ? NFS3ERR_NAMETOOLONG : NFS3ERR_INVAL;
            if (st != NFS3_OK) { wccFail(st); return Rc::Ok; }
            Node c = childOf(n, name);
            fs::path p = localPath(c);
            std::error_code ec;
            auto fst = fs::symlink_status(p, ec);
            if (!ec && fst.type() != fs::file_type::not_found) { wccFail(NFS3ERR_EXIST); return Rc::Ok; }
            fs::create_directory(p, ec);
            if (ec) { wccFail(mapEc(ec)); return Rc::Ok; }
            Node cn = makeNode(c.exp, c.rel);
            out.u32(NFS3_OK);
            out.u32(1);
            putFh(out, cn);
            putPostOp(out, cn);
            wccOk(n);
            return Rc::Ok;
        }
        case 10: { // SYMLINK
            uint32_t st = fhParse(in, cx.ip, n);
            std::string name = in.string(1024);
            readSattr(in);
            std::string target = in.string(65536);
            if (!in.ok()) return Rc::Garbage;
            if (st == NFS3_OK) st = writableDir(n);
            if (st == NFS3_OK && (name == "." || name == ".." || !validName(name))) st = name.size() > 255 ? NFS3ERR_NAMETOOLONG : NFS3ERR_INVAL;
            if (st == NFS3_OK && (target.empty() || target.find('\0') != std::string::npos)) st = NFS3ERR_INVAL;
            if (st == NFS3_OK && target.size() > kMaxLinkTarget) st = NFS3ERR_NAMETOOLONG;
            if (st != NFS3_OK) { wccFail(st); return Rc::Ok; }
            Node c = childOf(n, name);
            fs::path p = localPath(c);
            std::error_code ec;
            auto fst = fs::symlink_status(p, ec);
            if (!ec && fst.type() != fs::file_type::not_found) { wccFail(NFS3ERR_EXIST); return Rc::Ok; }
            errno = 0;
            FILE* f = openFile(p, "wb");
            if (!f) { wccFail(mapErrno(errno)); return Rc::Ok; }
            std::string data(kLinkMagic, kLinkMagicLen);
            data += target;
            bool ok = std::fwrite(data.data(), 1, data.size(), f) == data.size();
            int werr = errno;
            if (std::fclose(f) != 0 && ok) { ok = false; werr = errno; }
            if (!ok) { std::error_code e2; fs::remove(p, e2); wccFail(mapErrno(werr)); return Rc::Ok; }
            Node cn = makeNode(c.exp, c.rel);
            out.u32(NFS3_OK);
            out.u32(1);
            putFh(out, cn);
            putPostOp(out, cn);
            wccOk(n);
            return Rc::Ok;
        }
        case 11: { // MKNOD
            uint32_t st = fhParse(in, cx.ip, n);
            if (!in.ok()) return Rc::Garbage;
            wccFail(st != NFS3_OK ? st : (exps[n.exp].readOnly ? NFS3ERR_ROFS : NFS3ERR_NOTSUPP));
            return Rc::Ok;
        }
        case 12: case 13: { // REMOVE, RMDIR
            bool wantDir = proc == 13;
            uint32_t st = fhParse(in, cx.ip, n);
            std::string name = in.string(1024);
            if (!in.ok()) return Rc::Garbage;
            if (st == NFS3_OK) st = writableDir(n);
            if (st == NFS3_OK && (name == "." || name == "..")) st = NFS3ERR_INVAL;
            if (st == NFS3_OK && name.size() > 255) st = NFS3ERR_NAMETOOLONG;
            if (st == NFS3_OK && !validName(name)) st = NFS3ERR_NOENT;
            if (st != NFS3_OK) { wccFail(st); return Rc::Ok; }
            Node c = childOf(n, name);
            fs::path p = localPath(c);
            std::error_code ec;
            auto fst = fs::symlink_status(p, ec);
            if (ec || fst.type() == fs::file_type::not_found) { wccFail(NFS3ERR_NOENT); return Rc::Ok; }
            bool isDir = fst.type() == fs::file_type::directory;
            if (!isDir && fst.type() != fs::file_type::regular && fst.type() != fs::file_type::symlink) { wccFail(NFS3ERR_NOENT); return Rc::Ok; }
            if (isDir != wantDir) { wccFail(wantDir ? NFS3ERR_NOTDIR : NFS3ERR_ISDIR); return Rc::Ok; }
            fs::remove(p, ec); // never remove_all: a non-empty directory must fail
            if (ec) { wccFail(mapEc(ec)); return Rc::Ok; }
            dropPath(c.exp, c.rel);
            out.u32(NFS3_OK);
            wccOk(n);
            return Rc::Ok;
        }
        case 14: { // RENAME
            Node d1, d2;
            uint32_t s1 = fhParse(in, cx.ip, d1);
            std::string n1 = in.string(1024);
            uint32_t s2 = fhParse(in, cx.ip, d2);
            std::string n2 = in.string(1024);
            if (!in.ok()) return Rc::Garbage;
            auto fail = [&](uint32_t st) { out.u32(st); for (int i = 0; i < 4; ++i) out.u32(0); };
            if (s1 != NFS3_OK) { fail(s1); return Rc::Ok; }
            if (s2 != NFS3_OK) { fail(s2); return Rc::Ok; }
            if (d1.exp != d2.exp) { fail(NFS3ERR_XDEV); return Rc::Ok; }
            uint32_t w = writableDir(d1);
            if (w == NFS3_OK) w = writableDir(d2);
            if (w != NFS3_OK) { fail(w); return Rc::Ok; }
            if (n1 == "." || n1 == ".." || n2 == "." || n2 == "..") { fail(NFS3ERR_INVAL); return Rc::Ok; }
            if (!validName(n1)) { fail(NFS3ERR_NOENT); return Rc::Ok; }
            if (!validName(n2)) { fail(n2.size() > 255 ? NFS3ERR_NAMETOOLONG : NFS3ERR_INVAL); return Rc::Ok; }
            Node src = childOf(d1, n1), dst = childOf(d2, n2);
            fs::path sp = localPath(src), dp = localPath(dst);
            std::error_code ec;
            auto sst = fs::symlink_status(sp, ec);
            if (ec || (sst.type() != fs::file_type::regular && sst.type() != fs::file_type::directory && sst.type() != fs::file_type::symlink)) { fail(NFS3ERR_NOENT); return Rc::Ok; }
            bool srcDir = sst.type() == fs::file_type::directory;
            if (src.rel == dst.rel) { out.u32(NFS3_OK); wccOk(d1); wccOk(d2); return Rc::Ok; }
            if (srcDir && dst.rel.compare(0, src.rel.size() + 1, src.rel + "/") == 0) { fail(NFS3ERR_INVAL); return Rc::Ok; }
            auto dstT = fs::symlink_status(dp, ec);
            bool dstExists = !ec && dstT.type() != fs::file_type::not_found;
            if (dstExists) {
                std::error_code e2;
                bool same = fs::equivalent(sp, dp, e2) && !e2; // case-only rename on Windows
                if (!same) {
                    if (dstT.type() != fs::file_type::regular && dstT.type() != fs::file_type::directory && dstT.type() != fs::file_type::symlink) { fail(NFS3ERR_ACCES); return Rc::Ok; }
                    bool dstDir = dstT.type() == fs::file_type::directory;
                    if (srcDir && !dstDir) { fail(NFS3ERR_NOTDIR); return Rc::Ok; }
                    if (!srcDir && dstDir) { fail(NFS3ERR_ISDIR); return Rc::Ok; }
                    if (dstDir) {
                        std::error_code e3;
                        if (!fs::is_empty(dp, e3)) { fail(NFS3ERR_NOTEMPTY); return Rc::Ok; }
                        fs::remove(dp, e3); // Windows cannot rename onto an existing directory
                    }
                }
            }
            fs::rename(sp, dp, ec);
            if (ec) { fail(mapEc(ec)); return Rc::Ok; }
            renamePath(src.exp, src.rel, dst.rel);
            out.u32(NFS3_OK);
            wccOk(d1);
            wccOk(d2);
            return Rc::Ok;
        }
        case 15: { // LINK (hard links are not supported)
            uint32_t st = fhParse(in, cx.ip, n);
            if (!in.ok()) return Rc::Garbage;
            out.u32(st != NFS3_OK ? st : (exps[n.exp].readOnly ? NFS3ERR_ROFS : NFS3ERR_NOTSUPP));
            out.u32(0); out.u32(0); out.u32(0);
            return Rc::Ok;
        }
        case 21: { // COMMIT
            uint32_t st = fhParse(in, cx.ip, n);
            in.u64(); in.u32();
            if (!in.ok()) return Rc::Garbage;
            if (st == NFS3_OK && exps[n.exp].readOnly) st = NFS3ERR_ROFS;
            if (st != NFS3_OK) { wccFail(st); return Rc::Ok; }
            Attr a;
            if (!attrOf(n, a)) { wccFail(NFS3ERR_STALE); return Rc::Ok; }
            if (!a.dir && !a.link) {
                errno = 0;
                FILE* f = openFile(localPath(n), "r+b");
                if (!f) { wccFail(mapErrno(errno)); return Rc::Ok; }
                bool ok = syncFile(f);
                std::fclose(f);
                if (!ok) { wccFail(NFS3ERR_IO); return Rc::Ok; }
            }
            out.u32(NFS3_OK);
            wccOk(n);
            out.u64(bootVerf);
            return Rc::Ok;
        }
        default:
            return Rc::NoProc;
        }
    }

    // ----- NFS v3 ----------------------------------------------------------
    Rc nfsCall(uint32_t proc, XdrIn& in, XdrOut& out, const Ctx& cx) {
        Node n;
        switch (proc) {
        case 0:
            return Rc::Ok;
        case 1: { // GETATTR
            uint32_t st = fhParse(in, cx.ip, n);
            if (!in.ok()) return Rc::Garbage;
            Attr a;
            if (st == NFS3_OK && !attrOf(n, a)) st = NFS3ERR_STALE;
            out.u32(st);
            if (st == NFS3_OK) putAttr(out, a);
            return Rc::Ok;
        }
        case 3: { // LOOKUP
            uint32_t st = fhParse(in, cx.ip, n);
            std::string name = in.string(1024);
            if (!in.ok()) return Rc::Garbage;
            if (st != NFS3_OK) { out.u32(st); out.u32(0); return Rc::Ok; }
            Node c;
            st = lookup(n, name, c);
            if (st != NFS3_OK) { out.u32(st); putPostOp(out, n); return Rc::Ok; }
            out.u32(NFS3_OK);
            putFh(out, c);
            putPostOp(out, c);
            putPostOp(out, n);
            return Rc::Ok;
        }
        case 4: { // ACCESS
            uint32_t st = fhParse(in, cx.ip, n);
            uint32_t mask = in.u32();
            if (!in.ok()) return Rc::Garbage;
            if (st != NFS3_OK) { out.u32(st); out.u32(0); return Rc::Ok; }
            out.u32(NFS3_OK);
            putPostOp(out, n);
            out.u32(mask & (exps[n.exp].readOnly ? 0x23u : 0x3fu)); // READ LOOKUP [MODIFY EXTEND DELETE] EXECUTE
            return Rc::Ok;
        }
        case 5: { // READLINK
            uint32_t st = fhParse(in, cx.ip, n);
            if (!in.ok()) return Rc::Garbage;
            if (st != NFS3_OK) { out.u32(st); out.u32(0); return Rc::Ok; }
            Attr a;
            if (!attrOf(n, a)) { out.u32(NFS3ERR_STALE); out.u32(0); return Rc::Ok; }
            if (!a.link) { out.u32(NFS3ERR_INVAL); out.u32(1); putAttr(out, a); return Rc::Ok; }
            fs::path p = localPath(n);
            std::error_code ec;
            std::string target;
            bool ok;
            if (fs::symlink_status(p, ec).type() == fs::file_type::symlink) ok = readRealLink(p, target);
            else ok = readLinkMarker(p, fs::file_size(p, ec), &target);
            if (!ok || target.empty()) { out.u32(NFS3ERR_IO); out.u32(1); putAttr(out, a); return Rc::Ok; }
            out.u32(NFS3_OK);
            out.u32(1);
            putAttr(out, a);
            out.string(target);
            return Rc::Ok;
        }
        case 6: { // READ
            uint32_t st = fhParse(in, cx.ip, n);
            uint64_t off = in.u64();
            uint32_t count = in.u32();
            if (!in.ok()) return Rc::Garbage;
            if (st != NFS3_OK) { out.u32(st); out.u32(0); return Rc::Ok; }
            Attr a;
            if (!attrOf(n, a)) { out.u32(NFS3ERR_STALE); out.u32(0); return Rc::Ok; }
            if (a.dir) { out.u32(NFS3ERR_ISDIR); out.u32(1); putAttr(out, a); return Rc::Ok; }
            if (a.link) { out.u32(NFS3ERR_INVAL); out.u32(1); putAttr(out, a); return Rc::Ok; }
            count = std::min(count, cx.maxRead);
            std::vector<uint8_t> buf;
            uint32_t got = 0;
            if (off < a.size && count > 0) {
                std::ifstream f(localPath(n), std::ios::binary);
                if (!f) { out.u32(NFS3ERR_IO); out.u32(1); putAttr(out, a); return Rc::Ok; }
                uint64_t want = std::min<uint64_t>(count, a.size - off);
                buf.resize(size_t(want));
                f.seekg(std::streamoff(off));
                f.read(reinterpret_cast<char*>(buf.data()), std::streamsize(want));
                got = uint32_t(f.gcount());
                if (got == 0 && want > 0) { out.u32(NFS3ERR_IO); out.u32(1); putAttr(out, a); return Rc::Ok; }
            }
            out.u32(NFS3_OK);
            out.u32(1);
            putAttr(out, a);
            out.u32(got);
            out.boolean(off + got >= a.size);
            out.opaque(buf.data(), got);
            return Rc::Ok;
        }
        case 2: case 7: case 8: case 9: case 10: case 11: case 12: case 13: case 14: case 15: case 21:
            return writeCall(proc, in, out, cx);
        case 16: case 17: { // READDIR, READDIRPLUS
            bool plus = proc == 17;
            uint32_t st = fhParse(in, cx.ip, n);
            uint64_t cookie = in.u64();
            return readdir(plus, st, n, cookie, in, out, cx);
        }
        case 18: { // FSSTAT
            uint32_t st = fhParse(in, cx.ip, n);
            if (!in.ok()) return Rc::Garbage;
            if (st != NFS3_OK) { out.u32(st); out.u32(0); return Rc::Ok; }
            std::error_code ec;
            auto sp = fs::space(exps[n.exp].root, ec);
            uint64_t cap = ec ? (1ull << 40) : sp.capacity;
            uint64_t fr = ec ? 0 : sp.free;
            out.u32(NFS3_OK);
            putPostOp(out, n);
            out.u64(cap); out.u64(fr); out.u64(0);
            out.u64(1u << 24); out.u64(0); out.u64(0);
            out.u32(0);
            return Rc::Ok;
        }
        case 19: { // FSINFO
            uint32_t st = fhParse(in, cx.ip, n);
            if (!in.ok()) return Rc::Garbage;
            if (st != NFS3_OK) { out.u32(st); out.u32(0); return Rc::Ok; }
            out.u32(NFS3_OK);
            putPostOp(out, n);
            out.u32(1048576); out.u32(131072); out.u32(4096); // rtmax rtpref rtmult
            out.u32(1048576); out.u32(131072); out.u32(4096); // wtmax wtpref wtmult
            out.u32(32768);                                    // dtpref
            out.u64(0x7fffffffffffffffull);                    // maxfilesize
            out.u32(0); out.u32(1000000);                      // time_delta
            out.u32(exps[n.exp].readOnly ? 0x8u : 0x18u);      // HOMOGENEOUS [| CANSETTIME]
            return Rc::Ok;
        }
        case 20: { // PATHCONF
            uint32_t st = fhParse(in, cx.ip, n);
            if (!in.ok()) return Rc::Garbage;
            if (st != NFS3_OK) { out.u32(st); out.u32(0); return Rc::Ok; }
            out.u32(NFS3_OK);
            putPostOp(out, n);
            out.u32(1); out.u32(255);
            out.boolean(true); out.boolean(true);
#ifdef _WIN32
            out.boolean(true);
#else
            out.boolean(false);
#endif
            out.boolean(true);
            return Rc::Ok;
        }
        default:
            return Rc::NoProc;
        }
    }

    Rc readdir(bool plus, uint32_t st, const Node& n, uint64_t cookie, XdrIn& in, XdrOut& out, const Ctx& cx);

    // ----- MOUNT v3 --------------------------------------------------------
    Rc mountCall(uint32_t proc, XdrIn& in, XdrOut& out, const Ctx& cx) {
        switch (proc) {
        case 0: return Rc::Ok;
        case 1: { // MNT
            std::string path = in.string(1024);
            if (!in.ok()) return Rc::Garbage;
            while (path.size() > 1 && path.back() == '/') path.pop_back();
            for (uint32_t i = 0; i < exps.size(); ++i) {
                const std::string& al = exps[i].alias;
                // exact export, or a sub-folder below it (e.g. /ubuntu/casper)
                if (path != al && !(path.size() > al.size() && path.compare(0, al.size(), al) == 0 && path[al.size()] == '/')) continue;
                if (!aclAllows(i, cx.ip)) {
                    log("MOUNT denied for " + ipStr(cx.ip) + " -> " + path);
                    out.u32(13); // MNT3ERR_ACCES
                    return Rc::Ok;
                }
                std::error_code ec;
                if (!fs::is_directory(exps[i].root, ec)) { out.u32(2); return Rc::Ok; }
                Node root = makeNode(i, std::string());
                size_t p = al.size();
                while (p < path.size()) {
                    size_t q = path.find('/', p + 1);
                    std::string comp = path.substr(p + 1, (q == std::string::npos ? path.size() : q) - p - 1);
                    p = q == std::string::npos ? path.size() : q;
                    if (comp.empty()) continue;
                    Node child;
                    if (lookup(root, comp, child) != NFS3_OK) { out.u32(2); return Rc::Ok; }
                    root = child;
                }
                Attr ra;
                if (!attrOf(root, ra) || !ra.dir) { out.u32(20); return Rc::Ok; } // MNT3ERR_NOTDIR
                out.u32(0);
                putFh(out, root);
                out.u32(1);
                out.u32(1); // AUTH_SYS
                log("MOUNT " + ipStr(cx.ip) + " -> " + path + (exps[i].readOnly ? "" : " (read-write)"));
                return Rc::Ok;
            }
            log("MOUNT unknown export '" + path + "' from " + ipStr(cx.ip));
            out.u32(2); // MNT3ERR_NOENT
            return Rc::Ok;
        }
        case 2: out.u32(0); return Rc::Ok; // DUMP: empty list
        case 3: in.string(1024); return in.ok() ? Rc::Ok : Rc::Garbage; // UMNT
        case 4: return Rc::Ok; // UMNTALL
        case 5: // EXPORT
            for (const auto& e : exps) { out.u32(1); out.string(e.alias); out.u32(0); }
            out.u32(0);
            return Rc::Ok;
        default: return Rc::NoProc;
        }
    }

    // ----- Portmap v2 ------------------------------------------------------
    Rc portmapCall(uint32_t proc, XdrIn& in, XdrOut& out) {
        switch (proc) {
        case 0: return Rc::Ok;
        case 3: { // GETPORT
            uint32_t prog = in.u32(), vers = in.u32();
            in.u32(); in.u32();
            if (!in.ok()) return Rc::Garbage;
            uint32_t port = 0;
            if (prog == PROG_PORTMAP && vers == 2) port = opt.portmapPort;
            else if ((prog == PROG_MOUNT || prog == PROG_NFS) && vers == 3) port = opt.nfsPort;
            out.u32(port);
            return Rc::Ok;
        }
        case 4: { // DUMP
            struct M { uint32_t prog, vers, prot, port; };
            const M ms[] = {
                {PROG_PORTMAP, 2, 6, opt.portmapPort}, {PROG_PORTMAP, 2, 17, opt.portmapPort},
                {PROG_MOUNT, 3, 6, opt.nfsPort},       {PROG_MOUNT, 3, 17, opt.nfsPort},
                {PROG_NFS, 3, 6, opt.nfsPort},         {PROG_NFS, 3, 17, opt.nfsPort},
            };
            for (const auto& m : ms) { out.u32(1); out.u32(m.prog); out.u32(m.vers); out.u32(m.prot); out.u32(m.port); }
            out.u32(0);
            return Rc::Ok;
        }
        default: return Rc::NoProc;
        }
    }

    // ----- RPC framing -----------------------------------------------------
    // Fills `out` (with 4 spare leading bytes). Returns false if no reply is due.
    bool handleRpc(const uint8_t* d, size_t n, const Ctx& cx, XdrOut& out) {
        XdrIn in(d, n);
        uint32_t xid = in.u32(), mtype = in.u32();
        if (!in.ok() || mtype != 0) return false;
        uint32_t rpcv = in.u32(), prog = in.u32(), vers = in.u32(), proc = in.u32();
        in.u32(); in.opaque(400);
        in.u32(); in.opaque(400);
        if (!in.ok()) return false;
        resetOut(out);
        if (rpcv != 2) {
            out.u32(xid); out.u32(1); out.u32(1); out.u32(0); out.u32(2); out.u32(2);
            return true;
        }
        uint32_t lo, hi;
        switch (prog) {
        case PROG_PORTMAP: lo = hi = 2; break;
        case PROG_MOUNT:   lo = hi = 3; break;
        case PROG_NFS:     lo = hi = 3; break;
        default: accepted(out, xid, 1); return true;
        }
        if (vers < lo || vers > hi) { accepted(out, xid, 2); out.u32(lo); out.u32(hi); return true; }
        accepted(out, xid, 0);
        Rc rc = Rc::NoProc;
        switch (prog) {
        case PROG_PORTMAP: rc = portmapCall(proc, in, out); break;
        case PROG_MOUNT:   rc = mountCall(proc, in, out, cx); break;
        case PROG_NFS:     rc = nfsCall(proc, in, out, cx); break;
        }
        if (rc == Rc::Garbage) { resetOut(out); accepted(out, xid, 4); }
        else if (rc == Rc::NoProc) { resetOut(out); accepted(out, xid, 3); }
        return true;
    }

    // ----- sockets ---------------------------------------------------------
    bool makeListener(bool tcp, uint16_t port, sock_t& out, std::string& err) {
        sock_t s = ::socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
        if (s == kBadSock) { err = "socket(): " + netErr(); return false; }
#ifndef _WIN32
        if (tcp) { int one = 1; setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof one); }
#endif
        if (!tcp) { int sz = 1 << 20; setsockopt(s, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&sz), sizeof sz); }
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_ANY);
        a.sin_port = htons(port);
        if (::bind(s, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) {
            err = std::string("cannot bind ") + (tcp ? "TCP " : "UDP ") + std::to_string(port) + ": " + netErr();
            closeSock(s);
            return false;
        }
        if (tcp && ::listen(s, 64) != 0) {
            err = "listen(): " + netErr();
            closeSock(s);
            return false;
        }
        out = s;
        return true;
    }

    bool waitHdr(sock_t s) {
        while (run) if (waitReadable(s, 500)) return true;
        return false;
    }

    bool readRecord(sock_t s, std::vector<uint8_t>& rec) {
        rec.clear();
        for (;;) {
            unsigned char h[4];
            if (!waitHdr(s) || !recvAll(s, h, 4)) return false;
            uint32_t v = (uint32_t(h[0]) << 24) | (uint32_t(h[1]) << 16) | (uint32_t(h[2]) << 8) | h[3];
            bool last = (v & 0x80000000u) != 0;
            size_t len = v & 0x7fffffffu;
            if (rec.size() + len > kMaxRecord) return false;
            size_t old = rec.size();
            rec.resize(old + len);
            if (len && !recvAll(s, rec.data() + old, len)) return false;
            if (last) return true;
        }
    }

    void connLoop(std::shared_ptr<Conn> c, uint32_t ip) {
        std::vector<uint8_t> req;
        XdrOut out;
        Ctx cx;
        cx.ip = ip;
        cx.maxRead = 1u << 20;
        cx.maxReply = 2u << 20;
        while (run && readRecord(c->s, req)) {
            if (!handleRpc(req.data(), req.size(), cx, out)) continue;
            uint32_t len = uint32_t(out.size() - 4) | 0x80000000u;
            auto& b = out.bytes();
            b[0] = uint8_t(len >> 24); b[1] = uint8_t(len >> 16); b[2] = uint8_t(len >> 8); b[3] = uint8_t(len);
            if (!sendAll(c->s, b.data(), b.size())) break;
        }
        std::lock_guard<std::mutex> g(connMu);
        c->closed = true;
        closeSock(c->s);
        c->done = true;
    }

    void reapConns() {
        std::vector<std::shared_ptr<Conn>> dead;
        {
            std::lock_guard<std::mutex> g(connMu);
            for (auto it = conns.begin(); it != conns.end();) {
                if ((*it)->done) { dead.push_back(*it); it = conns.erase(it); }
                else ++it;
            }
        }
        for (auto& c : dead) if (c->t.joinable()) c->t.join();
    }

    void tcpListener(sock_t ls) {
        while (run) {
            if (!waitReadable(ls, 200)) { reapConns(); continue; }
            sockaddr_in sa{};
            socklen sl = sizeof sa;
            sock_t cs = ::accept(ls, reinterpret_cast<sockaddr*>(&sa), &sl);
            if (cs == kBadSock) continue;
            reapConns();
            size_t active;
            {
                std::lock_guard<std::mutex> g(connMu);
                active = conns.size();
            }
            if (active >= kMaxConnections) { closeSock(cs); continue; }
            int one = 1;
            setsockopt(cs, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof one);
            auto c = std::make_shared<Conn>();
            c->s = cs;
            uint32_t ip = ntohl(sa.sin_addr.s_addr);
            std::lock_guard<std::mutex> g(connMu);
            conns.push_back(c);
            c->t = std::thread([this, c, ip] { connLoop(c, ip); });
        }
    }

    void udpListener(sock_t s) {
        std::vector<uint8_t> buf(65536);
        XdrOut out;
        while (run) {
            if (!waitReadable(s, 200)) continue;
            sockaddr_in from{};
            socklen fl = sizeof from;
            int r = static_cast<int>(::recvfrom(s, reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0,
                                                reinterpret_cast<sockaddr*>(&from), &fl));
            if (r <= 0) continue;
            Ctx cx;
            cx.ip = ntohl(from.sin_addr.s_addr);
            cx.maxRead = 32768;
            cx.maxReply = 60000;
            if (!handleRpc(buf.data(), size_t(r), cx, out)) continue;
            if (out.size() - 4 > 65000) continue;
            ::sendto(s, reinterpret_cast<const char*>(out.bytes().data() + 4), static_cast<int>(out.size() - 4), 0,
                     reinterpret_cast<sockaddr*>(&from), fl);
        }
    }
};

// READDIR / READDIRPLUS shared implementation.
Rc NfsServer::Impl::readdir(bool plus, uint32_t st, const Node& n, uint64_t cookie, XdrIn& in, XdrOut& out, const Ctx& cx) {
    // cookieverf (8 bytes, fixed opaque) then counts.
    uint32_t b0 = in.u32(), b1 = in.u32();
    (void)b0; (void)b1;
    uint32_t dircount = in.u32();
    uint32_t maxcount = plus ? in.u32() : dircount;
    if (!in.ok()) return Rc::Garbage;
    if (st != NFS3_OK) { out.u32(st); out.u32(0); return Rc::Ok; }
    Attr da;
    if (!attrOf(n, da)) { out.u32(NFS3ERR_STALE); out.u32(0); return Rc::Ok; }
    if (!da.dir) { out.u32(NFS3ERR_NOTDIR); out.u32(1); putAttr(out, da); return Rc::Ok; }
    std::vector<DirEnt> ents;
    if (!listDir(n, ents)) { out.u32(NFS3ERR_IO); out.u32(1); putAttr(out, da); return Rc::Ok; }

    size_t budget = std::min<size_t>(maxcount, cx.maxReply);
    const size_t headerSize = 4 + 4 + 84 + 8 + 4 + 4;
    if (budget < headerSize + 64) { out.u32(NFS3ERR_TOOSMALL); out.u32(0); return Rc::Ok; }
    budget -= headerSize;

    size_t pos = 0;
    size_t total = ents.size() + 2;
    std::string parentRel;
    {
        size_t p = n.rel.rfind('/');
        parentRel = p == std::string::npos ? std::string() : n.rel.substr(0, p);
    }
    const size_t mark = out.size();
    out.u32(NFS3_OK);
    out.u32(1);
    putAttr(out, da);
    out.u64(0); // cookieverf
    size_t used = 0;
    bool first = true;
    for (uint64_t i = cookie; i < total; ++i) {
        std::string name;
        uint64_t fid;
        bool haveAttr = false, haveFh = false;
        Attr ea;
        Node en;
        if (i == 0) { name = "."; fid = n.id; ea = da; haveAttr = haveFh = true; en = n; }
        else if (i == 1) { name = ".."; fid = makeNode(n.exp, parentRel).id; }
        else {
            const DirEnt& d = ents[size_t(i - 2)];
            name = d.name;
            std::string crel = n.rel.empty() ? d.name : n.rel + "/" + d.name;
            en = makeNode(n.exp, crel);
            fid = en.id;
            if (plus) {
                ea.rw = !exps[n.exp].readOnly;
                ea.dir = d.dir; ea.link = d.link; ea.size = d.size; ea.id = fid; ea.fsid = n.exp + 1; ea.sec = d.sec; ea.nsec = d.nsec;
                haveAttr = haveFh = true;
            }
        }
        size_t need = 4 + 8 + 4 + ((name.size() + 3) & ~size_t(3)) + 8;
        if (plus) need += 4 + (haveAttr ? 84 : 0) + 4 + (haveFh ? 20 : 0);
        if (used + need > budget) {
            if (first) {
                out.bytes().resize(mark);
                out.u32(NFS3ERR_TOOSMALL);
                out.u32(0);
                return Rc::Ok;
            }
            break;
        }
        first = false;
        used += need;
        out.u32(1);
        out.u64(fid);
        out.string(name);
        out.u64(i + 1);
        if (plus) {
            if (haveAttr) { out.u32(1); putAttr(out, ea); } else out.u32(0);
            if (haveFh) { out.u32(1); putFh(out, en); } else out.u32(0);
        }
        pos = size_t(i) + 1;
    }
    out.u32(0); // no more entries
    out.boolean(pos >= total || cookie >= total);
    return Rc::Ok;
}

// ---------------------------------------------------------------------------

NfsServer::NfsServer() : d_(new Impl) {}
NfsServer::~NfsServer() { stop(); }

void NfsServer::setLogger(std::function<void(const std::string&)> fn) {
    std::lock_guard<std::mutex> g(d_->logMu);
    d_->logfn = std::move(fn);
}

bool NfsServer::running() const { return d_->run; }

bool NfsServer::start(const std::vector<ExportEntry>& exports, const Options& opt, std::string& error) {
    if (d_->run) { error = "already running"; return false; }
    d_->exps.clear();
    d_->nodes.clear();
    d_->byPath.clear();
    d_->exVerf.clear();
    {
        using namespace std::chrono;
        auto now = system_clock::now().time_since_epoch();
        d_->bootSec = uint32_t(duration_cast<seconds>(now).count());
        d_->bootVerf = uint64_t(duration_cast<nanoseconds>(now).count());
        d_->nextSeq = 1;
    }
    d_->opt = opt;
    if (exports.empty()) { error = "no exports configured"; return false; }
    for (const auto& e : exports) {
        Export x;
        x.alias = e.alias;
        while (x.alias.size() > 1 && x.alias.back() == '/') x.alias.pop_back();
        if (x.alias.empty() || x.alias[0] != '/' || x.alias == "/") {
            error = "export name must start with '/' and name a folder, e.g. /ubuntu (got '" + e.alias + "')";
            return false;
        }
        for (const auto& o : d_->exps)
            if (o.alias == x.alias) { error = "duplicate export name " + x.alias; return false; }
        std::error_code ec;
        x.readOnly = e.readOnly;
        x.root = fs::absolute(fromUtf8(e.path), ec);
        if (ec || !fs::is_directory(x.root, ec)) { error = "folder does not exist: " + e.path; return false; }
        std::string aerr;
        if (!parseAcl(e.allowed, x.acl, aerr)) { error = "allowed hosts for " + x.alias + ": " + aerr; return false; }
        d_->exps.push_back(std::move(x));
    }
    if (!netInit()) { error = "network initialisation failed"; return false; }
    d_->netUp = true;

    std::vector<sock_t> socks;
    std::vector<std::pair<sock_t, bool>> plan; // socket, isTcp
    auto fail = [&](const std::string& m) {
        for (auto s : socks) closeSock(s);
        error = m;
        netCleanup();
        d_->netUp = false;
        return false;
    };
    std::string err;
    sock_t s;
    if (opt.enablePortmap) {
        if (!d_->makeListener(true, opt.portmapPort, s, err)) return fail(err);
        socks.push_back(s); plan.push_back({s, true});
        if (!d_->makeListener(false, opt.portmapPort, s, err)) return fail(err);
        socks.push_back(s); plan.push_back({s, false});
    }
    if (!d_->makeListener(true, opt.nfsPort, s, err)) return fail(err);
    socks.push_back(s); plan.push_back({s, true});
    if (!d_->makeListener(false, opt.nfsPort, s, err)) return fail(err);
    socks.push_back(s); plan.push_back({s, false});

    d_->listenSocks = socks;
    d_->run = true;
    for (auto& p : plan) {
        Impl* im = d_.get();
        sock_t ls = p.first;
        if (p.second) d_->listeners.emplace_back([im, ls] { im->tcpListener(ls); });
        else d_->listeners.emplace_back([im, ls] { im->udpListener(ls); });
    }
    std::string msg = "NFS server started on port " + std::to_string(opt.nfsPort);
    if (opt.enablePortmap) msg += ", portmapper on port " + std::to_string(opt.portmapPort);
    d_->log(msg);
    for (const auto& e : d_->exps) {
        d_->log("  export " + e.alias + " -> " + toUtf8(e.root) + (e.readOnly ? "  [read-only]" : "  [READ-WRITE]") +
                (e.acl.empty() ? "  (all hosts)" : "  (restricted)"));
        if (!e.readOnly && e.acl.empty())
            d_->log("  WARNING: " + e.alias + " is writable by every host that can reach this PC - set 'allowed hosts'");
    }
    return true;
}

void NfsServer::stop() {
    if (!d_->run.exchange(false)) return;
    for (auto& t : d_->listeners) if (t.joinable()) t.join();
    d_->listeners.clear();
    {
        std::lock_guard<std::mutex> g(d_->connMu);
        for (auto& c : d_->conns) if (!c->closed) shutdownSock(c->s);
    }
    for (;;) {
        std::shared_ptr<Impl::Conn> c;
        {
            std::lock_guard<std::mutex> g(d_->connMu);
            if (d_->conns.empty()) break;
            c = d_->conns.back();
            d_->conns.pop_back();
        }
        if (c->t.joinable()) c->t.join();
    }
    for (auto s : d_->listenSocks) closeSock(s);
    d_->listenSocks.clear();
    if (d_->netUp) { netCleanup(); d_->netUp = false; }
    d_->log("NFS server stopped");
}

} // namespace nfsd
