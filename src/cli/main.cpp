// Headless command-line front end (used for CI smoke tests and servers without a GUI).
//   nfsd_cli --export /ubuntu=C:\pxe\ubuntu[,rw][,allowed=192.168.1.0/24] [--port 2049] [--portmap-port 111] [--no-portmap]
#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>
#include <thread>

#include "../core/nfs_server.h"

static std::atomic<bool> g_stop{false};
static void onSig(int) { g_stop = true; }

int main(int argc, char** argv) {
    nfsd::Options opt;
    std::vector<nfsd::ExportEntry> exps;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&]() -> std::string { return i + 1 < argc ? argv[++i] : std::string(); };
        if (a == "--export") {
            std::string v = next();
            nfsd::ExportEntry e;
            // /alias=folder[,rw][,allowed=a.b.c.d/nn ...]
            size_t acl = v.find(",allowed=");
            if (acl != std::string::npos) { e.allowed = v.substr(acl + 9); v.resize(acl); }
            if (v.size() > 3 && v.compare(v.size() - 3, 3, ",rw") == 0) { e.readOnly = false; v.resize(v.size() - 3); }
            size_t eq = v.find('=');
            if (eq == std::string::npos) { std::cerr << "bad --export, expected /alias=folder[,rw][,allowed=...]\n"; return 2; }
            e.alias = v.substr(0, eq);
            e.path = v.substr(eq + 1);
            exps.push_back(e);
        } else if (a == "--port") opt.nfsPort = uint16_t(std::atoi(next().c_str()));
        else if (a == "--portmap-port") opt.portmapPort = uint16_t(std::atoi(next().c_str()));
        else if (a == "--no-portmap") opt.enablePortmap = false;
        else { std::cerr << "unknown option " << a << "\n"; return 2; }
    }
    nfsd::NfsServer srv;
    srv.setLogger([](const std::string& s) { std::cout << s << std::endl; });
    std::string err;
    if (!srv.start(exps, opt, err)) { std::cerr << "error: " << err << "\n"; return 1; }
    std::signal(SIGINT, onSig);
    std::signal(SIGTERM, onSig);
    while (!g_stop) std::this_thread::sleep_for(std::chrono::milliseconds(200));
    srv.stop();
    return 0;
}
