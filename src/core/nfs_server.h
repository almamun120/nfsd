// Public interface of the read-only NFSv3 server core.
#pragma once
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace nfsd {

struct ExportEntry {
    std::string alias;    // path clients mount, e.g. "/ubuntu"
    std::string path;     // local folder, e.g. "C:\\pxe\\ubuntu"
    std::string allowed;  // comma/space separated IPv4 or CIDR list; empty = everyone
    bool readOnly = true; // false = clients may create, change and delete files
};

struct Options {
    uint16_t nfsPort = 2049;      // NFS + MOUNT are both served here
    uint16_t portmapPort = 111;   // portmapper (rpcbind v2)
    bool enablePortmap = true;
};

class NfsServer {
public:
    NfsServer();
    ~NfsServer();
    NfsServer(const NfsServer&) = delete;
    NfsServer& operator=(const NfsServer&) = delete;

    void setLogger(std::function<void(const std::string&)> fn);
    bool start(const std::vector<ExportEntry>& exports, const Options& opt, std::string& error);
    void stop();
    bool running() const;

private:
    struct Impl;
    std::unique_ptr<Impl> d_;
};

} // namespace nfsd
