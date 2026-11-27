// Thin portability layer over Winsock / BSD sockets.
#pragma once
#include <cstddef>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
namespace nfsd {
using sock_t = SOCKET;
using socklen = int;
constexpr sock_t kBadSock = INVALID_SOCKET;
constexpr int kSendFlags = 0;
inline void closeSock(sock_t s) { ::closesocket(s); }
inline void shutdownSock(sock_t s) { ::shutdown(s, SD_BOTH); }
inline bool netInit() { WSADATA w; return WSAStartup(MAKEWORD(2, 2), &w) == 0; }
inline void netCleanup() { WSACleanup(); }
}
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
namespace nfsd {
using sock_t = int;
using socklen = socklen_t;
constexpr sock_t kBadSock = -1;
constexpr int kSendFlags = MSG_NOSIGNAL;
inline void closeSock(sock_t s) { ::close(s); }
inline void shutdownSock(sock_t s) { ::shutdown(s, SHUT_RDWR); }
inline bool netInit() { return true; }
inline void netCleanup() {}
}
#endif

namespace nfsd {

inline bool waitReadable(sock_t s, int ms) {
    fd_set f;
    FD_ZERO(&f);
    FD_SET(s, &f);
    timeval tv;
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    return select(static_cast<int>(s) + 1, &f, nullptr, nullptr, &tv) > 0;
}

inline bool sendAll(sock_t s, const unsigned char* d, size_t n) {
    while (n) {
        int r = static_cast<int>(::send(s, reinterpret_cast<const char*>(d), static_cast<int>(n > 1 << 20 ? 1 << 20 : n), kSendFlags));
        if (r <= 0) return false;
        d += r;
        n -= static_cast<size_t>(r);
    }
    return true;
}

inline bool recvAll(sock_t s, unsigned char* d, size_t n) {
    while (n) {
        int r = static_cast<int>(::recv(s, reinterpret_cast<char*>(d), static_cast<int>(n > 1 << 20 ? 1 << 20 : n), 0));
        if (r <= 0) return false;
        d += r;
        n -= static_cast<size_t>(r);
    }
    return true;
}

} // namespace nfsd
