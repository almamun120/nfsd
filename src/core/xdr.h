// Minimal XDR (RFC 4506) reader/writer.
#pragma once
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace nfsd {

class XdrIn {
public:
    XdrIn(const uint8_t* d, size_t n) : p_(d), end_(d + n) {}

    uint32_t u32() {
        if (end_ - p_ < 4) { ok_ = false; p_ = end_; return 0; }
        uint32_t v = (uint32_t(p_[0]) << 24) | (uint32_t(p_[1]) << 16) |
                     (uint32_t(p_[2]) << 8) | uint32_t(p_[3]);
        p_ += 4;
        return v;
    }
    uint64_t u64() {
        uint64_t h = u32();
        uint64_t l = u32();
        return (h << 32) | l;
    }
    bool boolean() { return u32() != 0; }

    std::vector<uint8_t> opaque(size_t maxLen = 1 << 20) {
        uint32_t n = u32();
        if (!ok_ || n > maxLen) { ok_ = false; return {}; }
        size_t padded = (size_t(n) + 3) & ~size_t(3);
        if (size_t(end_ - p_) < padded) { ok_ = false; return {}; }
        std::vector<uint8_t> v(p_, p_ + n);
        p_ += padded;
        return v;
    }
    std::string string(size_t maxLen = 4096) {
        auto v = opaque(maxLen);
        return std::string(v.begin(), v.end());
    }
    bool ok() const { return ok_; }

private:
    const uint8_t* p_;
    const uint8_t* end_;
    bool ok_ = true;
};

class XdrOut {
public:
    void u32(uint32_t v) {
        b_.push_back(uint8_t(v >> 24)); b_.push_back(uint8_t(v >> 16));
        b_.push_back(uint8_t(v >> 8));  b_.push_back(uint8_t(v));
    }
    void u64(uint64_t v) { u32(uint32_t(v >> 32)); u32(uint32_t(v)); }
    void boolean(bool v) { u32(v ? 1 : 0); }
    void fixed(const void* d, size_t n) {
        const uint8_t* p = static_cast<const uint8_t*>(d);
        b_.insert(b_.end(), p, p + n);
        for (size_t i = n; i % 4; ++i) b_.push_back(0);
    }
    void opaque(const void* d, size_t n) { u32(uint32_t(n)); fixed(d, n); }
    void string(const std::string& s) { opaque(s.data(), s.size()); }

    size_t size() const { return b_.size(); }
    const std::vector<uint8_t>& bytes() const { return b_; }
    std::vector<uint8_t>& bytes() { return b_; }

private:
    std::vector<uint8_t> b_;
};

} // namespace nfsd
