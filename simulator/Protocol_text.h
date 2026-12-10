// Text helpers that do not need OMNeT++ (so crypto_selftest.cpp stays stand-alone).
// Keep in sync with Protocol.h.
#pragma once
#include <string>
inline std::string passportCanonical(const std::string &name, const std::string &nat, const std::string &no,
                                     const std::string &expiry, crypto::u64 holderY) {
    return "PASSPORT|" + name + "|" + nat + "|" + no + "|" + expiry + "|" + std::to_string(holderY);
}
inline std::string ticketCanonical(const std::string &pax, const std::string &passportNo, const std::string &flight,
                                   const std::string &dest, const std::string &seat) {
    return "TICKET|" + pax + "|" + passportNo + "|" + flight + "|" + dest + "|" + seat;
}
