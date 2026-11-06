// Constant-time check for the secret-dependent key code (ctgrind technique).
//
// The secret randomness is marked undefined for valgrind's memcheck, which then reports every
// branch or memory address that depends on it. Run:
//   valgrind --tool=memcheck ./build/test/ct_check_seth      -> must report 0 errors
// Covers the sorting network / permutation sampler (seth_sort.hpp) and the constant-time lookup
// of the row encodings used by faest_compute_witness.
#include <cstdio>
#include <random>
#include <valgrind/memcheck.h>
#include "seth_sort.hpp"
#include "seth_sep.hpp"
using namespace faest;
int main() {
    constexpr std::size_t N = 74;
    std::mt19937_64 rng(1);
    uint8_t rnd[SETH_PERM_KEY_BYTES * N];
    for (auto& b : rnd) b = static_cast<uint8_t>(rng());
    uint8_t pos[N];
    VALGRIND_MAKE_MEM_UNDEFINED(rnd, sizeof(rnd));          // secret randomness
    bool ok = seth_permutation_from_keys<N>(pos, rnd);
    VALGRIND_MAKE_MEM_DEFINED(&ok, sizeof(ok));              // the accept/reject bit is meant to be public
    // Constant-time encoding lookup, as in faest_compute_witness (secret pos -> 10-bit word).
    uint16_t acc = 0;
    for (std::size_t i = 0; i < N; ++i) {
        uint16_t word = 0;
        for (std::size_t p = 0; p < N; ++p) {
            const uint64_t x = static_cast<uint64_t>(pos[i] ^ p);
            const uint16_t m = static_cast<uint16_t>(0 - (((x - 1) >> 63) & (~x >> 63)));
            word |= static_cast<uint16_t>(m & seth_encode_position(p));
        }
        acc ^= word;
    }
    VALGRIND_MAKE_MEM_DEFINED(&acc, sizeof(acc));
    std::printf("ok=%d acc=%u\n", ok, acc);
    return 0;
}
