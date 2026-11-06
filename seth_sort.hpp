#ifndef SETH_SORT_HPP
#define SETH_SORT_HPP

// Constant-time sorting network and uniform random permutations for SETH key generation.
//
// The network is Batcher's merge-exchange sort (Knuth, TAOCP Vol. 3, Section 5.2.2,
// Algorithm M), the network used by djbsort. Its sequence of compare-exchange operations depends
// only on the length N, never on the data, and each compare-exchange is branch-free, so sorting
// secret values leaks nothing through timing or memory access patterns.
//
// A uniform permutation of [0, N) is obtained by sorting (random key || index) pairs and reading
// off the indices (as in Classic McEliece and PERK). If two keys are equal the draw is rejected,
// which makes the result exactly uniform: conditioned on distinct keys, every ordering is equally
// likely. Rejection depends only on the discarded randomness, so it reveals nothing about the
// permutation finally returned.

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace faest
{

// Sort x[0..N) in ascending order. All values must be < 2^63 (the comparison uses the sign of
// b - a as a 64-bit signed integer).
template <std::size_t N> inline void ct_sort_u63(uint64_t* x)
{
    if constexpr (N < 2)
        return;
    else
    {
        // t: smallest power of two with 2t >= N.
        std::size_t t = 1;
        while (t < N - t)
            t += t;

        for (std::size_t p = t; p > 0; p >>= 1)
        {
            std::size_t q = t << 1;
            std::size_t r = 0;
            std::size_t d = p;
            for (;;)
            {
                q >>= 1;
                for (std::size_t i = 0; i + d < N; ++i)
                {
                    if ((i & p) != r) // depends only on public indices
                        continue;
                    const uint64_t a = x[i];
                    const uint64_t b = x[i + d];
                    // all ones iff b < a (values < 2^63, so b - a does not wrap past the sign)
                    const uint64_t swap = static_cast<uint64_t>(static_cast<int64_t>(b - a) >> 63);
                    const uint64_t s = swap & (a ^ b);
                    x[i] = a ^ s;
                    x[i + d] = b ^ s;
                }
                d = q - p;
                r = p;
                if (q == p)
                    break;
            }
        }
    }
}

// Number of bits of each random sort key. Keys are packed as (key << 8) | index, < 2^63.
constexpr std::size_t SETH_PERM_KEY_BITS = 55;
constexpr std::size_t SETH_PERM_KEY_BYTES = 8; // one 64-bit word of randomness per key

// Permutation from N random 64-bit words (little endian, SETH_PERM_KEY_BYTES each): pos[i] is the
// index whose key has rank i. Returns false, leaving pos unspecified, if two keys collide.
template <std::size_t N> inline bool seth_permutation_from_keys(uint8_t* pos, const uint8_t* rnd)
{
    static_assert(N <= 256, "indices are stored in 8 bits");
    uint64_t x[N];
    for (std::size_t i = 0; i < N; ++i)
    {
        uint64_t w;
        std::memcpy(&w, rnd + SETH_PERM_KEY_BYTES * i, sizeof(w));
        const uint64_t key = w >> (64 - SETH_PERM_KEY_BITS);
        x[i] = (key << 8) | static_cast<uint64_t>(i);
    }
    ct_sort_u63<N>(x);

    // Constant-time check for equal keys among neighbours of the sorted sequence.
    uint64_t collision = 0;
    for (std::size_t i = 0; i + 1 < N; ++i)
    {
        const uint64_t diff = (x[i] ^ x[i + 1]) >> 8; // 0 iff equal keys; < 2^55
        collision |= (diff - 1) >> 63;                // 1 iff diff == 0
    }
    for (std::size_t i = 0; i < N; ++i)
        pos[i] = static_cast<uint8_t>(x[i] & 0xff);
    std::memset(x, 0, sizeof(x));
    return collision == 0;
}

} // namespace faest

#endif
