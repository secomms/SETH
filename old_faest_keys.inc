#ifndef FAEST_KEYS_INC
#define FAEST_KEYS_INC

// SETH key generation, packing and witness computation. See faest_keys.hpp for the formats.

#include <array>
#include <cstring>

#include "constants.hpp"
#include "faest_keys.hpp"
#include "hash.hpp"
#include "parameters.hpp"
#include "seth_sep.hpp"
#include "util.hpp"

namespace faest
{

namespace seth_keys_detail
{

// Domain separators for the SHAKE expansions (distinct from FAEST's H_0 ... H_4 and 8 + i).
constexpr uint8_t DOMAIN_KEYGEN = 0x20; // seed -> (seed_H, permutation, R)
constexpr uint8_t DOMAIN_H = 0x21;      // seed_H -> A

template <typename P> struct keygen_stream_layout
{
    using OC = P::OWF_CONSTS;
    constexpr static std::size_t H_SEED = P::secpar_bytes;
    constexpr static std::size_t PERM = 8 * (OC::SEP_N - 1); // one 64-bit draw per step
    constexpr static std::size_t R = OC::SEP_KP * OC::SEP_K;  // one byte per GF(2^m) entry
    constexpr static std::size_t TOTAL = H_SEED + PERM + R;
};

template <typename P> void expand_keygen_stream(uint8_t* out, const uint8_t* seed)
{
    hash_state hasher;
    hasher.init(P::secpar_v);
    hasher.update(seed, P::secpar_bytes);
    hasher.update_byte(DOMAIN_KEYGEN);
    hasher.finalize(out, keygen_stream_layout<P>::TOTAL);
}

// 0xff if a == b, else 0x00, without branches.
inline uint8_t ct_eq_mask(std::size_t a, std::size_t b)
{
    const uint64_t x = static_cast<uint64_t>(a ^ b);
    return static_cast<uint8_t>(0 - ((x - 1) >> 63 & (~x >> 63)));
}

inline uint16_t ct_eq_mask16(std::size_t a, std::size_t b)
{
    return static_cast<uint16_t>(0 - static_cast<uint16_t>(ct_eq_mask(a, b) & 1));
}

// Uniform random permutation by Fisher-Yates, in constant time with respect to the secret
// randomness: indices are drawn with a 64-bit multiply-high (statistical distance <= n / 2^64
// per draw from uniform) and swaps scan all candidates.
// I should switch to Sorting-Network approach using DJBsort
template <std::size_t N> void sample_permutation(uint8_t* pos, const uint8_t* randomness)
{
    static_assert(N <= 256);
    for (std::size_t i = 0; i < N; ++i)
        pos[i] = static_cast<uint8_t>(i);
    for (std::size_t i = N - 1; i > 0; --i)
    {
        uint64_t r;
        std::memcpy(&r, randomness + 8 * (N - 1 - i), sizeof(r));
        const std::size_t j =
            static_cast<std::size_t>((static_cast<unsigned __int128>(r) * (i + 1)) >> 64);
        for (std::size_t t = 0; t <= i; ++t)
        {
            const uint8_t m = ct_eq_mask(t, j);
            const uint8_t d = static_cast<uint8_t>((pos[i] ^ pos[t]) & m);
            pos[i] ^= d;
            pos[t] ^= d;
        }
    }
}

// H = [A | I_{n-k}] with A expanded from seed_H.
template <typename P> void expand_H(public_key<P>* pk)
{
    using OC = P::OWF_CONSTS;
    constexpr std::size_t N = OC::SEP_N, K = OC::SEP_K, M = OC::SEP_M;
    constexpr uint8_t mask = (1u << M) - 1;

    std::array<uint8_t, (N - K) * K> a;
    hash_state hasher;
    hasher.init(P::secpar_v);
    hasher.update(pk->H_seed, P::secpar_bytes);
    hasher.update_byte(DOMAIN_H);
    hasher.finalize(a.data(), a.size());

    for (std::size_t b = 0; b < N - K; ++b)
    {
        for (std::size_t l = 0; l < K; ++l)
            pk->H[b][l] = a[b * K + l] & mask;
        for (std::size_t l = K; l < N; ++l)
            pk->H[b][l] = (l - K == b) ? 1 : 0;
    }
}

template <std::size_t M> uint8_t gf2m_inv(uint8_t a)
{
    for (unsigned b = 1; b < (1u << M); ++b)
        if (gf2m_mul<M>(a, static_cast<uint8_t>(b)) == 1)
            return static_cast<uint8_t>(b);
    return 0; // a == 0
}

// Bit packing of GF(2^m) entries, m bits each, little endian.
template <std::size_t M> void put_bits(uint8_t* out, std::size_t idx, uint8_t v)
{
    const std::size_t bit = idx * M;
    for (std::size_t t = 0; t < M; ++t)
        if ((v >> t) & 1)
            out[(bit + t) / 8] |= static_cast<uint8_t>(1u << ((bit + t) % 8));
}

template <std::size_t M> uint8_t get_bits(const uint8_t* in, std::size_t idx)
{
    const std::size_t bit = idx * M;
    uint8_t v = 0;
    for (std::size_t t = 0; t < M; ++t)
        v |= static_cast<uint8_t>(((in[(bit + t) / 8] >> ((bit + t) % 8)) & 1) << t);
    return v;
}

} // namespace seth_keys_detail

template <typename P> void faest_pack_public_key(uint8_t* packed, const public_key<P>* unpacked)
{
    using OC = P::OWF_CONSTS;
    constexpr std::size_t N = OC::SEP_N, KP = OC::SEP_KP, M = OC::SEP_M;
    std::memcpy(packed, unpacked->H_seed, P::secpar_bytes);
    uint8_t* b = packed + P::secpar_bytes;
    std::memset(b, 0, SETH_GPRIME_PACKED_BYTES<P>);
    for (std::size_t a = 0; a < KP; ++a)
        for (std::size_t l = KP; l < N; ++l)
            seth_keys_detail::put_bits<M>(b, a * (N - KP) + (l - KP), unpacked->G[a][l]);
}

template <typename P> void faest_unpack_public_key(public_key<P>* unpacked, const uint8_t* packed)
{
    using OC = P::OWF_CONSTS;
    constexpr std::size_t N = OC::SEP_N, KP = OC::SEP_KP, M = OC::SEP_M;
    std::memcpy(unpacked->H_seed, packed, P::secpar_bytes);
    seth_keys_detail::expand_H<P>(unpacked);
    const uint8_t* b = packed + P::secpar_bytes;
    for (std::size_t a = 0; a < KP; ++a)
    {
        for (std::size_t l = 0; l < KP; ++l)
            unpacked->G[a][l] = (a == l) ? 1 : 0;
        for (std::size_t l = KP; l < N; ++l)
            unpacked->G[a][l] = seth_keys_detail::get_bits<M>(b, a * (N - KP) + (l - KP));
    }
}

template <typename P> bool faest_compute_witness(secret_key<P>* sk)
{
    using OC = P::OWF_CONSTS;
    constexpr std::size_t N = OC::SEP_N;
    uint8_t* w = reinterpret_cast<uint8_t*>(sk->witness);
    std::memset(w, 0, sizeof(sk->witness));
    for (std::size_t i = 0; i < N; ++i)
    {
        // Constant-time table lookup of the encoding of pos[i].
        uint16_t word = 0;
        for (std::size_t p = 0; p < N; ++p)
            word |= static_cast<uint16_t>(seth_keys_detail::ct_eq_mask16(sk->pos[i], p) &
                                          seth_encode_position(p));
        for (std::size_t j = 0; j < SETH_ROW_BITS; ++j)
        {
            const std::size_t bit = SETH_ROW_BITS * i + j;
            w[bit / 8] |= static_cast<uint8_t>(((word >> j) & 1u) << (bit % 8));
        }
    }
    return true;
}

template <typename P> bool faest_unpack_secret_key(secret_key<P>* unpacked, const uint8_t* packed)
{
    using L = seth_keys_detail::keygen_stream_layout<P>;
    std::memcpy(&unpacked->sk, packed, P::secpar_bytes);
    faest_unpack_public_key<P>(&unpacked->pk, packed + P::secpar_bytes);

    std::array<uint8_t, L::TOTAL> stream;
    seth_keys_detail::expand_keygen_stream<P>(stream.data(), packed);
    seth_keys_detail::sample_permutation<P::OWF_CONSTS::SEP_N>(unpacked->pos,
                                                               stream.data() + L::H_SEED);
    return faest_compute_witness<P>(unpacked);
}

template <typename P>
bool faest_unpack_sk_and_get_pubkey(uint8_t* pk_packed, const uint8_t* sk_packed, secret_key<P>* sk)
{
    if (!faest_unpack_secret_key<P>(sk, sk_packed))
        return false;
    std::memcpy(pk_packed, sk_packed + P::secpar_bytes, FAEST_PUBLIC_KEY_BYTES<P>);
    return true;
}

template <typename P> bool seth_keygen(uint8_t* pk_packed, uint8_t* sk_packed, const uint8_t* seed)
{
    using OC = P::OWF_CONSTS;
    using L = seth_keys_detail::keygen_stream_layout<P>;
    constexpr std::size_t N = OC::SEP_N, K = OC::SEP_K, KP = OC::SEP_KP, M = OC::SEP_M;
    constexpr uint8_t mask = (1u << M) - 1;

    std::array<uint8_t, L::TOTAL> stream;
    seth_keys_detail::expand_keygen_stream<P>(stream.data(), seed);

    public_key<P> pk;
    std::memcpy(pk.H_seed, stream.data(), P::secpar_bytes);
    seth_keys_detail::expand_H<P>(&pk);

    uint8_t pos[N];
    seth_keys_detail::sample_permutation<N>(pos, stream.data() + L::H_SEED);

    // Gbar = R [I_k | A^T]: Gbar[a][l] = R[a][l] for l < k, sum_j R[a][j] A[l-k][j] for l >= k.
    const uint8_t* r = stream.data() + L::H_SEED + L::PERM;
    std::array<std::array<uint8_t, N>, KP> gbar;
    for (std::size_t a = 0; a < KP; ++a)
    {
        for (std::size_t l = 0; l < K; ++l)
            gbar[a][l] = r[a * K + l] & mask;
        for (std::size_t l = K; l < N; ++l)
        {
            uint8_t acc = 0;
            for (std::size_t j = 0; j < K; ++j)
                acc ^= gf2m_mul<M>(gbar[a][j], pk.H[l - K][j]);
            gbar[a][l] = acc;
        }
    }

    // G' = Gbar P^{-1}: G'[a][i] = Gbar[a][pos[i]]. (Key generation only; not constant time.)
    for (std::size_t a = 0; a < KP; ++a)
        for (std::size_t i = 0; i < N; ++i)
            pk.G[a][i] = gbar[a][pos[i]];

    // Systematic form [I_{k'} | B] by Gauss-Jordan on the first k' columns.
    for (std::size_t c = 0; c < KP; ++c)
    {
        std::size_t p = c;
        while (p < KP && pk.G[p][c] == 0)
            ++p;
        if (p == KP)
            return false; // first k' columns singular: reject this seed
        if (p != c)
            for (std::size_t l = 0; l < N; ++l)
                std::swap(pk.G[p][l], pk.G[c][l]);
        const uint8_t inv = seth_keys_detail::gf2m_inv<M>(pk.G[c][c]);
        for (std::size_t l = 0; l < N; ++l)
            pk.G[c][l] = gf2m_mul<M>(pk.G[c][l], inv);
        for (std::size_t q = 0; q < KP; ++q)
            if (q != c && pk.G[q][c])
            {
                const uint8_t f = pk.G[q][c];
                for (std::size_t l = 0; l < N; ++l)
                    pk.G[q][l] ^= gf2m_mul<M>(f, pk.G[c][l]);
            }
    }

#ifndef NDEBUG
    // Sanity check: G' P H^T = 0, i.e. sum_i G'[a][i] H[b][pos[i]] = 0.
    for (std::size_t a = 0; a < KP; ++a)
        for (std::size_t b = 0; b < N - K; ++b)
        {
            uint8_t acc = 0;
            for (std::size_t i = 0; i < N; ++i)
                acc ^= gf2m_mul<M>(pk.G[a][i], pk.H[b][pos[i]]);
            FAEST_ASSERT(acc == 0);
        }
#endif

    faest_pack_public_key<P>(pk_packed, &pk);
    std::memcpy(sk_packed, seed, P::secpar_bytes);
    std::memcpy(sk_packed + P::secpar_bytes, pk_packed, FAEST_PUBLIC_KEY_BYTES<P>);
    return true;
}

} // namespace faest

#endif
