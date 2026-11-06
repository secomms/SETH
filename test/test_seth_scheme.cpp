// End-to-end test of the SETH signature scheme on top of FAEST's VOLEitH machinery.
//
// For every SETH parameter set: deterministic key generation, sign/verify round trips through
// the NIST API, rejection of modified signatures, messages and public keys, and the signature
// size against the paper's formula (17).

#include <array>
#include <cstdio>
#include <cstring>
#include <random>
#include <string>
#include <vector>

#include "api.hpp"
#include "faest_keys.hpp"
#include "parameters.hpp"

using namespace faest;

static int failures = 0;
#define CHECK(cond, ...)                                                                           \
    do                                                                                             \
    {                                                                                              \
        if (!(cond))                                                                               \
        {                                                                                          \
            ++failures;                                                                            \
            std::printf("FAIL %s:%d: ", __FILE__, __LINE__);                                       \
            std::printf(__VA_ARGS__);                                                              \
            std::printf("\n");                                                                     \
        }                                                                                          \
    } while (0)

static std::mt19937_64 rng(4242);

// Paper formula (17), in bits: lambda (iv) + 2 lambda tau + lambda T_open (decom_I)
//   + tau * l_VOLE (t, NIZK output, e, u~) + tau r + w_grind (ch3) + 32 (ctr),
// with l_VOLE = l + d lambda + 16 as in the paper. Reported for comparison only: the
// implementation's exact layout differs slightly (FAEST stores the challenge as lambda bits,
// pads the witness to whole bytes, and stores the VOLE-check output as lambda + 16 bits once).
template <typename P> static double paper_size_bytes()
{
    using OC = P::OWF_CONSTS;
    constexpr double lambda = 128;
    const double l = static_cast<double>(OC::WITNESS_BITS_UNPADDED);
    const double l_vole = l + 3 * lambda + 16;
    const double r = static_cast<double>(P::delta_bits_v) / P::tau_v;
    const double t_open = static_cast<double>(P::bavc_t::OPEN_SIZE -
                                              P::tau_v * P::leaf_hash_t::hash_len) /
                          (lambda / 8);
    const double bits = lambda + 2 * lambda * P::tau_v + lambda * t_open + P::tau_v * l_vole +
                        P::tau_v * r + static_cast<double>(P::grinding_bits_v) + 32;
    return bits / 8;
}

template <typename P> static void test_params(const char* name, int rounds)
{
    using FS = faest_scheme<P>;
    using OC = P::OWF_CONSTS;

    // Deterministic key generation from a seed.
    std::array<uint8_t, P::secpar_bytes> seed;
    std::array<uint8_t, FS::CRYPTO_PUBLICKEYBYTES> pk1, pk2;
    std::array<uint8_t, FS::CRYPTO_SECRETKEYBYTES> sk1, sk2;
    int rejected_seeds = 0;
    do
    {
        for (auto& b : seed)
            b = static_cast<uint8_t>(rng());
        if (!seth_keygen<P>(pk1.data(), sk1.data(), seed.data()))
        {
            ++rejected_seeds;
            continue;
        }
        break;
    } while (true);
    CHECK(seth_keygen<P>(pk2.data(), sk2.data(), seed.data()), "%s: keygen not deterministic",
          name);
    CHECK(pk1 == pk2 && sk1 == sk2, "%s: keygen not deterministic", name);

    // Pack/unpack of the public key round-trips.
    {
        public_key<P> pk;
        faest_unpack_public_key<P>(&pk, pk1.data());
        std::array<uint8_t, FS::CRYPTO_PUBLICKEYBYTES> repacked;
        faest_pack_public_key<P>(repacked.data(), &pk);
        CHECK(repacked == pk1, "%s: public key pack/unpack mismatch", name);
    }

    for (int round = 0; round < rounds; ++round)
    {
        std::array<uint8_t, FS::CRYPTO_PUBLICKEYBYTES> pk;
        std::array<uint8_t, FS::CRYPTO_SECRETKEYBYTES> sk;
        FS::crypto_sign_keypair(pk.data(), sk.data());

        const std::string msg = "SETH test message " + std::to_string(round);
        std::vector<uint8_t> sm(msg.size() + FS::CRYPTO_BYTES);
        unsigned long long smlen = 0;
        CHECK(FS::crypto_sign(sm.data(), &smlen, reinterpret_cast<const uint8_t*>(msg.data()),
                              msg.size(), sk.data()) == 0,
              "%s: sign failed", name);
        CHECK(smlen == sm.size(), "%s: wrong signed-message length", name);

        std::vector<uint8_t> m(sm.size());
        unsigned long long mlen = 0;
        CHECK(FS::crypto_sign_open(m.data(), &mlen, sm.data(), smlen, pk.data()) == 0,
              "%s round %d: valid signature rejected", name, round);
        CHECK(mlen == msg.size() && std::memcmp(m.data(), msg.data(), mlen) == 0,
              "%s: opened message differs", name);

        // Any flipped bit in the signature must be rejected (sample of positions, always
        // including the first and last byte).
        for (int t = 0; t < 24; ++t)
        {
            std::size_t idx = msg.size() + (t == 0 ? 0
                                            : t == 1 ? FS::CRYPTO_BYTES - 1
                                                     : rng() % FS::CRYPTO_BYTES);
            // The last byte of the signature holds the high bits of the grinding counter, which
            // are zero in practice; flipping one is still a different (invalid) counter.
            auto bad = sm;
            bad[idx] ^= static_cast<uint8_t>(1u << (rng() % 8));
            CHECK(FS::crypto_sign_open(m.data(), &mlen, bad.data(), smlen, pk.data()) != 0,
                  "%s: modified signature (byte %zu) accepted", name, idx - msg.size());
        }

        // Modified message.
        {
            auto bad = sm;
            bad[0] ^= 1;
            CHECK(FS::crypto_sign_open(m.data(), &mlen, bad.data(), smlen, pk.data()) != 0,
                  "%s: modified message accepted", name);
        }
        // Another key pair's public key.
        {
            std::array<uint8_t, FS::CRYPTO_PUBLICKEYBYTES> pk_other;
            std::array<uint8_t, FS::CRYPTO_SECRETKEYBYTES> sk_other;
            FS::crypto_sign_keypair(pk_other.data(), sk_other.data());
            CHECK(FS::crypto_sign_open(m.data(), &mlen, sm.data(), smlen, pk_other.data()) != 0,
                  "%s: signature accepted under another public key", name);
        }
        // Modified public key (one bit of G', one bit of seed_H).
        {
            auto bad_pk = pk;
            bad_pk[P::secpar_bytes] ^= 1;
            CHECK(FS::crypto_sign_open(m.data(), &mlen, sm.data(), smlen, bad_pk.data()) != 0,
                  "%s: signature accepted under modified G'", name);
            bad_pk = pk;
            bad_pk[0] ^= 1;
            CHECK(FS::crypto_sign_open(m.data(), &mlen, sm.data(), smlen, bad_pk.data()) != 0,
                  "%s: signature accepted under modified seed_H", name);
        }
    }

    std::printf("%-12s n=%-3zu k=%-3zu k'=%-3zu m=%zu tau=%-2zu |Delta|=%zu w=%-2zu  pk=%4llu B  "
                "sk=%4llu B  sig=%5llu B  (paper formula %.2f B)  constraints=%zu  "
                "rejected seeds=%d\n",
                name, OC::SEP_N, OC::SEP_K, OC::SEP_KP, OC::SEP_M, P::tau_v, P::delta_bits_v,
                P::grinding_bits_v, FS::CRYPTO_PUBLICKEYBYTES, FS::CRYPTO_SECRETKEYBYTES,
                FS::CRYPTO_BYTES, paper_size_bytes<P>(), OC::OWF_NUM_CONSTRAINTS,
                rejected_seeds);
}

int main()
{
    const int rounds = 3;
    test_params<seth::seth_4_74_s>("seth_4_74_s", rounds);
    test_params<seth::seth_2_95_s>("seth_2_95_s", rounds);
    test_params<seth::seth_2_86_s>("seth_2_86_s", rounds);
    test_params<seth::seth_2_78_s>("seth_2_78_s", rounds);
    test_params<seth::seth_2_76_s>("seth_2_76_s", rounds);
    test_params<seth::seth_4_74_f>("seth_4_74_f", rounds);
    test_params<seth::seth_2_95_f>("seth_2_95_f", rounds);
    test_params<seth::seth_2_86_f>("seth_2_86_f", rounds);
    test_params<seth::seth_2_78_f>("seth_2_78_f", rounds);
    test_params<seth::seth_2_76_f>("seth_2_76_f", rounds);

    if (failures)
    {
        std::printf("%d check(s) FAILED\n", failures);
        return 1;
    }
    std::printf("all checks passed\n");
    return 0;
}
