// Checks that the SETH verifier enforces the extra grinding bits (seth_parameter_set's
// EXTRA_GRIND_BITS), which FAEST's own grinding does not cover.
//
// P_no_extra is seth_4_74_s without the 3 extra bits (same keys, same signature format). Its
// signatures have uniformly random extra bits, so the real verifier must reject about 7/8 of
// them, and every one it accepts must have the extra bits zero. Conversely, real signatures
// must verify under P_no_extra, whose check is a subset.

#include <array>
#include <cstdio>
#include <cstring>
#include <random>

#include "api.hpp"
#include "faest.inc"
#include "owf_proof.inc"
#include "small_vole.inc"
#include "vole_commit.inc"

using namespace faest;

using P_real = seth::seth_4_74_s;
using P_no_extra = seth_parameter_set<SEP_CONSTANTS<74, 36, 3, 4>, secpar::s128, 11, 7, 0, 102,
                                      leaf_hash::aes_ctr>;

static_assert(FAEST_SIGNATURE_BYTES<P_real> == FAEST_SIGNATURE_BYTES<P_no_extra>);
static_assert(FAEST_SECRET_KEY_BYTES<P_real> == FAEST_SECRET_KEY_BYTES<P_no_extra>);
static_assert(P_real::extra_grind_bits_v == 2 && P_no_extra::extra_grind_bits_v == 0);

int main()
{
    using FS = faest_scheme<P_real>;
    std::array<uint8_t, FS::CRYPTO_PUBLICKEYBYTES> pk;
    std::array<uint8_t, FS::CRYPTO_SECRETKEYBYTES> sk;
    FS::crypto_sign_keypair(pk.data(), sk.data());

    const uint8_t msg[] = "grinding";
    std::array<uint8_t, FAEST_SIGNATURE_BYTES<P_real>> sig;

    int failures = 0;
    const int trials = 40;
    int accepted = 0;
    for (int i = 0; i < trials; ++i)
    {
        uint8_t rnd[16];
        rand_bytes(rnd, sizeof(rnd));
        faest_sign<P_no_extra>(sig.data(), msg, sizeof(msg), sk.data(), rnd, sizeof(rnd));
        if (!faest_verify<P_no_extra>(sig.data(), msg, sizeof(msg), pk.data()))
        {
            std::printf("FAIL: signature without extra grinding does not verify without it\n");
            ++failures;
        }
        accepted += faest_verify<P_real>(sig.data(), msg, sizeof(msg), pk.data());
    }
    // Expected 40/8 = 5 accepted; P(accepted >= 15) is about 1e-5.
    std::printf("signatures without extra grinding accepted by the real verifier: %d/%d "
                "(expected about %d)\n",
                accepted, trials, trials / 8);
    if (accepted >= 15)
    {
        std::printf("FAIL: the verifier does not enforce the extra grinding bits\n");
        ++failures;
    }

    for (int i = 0; i < 8; ++i)
    {
        uint8_t rnd[16];
        rand_bytes(rnd, sizeof(rnd));
        faest_sign<P_real>(sig.data(), msg, sizeof(msg), sk.data(), rnd, sizeof(rnd));
        if (!faest_verify<P_real>(sig.data(), msg, sizeof(msg), pk.data()) ||
            !faest_verify<P_no_extra>(sig.data(), msg, sizeof(msg), pk.data()))
        {
            std::printf("FAIL: a real signature does not verify\n");
            ++failures;
        }
    }

    std::printf(failures ? "FAILED\n" : "all checks passed\n");
    return failures ? 1 : 0;
}
