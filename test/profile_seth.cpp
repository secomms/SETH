// Phase profile of SETH signing and verification (see seth_profile.hpp).
//
// Built with SETH_PROFILE defined and from sources, NOT linked against libfaest (whose
// uninstrumented faest_sign/faest_verify would clash with the instrumented ones here).
//
//   ./build/test/profile_seth [iterations] [parameter-set-name]
//   e.g. taskset -c 2 ./build/test/profile_seth 200 seth_4_74_s
//
// Prints, per parameter set, the average cycles of every phase and its share of the total, and
// grinding statistics per signature.

#ifndef SETH_PROFILE
#error "build with -DSETH_PROFILE"
#endif

#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <x86intrin.h>

#include "api.hpp"
#include "faest.inc"
#include "owf_proof.inc"
#include "small_vole.inc"
#include "vole_commit.inc"

using namespace faest;
namespace sp = faest::seth_prof;

template <typename P> static void profile(const char* name, int iters)
{
    using FS = faest_scheme<P>;
    std::array<uint8_t, FS::CRYPTO_PUBLICKEYBYTES> pk;
    std::array<uint8_t, FS::CRYPTO_SECRETKEYBYTES> sk;
    std::array<uint8_t, 32> msg{};
    std::vector<uint8_t> sm(msg.size() + FS::CRYPTO_BYTES), m(sm.size());
    unsigned long long smlen, mlen;

    FS::crypto_sign_keypair(pk.data(), sk.data());
    // Warm up caches and branch predictors.
    for (int i = 0; i < 3; ++i)
    {
        FS::crypto_sign(sm.data(), &smlen, msg.data(), msg.size(), sk.data());
        FS::crypto_sign_open(m.data(), &mlen, sm.data(), smlen, pk.data());
    }

    sp::global() = sp::state{};
    uint64_t keygen = 0;
    for (int i = 0; i < iters; ++i)
    {
        msg[0] = static_cast<uint8_t>(i);
        const uint64_t t0 = __rdtsc();
        FS::crypto_sign_keypair(pk.data(), sk.data());
        keygen += __rdtsc() - t0;
        FS::crypto_sign(sm.data(), &smlen, msg.data(), msg.size(), sk.data());
        if (FS::crypto_sign_open(m.data(), &mlen, sm.data(), smlen, pk.data()) != 0)
        {
            std::printf("%s: verification failed\n", name);
            std::exit(1);
        }
    }
    const auto& g = sp::global();

    std::printf("\n== %s  (%d signatures, average cycles per operation)\n", name, iters);
    std::printf("  %-26s %10.3f Mcyc\n", "keygen", keygen / 1e6 / iters);
    for (unsigned p = 0; p < sp::NUM_PHASES; ++p)
    {
        const unsigned total = p < sp::VERIFY_TOTAL ? sp::SIGN_TOTAL : sp::VERIFY_TOTAL;
        const double c = static_cast<double>(g.cycles[p]) / iters;
        if (p == sp::SIGN_TOTAL || p == sp::VERIFY_TOTAL)
            std::printf("  %-26s %10.3f Mcyc\n", sp::phase_name(p), c / 1e6);
        else
            std::printf("  %-26s %10.3f Mcyc  %5.1f%%\n", sp::phase_name(p), c / 1e6,
                        100.0 * g.cycles[p] / static_cast<double>(g.cycles[total]));
    }
    // Phases not covered by a named region (hashing of challenges, allocation, copies).
    uint64_t sign_named = 0, verify_named = 0;
    for (unsigned p = sp::SIGN_TOTAL + 1; p < sp::VERIFY_TOTAL; ++p)
        sign_named += g.cycles[p];
    for (unsigned p = sp::VERIFY_TOTAL + 1; p < sp::NUM_PHASES; ++p)
        verify_named += g.cycles[p];
    std::printf("  %-26s %10.3f Mcyc  %5.1f%%\n", "sign: other",
                (g.cycles[sp::SIGN_TOTAL] - sign_named) / 1e6 / iters,
                100.0 * (g.cycles[sp::SIGN_TOTAL] - sign_named) / g.cycles[sp::SIGN_TOTAL]);
    std::printf("  %-26s %10.3f Mcyc  %5.1f%%\n", "verify: other",
                (g.cycles[sp::VERIFY_TOTAL] - verify_named) / 1e6 / iters,
                100.0 * (g.cycles[sp::VERIFY_TOTAL] - verify_named) / g.cycles[sp::VERIFY_TOTAL]);
    // Counters, per signature (the warm-up was excluded by the reset).
    for (unsigned c = 0; c < sp::NUM_COUNTERS; ++c)
        std::printf("  %-34s %10.2f per signature\n", sp::counter_name(c),
                    static_cast<double>(g.counts[c]) / iters);
}

template <typename P> static bool run_if(const char* want, const char* name, int iters)
{
    if (want && std::strcmp(want, name) != 0)
        return false;
    profile<P>(name, iters);
    return true;
}

int main(int argc, char** argv)
{
    const int iters = argc > 1 ? std::atoi(argv[1]) : 50;
    const char* want = argc > 2 ? argv[2] : nullptr;
    bool any = false;
    any |= run_if<seth::seth_4_74_s>(want, "seth_4_74_s", iters);
    any |= run_if<seth::seth_2_95_s>(want, "seth_2_95_s", iters);
    any |= run_if<seth::seth_2_86_s>(want, "seth_2_86_s", iters);
    any |= run_if<seth::seth_2_78_s>(want, "seth_2_78_s", iters);
    any |= run_if<seth::seth_2_76_s>(want, "seth_2_76_s", iters);
    any |= run_if<seth::seth_4_74_f>(want, "seth_4_74_f", iters);
    any |= run_if<seth::seth_2_95_f>(want, "seth_2_95_f", iters);
    any |= run_if<seth::seth_2_86_f>(want, "seth_2_86_f", iters);
    any |= run_if<seth::seth_2_78_f>(want, "seth_2_78_f", iters);
    any |= run_if<seth::seth_2_76_f>(want, "seth_2_76_f", iters);
    if (!any)
    {
        std::printf("unknown parameter set %s\n", want);
        return 1;
    }
    return 0;
}
