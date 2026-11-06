// Cycle counts (median) for SETH key generation, signing and verification.
// Run on an idle machine with frequency scaling / turbo disabled for stable numbers, e.g.
//   taskset -c 2 ./build/test/bench_seth 200

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <vector>
#include <x86intrin.h>

#include "api.hpp"
#include "parameters.hpp"

using namespace faest;

template <typename P> static void bench(const char* name, int iters)
{
    using FS = faest_scheme<P>;
    std::array<uint8_t, FS::CRYPTO_PUBLICKEYBYTES> pk;
    std::array<uint8_t, FS::CRYPTO_SECRETKEYBYTES> sk;
    std::array<uint8_t, 32> msg{};
    std::vector<uint8_t> sm(msg.size() + FS::CRYPTO_BYTES), m(sm.size());
    unsigned long long smlen, mlen;
    std::vector<unsigned long long> tk(iters), ts(iters), tv(iters);

    for (int i = 0; i < iters; ++i)
    {
        auto t0 = __rdtsc();
        FS::crypto_sign_keypair(pk.data(), sk.data());
        auto t1 = __rdtsc();
        FS::crypto_sign(sm.data(), &smlen, msg.data(), msg.size(), sk.data());
        auto t2 = __rdtsc();
        if (FS::crypto_sign_open(m.data(), &mlen, sm.data(), smlen, pk.data()) != 0)
        {
            std::printf("%s: verification failed\n", name);
            std::exit(1);
        }
        auto t3 = __rdtsc();
        tk[i] = t1 - t0;
        ts[i] = t2 - t1;
        tv[i] = t3 - t2;
    }
    auto med = [](std::vector<unsigned long long>& v)
    {
        std::sort(v.begin(), v.end());
        return v[v.size() / 2];
    };
    std::printf("%-12s sig %5llu B  pk %4llu B   keygen %8.3f Mcyc   sign %7.2f Mcyc   "
                "verify %7.2f Mcyc\n",
                name, FS::CRYPTO_BYTES, FS::CRYPTO_PUBLICKEYBYTES, med(tk) / 1e6, med(ts) / 1e6,
                med(tv) / 1e6);
}

int main(int argc, char** argv)
{
    const int iters = argc > 1 ? std::atoi(argv[1]) : 50;
    bench<seth::seth_4_74_s>("seth_4_74_s", iters);
    bench<seth::seth_2_95_s>("seth_2_95_s", iters);
    bench<seth::seth_2_86_s>("seth_2_86_s", iters);
    bench<seth::seth_2_78_s>("seth_2_78_s", iters);
    bench<seth::seth_2_76_s>("seth_2_76_s", iters);
    bench<seth::seth_4_74_f>("seth_4_74_f", iters);
    bench<seth::seth_2_95_f>("seth_2_95_f", iters);
    bench<seth::seth_2_86_f>("seth_2_86_f", iters);
    bench<seth::seth_2_78_f>("seth_2_78_f", iters);
    bench<seth::seth_2_76_f>("seth_2_76_f", iters);
    return 0;
}
