// Tests for the constant-time sorting network and the permutation sampler (seth_sort.hpp).
//
// - ct_sort_u63 sorts correctly (against std::sort) for many lengths, including duplicates and
//   the SETH code lengths
// - seth_permutation_from_keys returns a permutation, ordered by key, and rejects equal keys
// - the resulting permutation is uniform (chi-square over all orderings for N = 4 and N = 5)

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <numeric>
#include <random>
#include <vector>

#include "seth_sort.hpp"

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

static std::mt19937_64 rng(77);

template <std::size_t N> static void test_sort()
{
    for (int trial = 0; trial < 300; ++trial)
    {
        std::array<uint64_t, N> x, y;
        // Mix of full-range values, small values (many duplicates) and the extremes.
        for (auto& v : x)
        {
            switch (rng() % 3)
            {
            case 0: v = rng() >> 1; break;
            case 1: v = rng() % 4; break;
            default: v = (rng() & 1) ? 0 : (UINT64_MAX >> 1); break;
            }
        }
        y = x;
        ct_sort_u63<N>(x.data());
        std::sort(y.begin(), y.end());
        CHECK(x == y, "ct_sort_u63<%zu> differs from std::sort", N);
    }
}

template <std::size_t... Ns> static void test_sorts(std::index_sequence<Ns...>)
{
    (test_sort<Ns + 1>(), ...);
}

template <std::size_t N> static void test_permutation_from_keys()
{
    for (int trial = 0; trial < 200; ++trial)
    {
        std::array<uint8_t, SETH_PERM_KEY_BYTES * N> rnd;
        for (auto& b : rnd)
            b = static_cast<uint8_t>(rng());
        std::array<uint8_t, N> pos;
        const bool ok = seth_permutation_from_keys<N>(pos.data(), rnd.data());
        CHECK(ok, "N=%zu: spurious collision", N);
        if (!ok)
            continue;

        // A permutation of [0, N) ...
        std::array<bool, N> seen{};
        for (auto p : pos)
        {
            CHECK(p < N && !seen[p], "N=%zu: not a permutation", N);
            if (p < N)
                seen[p] = true;
        }
        // ... ordered by key.
        auto key = [&](std::size_t i)
        {
            uint64_t w;
            std::memcpy(&w, rnd.data() + SETH_PERM_KEY_BYTES * i, sizeof(w));
            return w >> (64 - SETH_PERM_KEY_BITS);
        };
        for (std::size_t i = 0; i + 1 < N; ++i)
            CHECK(key(pos[i]) < key(pos[i + 1]), "N=%zu: not ordered by key", N);
    }

    // Equal keys anywhere (not only adjacent in the input) must be rejected.
    for (int trial = 0; trial < 100; ++trial)
    {
        std::array<uint8_t, SETH_PERM_KEY_BYTES * N> rnd;
        for (auto& b : rnd)
            b = static_cast<uint8_t>(rng());
        const std::size_t i = rng() % N;
        std::size_t j = rng() % N;
        if (j == i)
            j = (i + 1) % N;
        // Same key: copy the top SETH_PERM_KEY_BITS bits; the low bits are ignored anyway.
        std::memcpy(rnd.data() + SETH_PERM_KEY_BYTES * j, rnd.data() + SETH_PERM_KEY_BYTES * i,
                    SETH_PERM_KEY_BYTES);
        rnd[SETH_PERM_KEY_BYTES * j] ^= 0x01; // differ only below the key bits
        std::array<uint8_t, N> pos;
        CHECK(!seth_permutation_from_keys<N>(pos.data(), rnd.data()),
              "N=%zu: equal keys not rejected", N);
    }
}

// Chi-square test over all N! orderings.
template <std::size_t N> static void test_uniformity(std::size_t samples, double threshold)
{
    std::size_t fact = 1;
    for (std::size_t i = 2; i <= N; ++i)
        fact *= i;
    std::vector<std::size_t> counts(fact, 0);
    std::size_t rejected = 0;
    for (std::size_t s = 0; s < samples; ++s)
    {
        std::array<uint8_t, SETH_PERM_KEY_BYTES * N> rnd;
        for (auto& b : rnd)
            b = static_cast<uint8_t>(rng());
        std::array<uint8_t, N> pos;
        if (!seth_permutation_from_keys<N>(pos.data(), rnd.data()))
        {
            ++rejected;
            continue;
        }
        // Lehmer code -> index in [0, N!).
        std::size_t idx = 0;
        for (std::size_t i = 0; i < N; ++i)
        {
            std::size_t smaller = 0;
            for (std::size_t j = i + 1; j < N; ++j)
                smaller += pos[j] < pos[i];
            idx = idx * (N - i) + smaller;
        }
        ++counts[idx];
    }
    const double expected = static_cast<double>(samples - rejected) / fact;
    double chi2 = 0;
    for (auto c : counts)
        chi2 += (c - expected) * (c - expected) / expected;
    std::printf("uniformity N=%zu: %zu orderings, chi2 = %.1f (df %zu, threshold %.1f)\n", N, fact,
                chi2, fact - 1, threshold);
    CHECK(chi2 < threshold, "N=%zu: permutation not uniform (chi2 %.1f)", N, chi2);
}

int main()
{
    test_sorts(std::make_index_sequence<100>{}); // N = 1 .. 100
    test_sort<128>();
    test_sort<255>();

    test_permutation_from_keys<2>();
    test_permutation_from_keys<17>();
    test_permutation_from_keys<74>();
    test_permutation_from_keys<76>();
    test_permutation_from_keys<78>();
    test_permutation_from_keys<86>();
    test_permutation_from_keys<95>();

    // Thresholds: chi-square 99.99% quantiles for 23 and 119 degrees of freedom.
    test_uniformity<4>(240000, 59.7);
    test_uniformity<5>(600000, 183.0);

    std::printf(failures ? "%d check(s) FAILED\n" : "all checks passed\n", failures);
    return failures ? 1 : 0;
}
