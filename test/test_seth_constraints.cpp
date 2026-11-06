// Standalone test for the SETH constraint system (owf_proof.inc + seth_sep.hpp).
//
// Runs FAEST's QuickSilver prover and verifier directly on the SETH constraints, with the VOLE
// correlation simulated (verifier key q = v + u * Delta), so it needs no keys, VOLE commitment
// or signature code.
//
// Build (from the repository root):
//   g++ -std=c++23 -O2 -march=native -I. test/test_seth_constraints.cpp polynomials_constants.cpp
//       -o test_seth_constraints && ./test_seth_constraints
//
// With -DSETH_TEST_CHEATING the prover's internal assertions are disabled so that cheating
// provers (invalid witnesses) can run to the end; the verifier must then reject.

#include "util.hpp"
#ifdef SETH_TEST_CHEATING
#undef FAEST_ASSERT
#define FAEST_ASSERT(x) ((void)0)
#endif

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <vector>

// Records the prover's value of every constraint (see SETH_CONSTRAINT_TRACE in owf_proof.inc).
static std::vector<uint8_t>* g_trace = nullptr;
#define SETH_CONSTRAINT_TRACE(index, value)                                                        \
    do                                                                                             \
    {                                                                                              \
        if (g_trace)                                                                               \
            (*g_trace).at(index) = (value).data & 1;                                               \
    } while (0)

#include "constants.hpp"
#include "owf_proof.inc"
#include "seth_sep.hpp"

using namespace faest;

static std::mt19937_64 rng(20261029);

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

// ---------------------------------------------------------------------------------------------
// Test parameter sets: only what owf_constraints needs.
// ---------------------------------------------------------------------------------------------

template <std::size_t N, std::size_t K, std::size_t KP, std::size_t M> struct test_params
{
    constexpr static secpar secpar_v = secpar::s128;
    using OWF_CONSTS = SEP_CONSTANTS<N, K, KP, M>;
};

namespace faest
{
template <std::size_t N, std::size_t K, std::size_t KP, std::size_t M>
struct public_key<test_params<N, K, KP, M>>
{
    uint8_t G[KP][N];
    uint8_t H[N - K][N];
};
} // namespace faest

// ---------------------------------------------------------------------------------------------
// GF(2^m) helpers and a simplified SEP key generation (paper Algorithm 3).
// ---------------------------------------------------------------------------------------------

template <std::size_t M> static uint8_t gf_inv(uint8_t a)
{
    for (unsigned b = 1; b < (1u << M); ++b)
        if (gf2m_mul<M>(a, static_cast<uint8_t>(b)) == 1)
            return static_cast<uint8_t>(b);
    std::abort();
}

template <std::size_t M> static uint8_t gf_rand() { return rng() & ((1u << M) - 1); }

// Kernel basis of H ((n-k) x n) over GF(2^m); returns false if H does not have full rank.
template <std::size_t N, std::size_t K, std::size_t M>
static bool kernel_basis(const uint8_t (&H)[N - K][N], std::vector<std::array<uint8_t, N>>& basis)
{
    std::vector<std::array<uint8_t, N>> A(N - K);
    for (std::size_t r = 0; r < N - K; ++r)
        for (std::size_t c = 0; c < N; ++c)
            A[r][c] = H[r][c];

    std::vector<std::size_t> pivot_col;
    std::size_t r = 0;
    for (std::size_t c = 0; c < N && r < N - K; ++c)
    {
        std::size_t p = r;
        while (p < N - K && A[p][c] == 0)
            ++p;
        if (p == N - K)
            continue;
        std::swap(A[p], A[r]);
        const uint8_t inv = gf_inv<M>(A[r][c]);
        for (std::size_t j = 0; j < N; ++j)
            A[r][j] = gf2m_mul<M>(A[r][j], inv);
        for (std::size_t q = 0; q < N - K; ++q)
            if (q != r && A[q][c])
            {
                const uint8_t f = A[q][c];
                for (std::size_t j = 0; j < N; ++j)
                    A[q][j] ^= gf2m_mul<M>(f, A[r][j]);
            }
        pivot_col.push_back(c);
        ++r;
    }
    if (r != N - K)
        return false;

    std::vector<bool> is_pivot(N, false);
    for (auto c : pivot_col)
        is_pivot[c] = true;
    basis.clear();
    for (std::size_t f = 0; f < N; ++f)
    {
        if (is_pivot[f])
            continue;
        std::array<uint8_t, N> x{};
        x[f] = 1;
        for (std::size_t q = 0; q < N - K; ++q)
            x[pivot_col[q]] = A[q][f]; // characteristic 2: -a = a
        basis.push_back(x);
    }
    return basis.size() == K;
}

template <typename TP> struct instance
{
    public_key<TP> pk;
    std::vector<std::size_t> pos; // P[i][pos[i]] = 1
};

template <typename TP> static instance<TP> keygen()
{
    using OC = TP::OWF_CONSTS;
    constexpr std::size_t N = OC::SEP_N, K = OC::SEP_K, KP = OC::SEP_KP, M = OC::SEP_M;
    instance<TP> inst;
    std::vector<std::array<uint8_t, N>> basis;
    do
    {
        for (std::size_t b = 0; b < N - K; ++b)
            for (std::size_t l = 0; l < N; ++l)
                inst.pk.H[b][l] = gf_rand<M>();
    } while (!kernel_basis<N, K, M>(inst.pk.H, basis));

    // Gbar: k' random combinations of the kernel basis (rows of a random subcode of C).
    std::vector<std::array<uint8_t, N>> gbar(KP);
    for (std::size_t a = 0; a < KP; ++a)
    {
        gbar[a].fill(0);
        for (std::size_t j = 0; j < K; ++j)
        {
            const uint8_t c = gf_rand<M>();
            for (std::size_t l = 0; l < N; ++l)
                gbar[a][l] ^= gf2m_mul<M>(c, basis[j][l]);
        }
    }

    // Random permutation; G' = Gbar P^{-1}, i.e. G'[a][i] = Gbar[a][pos[i]].
    inst.pos.resize(N);
    for (std::size_t i = 0; i < N; ++i)
        inst.pos[i] = i;
    std::shuffle(inst.pos.begin(), inst.pos.end(), rng);
    for (std::size_t a = 0; a < KP; ++a)
        for (std::size_t i = 0; i < N; ++i)
            inst.pk.G[a][i] = gbar[a][inst.pos[i]];
    return inst;
}

// G' P H^T == 0 in GF(2^m), computed directly (reference for the test).
template <typename TP> static bool is_solution(const public_key<TP>& pk, const std::vector<std::size_t>& pos)
{
    using OC = TP::OWF_CONSTS;
    constexpr std::size_t N = OC::SEP_N, K = OC::SEP_K, KP = OC::SEP_KP, M = OC::SEP_M;
    for (std::size_t a = 0; a < KP; ++a)
        for (std::size_t b = 0; b < N - K; ++b)
        {
            uint8_t acc = 0;
            for (std::size_t i = 0; i < N; ++i)
                acc ^= gf2m_mul<M>(pk.G[a][i], pk.H[b][pos[i]]);
            if (acc)
                return false;
        }
    return true;
}


// Independent plain-bit evaluation of the paper's constraint system (eqs. 12-16), in the order
// owf_constraints adds them. Entry = 1 means the constraint is violated.
template <typename TP>
static std::vector<uint8_t> reference_constraints(const public_key<TP>& pk,
                                                  const std::vector<uint16_t>& words)
{
    using OC = TP::OWF_CONSTS;
    constexpr std::size_t N = OC::SEP_N, K = OC::SEP_K, KP = OC::SEP_KP, M = OC::SEP_M;
    std::vector<uint8_t> out;
    std::vector<std::vector<uint8_t>> z(N, std::vector<uint8_t>(N, 0));
    for (std::size_t i = 0; i < N; ++i)
    {
        const unsigned w = words[i];
        auto bit1 = [&](std::size_t j) { return (w >> j) & 1u; };
        auto bit2 = [&](std::size_t j) { return (w >> (4 + j)) & 1u; };
        // eq. 14
        for (std::size_t a = 0; a < 4; ++a)
            for (std::size_t b = a + 1; b < 4; ++b)
                for (std::size_t c = b + 1; c < 4; ++c)
                    out.push_back(bit1(a) & bit1(b) & bit1(c));
        for (std::size_t a = 0; a < 6; ++a)
            for (std::size_t b = a + 1; b < 6; ++b)
                for (std::size_t c = b + 1; c < 6; ++c)
                    out.push_back(bit2(a) & bit2(b) & bit2(c));
        // eq. 15: C(w,2) + w + 1 mod 2
        const unsigned w1 = std::popcount(w & 15u), w2 = std::popcount((w >> 4) & 63u);
        out.push_back((w1 * (w1 - 1) / 2 + w1 + 1) & 1u);
        out.push_back((w2 * (w2 - 1) / 2 + w2 + 1) & 1u);
        // eq. 16
        out.push_back((w1 + w2 + 1) & 1u);
        // z_i = M prod_3(v_i): z_i[pos] = 1 iff all three bits of the encoding of pos are set
        for (std::size_t pos = 0; pos < N; ++pos)
        {
            const unsigned e = seth_encode_position(pos);
            z[i][pos] = (w & e) == e;
        }
    }
    // eq. 12
    for (std::size_t l = 0; l < N; ++l)
    {
        unsigned s = 1;
        for (std::size_t i = 0; i < N; ++i)
            s ^= z[i][l];
        out.push_back(s & 1u);
    }
    // eq. 13: (G' Z H^T)[a][b] in GF(2^m), split into bits
    for (std::size_t a = 0; a < KP; ++a)
        for (std::size_t b = 0; b < N - K; ++b)
        {
            uint8_t y = 0;
            for (std::size_t i = 0; i < N; ++i)
                for (std::size_t l = 0; l < N; ++l)
                    if (z[i][l])
                        y ^= gf2m_mul<M>(pk.G[a][i], pk.H[b][l]);
            for (std::size_t s = 0; s < M; ++s)
                out.push_back((y >> s) & 1u);
        }
    return out;
}

// ---------------------------------------------------------------------------------------------
// Running QuickSilver on the SETH constraints.
// ---------------------------------------------------------------------------------------------

template <typename TP> struct qs_run
{
    using OC = TP::OWF_CONSTS;
    constexpr static std::size_t ROWS = OC::WITNESS_BITS + (OC::QS_DEGREE - 1) * 128;
    using QSC = QS_CONSTANTS<secpar::s128, OC::QS_DEGREE>;

    std::vector<uint8_t> witness = std::vector<uint8_t>(ROWS / 8 + 32, 0);
    std::vector<block128> macs_prover = std::vector<block128>(ROWS);
    std::vector<block128> macs_verifier = std::vector<block128>(ROWS);
    std::array<uint8_t, QSC::CHALLENGE_BYTES> challenge;
    block128 delta;

    void set_row(std::size_t row, uint16_t word)
    {
        for (std::size_t j = 0; j < SETH_ROW_BITS; ++j)
        {
            const std::size_t bit = SETH_ROW_BITS * row + j;
            witness[bit / 8] = static_cast<uint8_t>((witness[bit / 8] & ~(1u << (bit % 8))) |
                                                    (((word >> j) & 1u) << (bit % 8)));
        }
    }

    void randomize_masks_and_vole()
    {
        for (std::size_t bit = OC::WITNESS_BITS; bit < ROWS; ++bit)
            if (rng() & 1)
                witness[bit / 8] |= static_cast<uint8_t>(1u << (bit % 8));
        for (auto& b : challenge)
            b = static_cast<uint8_t>(rng());
        uint64_t d[2] = {rng(), rng()};
        std::memcpy(&delta, d, sizeof(delta));
        for (std::size_t r = 0; r < ROWS; ++r)
        {
            uint64_t v[2] = {rng(), rng()};
            std::memcpy(&macs_prover[r], v, sizeof(block128));
        }
    }

    // Verifier keys for the witness currently in `witness`: q = v + u * Delta.
    void derive_verifier_keys()
    {
        for (std::size_t r = 0; r < ROWS; ++r)
        {
            const bool u = (witness[r / 8] >> (r % 8)) & 1;
            macs_verifier[r] = u ? (macs_prover[r] ^ delta) : macs_prover[r];
        }
    }

    // Returns true if the verifier's check equals the prover's.
    bool prove_and_verify(const public_key<TP>& pk_prover, const public_key<TP>& pk_verifier,
                          std::vector<uint8_t>* trace = nullptr)
    {
        std::array<uint8_t, QSC::PROOF_BYTES> proof;
        std::array<uint8_t, QSC::CHECK_BYTES> check_p, check_v;

        quicksilver_state<secpar::s128, false, OC::QS_DEGREE> qp(
            witness.data(), macs_prover.data(), OC::OWF_NUM_CONSTRAINTS, challenge.data());
        g_trace = trace;
        owf_constraints<TP, false>(&qp, &pk_prover);
        g_trace = nullptr;
        qp.prove(OC::WITNESS_BITS, proof.data(), check_p.data());

        quicksilver_state<secpar::s128, true, OC::QS_DEGREE> qv(
            macs_verifier.data(), OC::OWF_NUM_CONSTRAINTS, delta, challenge.data());
        owf_constraints<TP, true>(&qv, &pk_verifier);
        qv.verify(OC::WITNESS_BITS, proof.data(), check_v.data());

        return check_p == check_v;
    }
};

// ---------------------------------------------------------------------------------------------

static void test_encoding()
{
    std::vector<bool> seen(1u << SETH_ROW_BITS, false);
    for (std::size_t pos = 0; pos < SETH_MAX_N; ++pos)
    {
        const auto e = SETH_ENCODINGS[pos];
        const int w1 = std::popcount(e.v1), w2 = std::popcount(e.v2);
        CHECK((w1 == 1 && w2 == 2) || (w1 == 2 && w2 == 1), "pos %zu has weights (%d,%d)", pos, w1,
              w2);
        CHECK(e.v1 < 16 && e.v2 < 64, "pos %zu out of range", pos);
        const uint16_t word = seth_encode_position(pos);
        CHECK(!seen[word], "pos %zu duplicates an encoding", pos);
        seen[word] = true;
        CHECK(seth_decode_position(word) == pos, "decode(encode(%zu)) failed", pos);
    }
    // Exactly the 96 words with weights {1,2} are encodings.
    std::size_t valid = 0;
    for (unsigned w = 0; w < (1u << SETH_ROW_BITS); ++w)
    {
        const int w1 = std::popcount(w & 15u), w2 = std::popcount(w >> 4);
        const bool in_v = (w1 == 1 && w2 == 2) || (w1 == 2 && w2 == 1);
        valid += in_v;
        CHECK(in_v == (seth_decode_position(static_cast<uint16_t>(w)) < SETH_MAX_N),
              "word %u misclassified", w);
    }
    CHECK(valid == 96, "expected 96 valid encodings, got %zu", valid);
}

template <std::size_t M> static void test_gf2m()
{
    for (unsigned a = 0; a < (1u << M); ++a)
        for (unsigned b = 0; b < (1u << M); ++b)
        {
            const uint8_t ab = gf2m_mul<M>(a, b);
            CHECK(ab == gf2m_mul<M>(b, a), "GF(2^%zu) not commutative", M);
            for (unsigned c = 0; c < (1u << M); ++c)
            {
                CHECK(gf2m_mul<M>(ab, c) == gf2m_mul<M>(a, gf2m_mul<M>(b, c)),
                      "GF(2^%zu) not associative", M);
                // matrix form agrees with multiplication
                const auto rows = gf2m_mul_matrix<M>(static_cast<uint8_t>(a));
                uint8_t via = 0;
                for (std::size_t s = 0; s < M; ++s)
                    via |= static_cast<uint8_t>((std::popcount(rows[s] & c) & 1) << s);
                CHECK(via == gf2m_mul<M>(a, c), "GF(2^%zu) matrix mismatch", M);
            }
        }
    for (unsigned a = 1; a < (1u << M); ++a)
        (void)gf_inv<M>(static_cast<uint8_t>(a)); // aborts if some element has no inverse
}

template <typename TP> static void set_witness(qs_run<TP>& run, const std::vector<std::size_t>& pos)
{
    for (std::size_t i = 0; i < pos.size(); ++i)
        run.set_row(i, seth_encode_position(pos[i]));
}

template <typename TP> static void test_honest(const char* name, int trials)
{
    for (int trial = 0; trial < trials; ++trial)
    {
        auto inst = keygen<TP>();
        CHECK(is_solution<TP>(inst.pk, inst.pos), "%s: keygen produced a non-solution", name);
        qs_run<TP> run;
        set_witness(run, inst.pos);
        run.randomize_masks_and_vole();
        run.derive_verifier_keys();
        std::vector<uint8_t> trace(TP::OWF_CONSTS::OWF_NUM_CONSTRAINTS, 2);
        CHECK(run.prove_and_verify(inst.pk, inst.pk, &trace), "%s trial %d: honest proof rejected",
              name, trial);
        std::vector<uint16_t> words(TP::OWF_CONSTS::SEP_N);
        for (std::size_t i = 0; i < words.size(); ++i)
            words[i] = seth_encode_position(inst.pos[i]);
        const auto ref = reference_constraints<TP>(inst.pk, words);
        CHECK(ref.size() == TP::OWF_CONSTS::OWF_NUM_CONSTRAINTS, "%s: reference has %zu constraints",
              name, ref.size());
        CHECK(trace == ref, "%s trial %d: constraint values differ from the reference", name, trial);
        CHECK(std::all_of(ref.begin(), ref.end(), [](uint8_t b) { return b == 0; }),
              "%s trial %d: honest witness violates a constraint", name, trial);

        // Tampered public key on the verifier side must be rejected.
        auto pk_bad = inst.pk;
        pk_bad.H[0][0] ^= 1;
        CHECK(!run.prove_and_verify(inst.pk, pk_bad), "%s trial %d: tampered H accepted", name,
              trial);
        auto pk_bad2 = inst.pk;
        pk_bad2.G[0][1] ^= 1;
        CHECK(!run.prove_and_verify(inst.pk, pk_bad2), "%s trial %d: tampered G' accepted", name,
              trial);
    }
    std::printf("%s: %d honest trials done (n=%zu, constraints=%zu, witness bits=%zu)\n", name,
                trials, TP::OWF_CONSTS::SEP_N, TP::OWF_CONSTS::OWF_NUM_CONSTRAINTS,
                TP::OWF_CONSTS::WITNESS_BITS);
}

#ifdef SETH_TEST_CHEATING
// A cheating prover commits to an invalid witness (consistent VOLE correlation) and runs the
// honest prover code on it. The verifier must reject.
template <typename TP>
static void expect_reject(const char* what, const instance<TP>& inst,
                          const std::vector<uint16_t>& words)
{
    qs_run<TP> run;
    for (std::size_t i = 0; i < words.size(); ++i)
        run.set_row(i, words[i]);
    run.randomize_masks_and_vole();
    run.derive_verifier_keys();
    std::vector<uint8_t> trace(TP::OWF_CONSTS::OWF_NUM_CONSTRAINTS, 2);
    CHECK(!run.prove_and_verify(inst.pk, inst.pk, &trace), "cheating prover accepted: %s", what);
    const auto ref = reference_constraints<TP>(inst.pk, words);
    CHECK(trace == ref, "constraint values differ from the reference: %s", what);
    CHECK(std::any_of(ref.begin(), ref.end(), [](uint8_t b) { return b != 0; }),
          "reference finds no violated constraint: %s", what);
}

// Which constraint families a witness violates (by index range), for targeted cheats.
template <typename TP> struct violated
{
    bool eq14 = false, eq15 = false, eq16 = false, cols = false, seq = false;
};
template <typename TP>
static violated<TP> families(const public_key<TP>& pk, const std::vector<uint16_t>& words)
{
    constexpr std::size_t N = TP::OWF_CONSTS::SEP_N;
    const auto ref = reference_constraints<TP>(pk, words);
    violated<TP> v;
    for (std::size_t idx = 0; idx < ref.size(); ++idx)
    {
        if (!ref[idx])
            continue;
        if (idx < SETH_ROW_CONSTRAINTS * N)
        {
            const std::size_t k = idx % SETH_ROW_CONSTRAINTS;
            (k < 24 ? v.eq14 : k < 26 ? v.eq15 : v.eq16) = true;
        }
        else if (idx < SETH_ROW_CONSTRAINTS * N + N)
            v.cols = true;
        else
            v.seq = true;
    }
    return v;
}

template <typename TP> static void test_cheating(const char* name)
{
    constexpr std::size_t N = TP::OWF_CONSTS::SEP_N;
    auto inst = keygen<TP>();
    std::vector<uint16_t> honest(N);
    for (std::size_t i = 0; i < N; ++i)
        honest[i] = seth_encode_position(inst.pos[i]);

    // 1. A different permutation (valid encodings, a permutation, but not a solution).
    {
        auto pos = inst.pos;
        std::swap(pos[0], pos[1]);
        CHECK(!is_solution<TP>(inst.pk, pos), "swapped permutation is a solution (unlucky)");
        std::vector<uint16_t> w(N);
        for (std::size_t i = 0; i < N; ++i)
            w[i] = seth_encode_position(pos[i]);
        expect_reject("swapped permutation", inst, w);
    }
    // 2. Two rows with the same position (not a permutation).
    {
        auto w = honest;
        w[1] = w[0];
        expect_reject("repeated row", inst, w);
    }
    // 3. Invalid encodings in one row.
    const std::pair<const char*, uint16_t> bad_words[] = {
        {"weights (1,1)", static_cast<uint16_t>(0b0001 | (0b000001 << 4))},
        {"weights (2,2)", static_cast<uint16_t>(0b0011 | (0b000011 << 4))},
        {"weights (0,3)", static_cast<uint16_t>(0b0000 | (0b000111 << 4))},
        {"weights (3,0)", static_cast<uint16_t>(0b0111)},
        {"weights (1,3)", static_cast<uint16_t>(0b0001 | (0b000111 << 4))},
        {"weights (0,0)", static_cast<uint16_t>(0)},
    };
    for (const auto& [what, word] : bad_words)
    {
        auto w = honest;
        w[0] = word;
        expect_reject(what, inst, w);
    }
    // 4. An unused encoding (position >= n), if n < 96.
    if constexpr (N < SETH_MAX_N)
    {
        auto w = honest;
        w[0] = seth_encode_position(N);
        expect_reject("unused encoding (pos >= n)", inst, w);
    }
    // 5. Forgery attempt: every row an unused encoding (z = 0, so G' Z H^T = 0 holds for ANY
    //    public key). Only the column check (eq. 12) stops it.
    if constexpr (N < SETH_MAX_N)
    {
        std::vector<uint16_t> w(N, seth_encode_position(N));
        const auto v = families<TP>(inst.pk, w);
        CHECK(v.cols && !v.eq14 && !v.eq15 && !v.eq16 && !v.seq,
              "all-unused witness should violate only the column check");
        expect_reject("all rows unused (z = 0)", inst, w);
    }
    // 6. Forgery attempt: every row weights (1,1), so z = 0 again. Caught by eq. 16 and eq. 12.
    {
        std::vector<uint16_t> w(N, static_cast<uint16_t>(0b0001 | (0b000001 << 4)));
        const auto v = families<TP>(inst.pk, w);
        CHECK(v.eq16 && v.cols && !v.eq14 && !v.eq15 && !v.seq,
              "(1,1) rows should violate exactly eq. 16 and the column check");
        expect_reject("all rows weights (1,1)", inst, w);
    }
    // 7. v2 of weight 6 passes eq. 15 (C(6,2) + 6 odd) and eq. 16; only eq. 14 rejects the row
    //    itself.
    {
        auto w = honest;
        w[0] = static_cast<uint16_t>(0b0001 | (0b111111 << 4));
        const auto v = families<TP>(inst.pk, w);
        CHECK(v.eq14 && !v.eq15 && !v.eq16, "weights (1,6) should violate eq. 14 but not 15/16");
        expect_reject("weights (1,6)", inst, w);
    }
    // 8. Random garbage witnesses: the prover's constraint values must match the reference
    //    evaluation bit for bit, and the verifier must reject.
    for (int trial = 0; trial < 20; ++trial)
    {
        std::vector<uint16_t> w(N);
        for (auto& x : w)
            x = static_cast<uint16_t>(rng() & 0x3ff);
        expect_reject("random witness", inst, w);
    }
    std::printf("%s: cheating provers checked\n", name);
}
#endif

int main()
{
    test_encoding();
    test_gf2m<1>();
    test_gf2m<2>();
    test_gf2m<4>();

    // Headline SETH parameter set (m, n, k', k) = (4, 74, 3, 36) and one m = 2 set.
    using seth_4_74 = test_params<74, 36, 3, 4>;
    using seth_2_78 = test_params<78, 43, 10, 2>;

#ifndef SETH_TEST_CHEATING
    test_honest<seth_4_74>("SETH (4,74,3,36)", 5);
    test_honest<seth_2_78>("SETH (2,78,10,43)", 3);
#else
    test_cheating<seth_4_74>("SETH (4,74,3,36)");
    test_cheating<seth_2_78>("SETH (2,78,10,43)");
#endif

    if (failures)
    {
        std::printf("%d check(s) FAILED\n", failures);
        return 1;
    }
    std::printf("all checks passed\n");
    return 0;
}
