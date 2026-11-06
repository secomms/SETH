#ifndef OWF_PROOF_INC
#define OWF_PROOF_INC

// SETH constraint system (replaces FAEST's AES constraints).
//
// Proves knowledge of a permutation matrix P with G' P H^T = 0 for the public SEP instance
// (G', H), using the second modeling of the SETH paper (Section 3.2): each row of P is an
// elementary vector z_i = M * prod_3(v_i), with v_i = (v1 || v2) in F_2^4 x F_2^6 and
// {wt(v1), wt(v2)} = {1, 2}. All constraints have degree <= 3.
//
// The same code runs for the prover and the verifier (QS is a quicksilver_state with
// verifier = false / true). Branches depend only on public data (G', H, the encoding table).
//
// Requirements on the parameter set P:
//   - P::OWF_CONSTS is SEP_CONSTANTS<N, K, KP, M> (seth_sep.hpp)
//   - public_key<P> has members
//         uint8_t G[KP][N];       // G', entries in GF(2^m), low m bits
//         uint8_t H[N - K][N];    // H,  entries in GF(2^m), low m bits
//   - the witness is laid out as in seth_sep.hpp: row i = bits [10 i, 10 i + 10),
//     bits 0..3 = v1, 4..9 = v2, encoding position pos_i where P[i][pos_i] = 1.
//
// Constraint order (must match SEP_CONSTANTS::OWF_NUM_CONSTRAINTS):
//   for each row i: 24 triple constraints (eq. 14), 2 weight-parity constraints (eq. 15),
//                   1 total-weight constraint (eq. 16)
//   for each column j: sum_i z_i[j] = 1 (eq. 12)
//   for each a < k', b < n - k, s < m: bit s of (G' P H^T)[a][b] = 0 (eq. 13, split over GF(2))

#include <array>
#include <bit>

#include "owf_proof.hpp"
#include "parameters.hpp"
#include "quicksilver.hpp"
#include "seth_sep.hpp"

namespace faest
{

namespace seth_detail
{

// Adds constraints of the form x == 0 for GF(2)-valued x and counts them.
template <typename QS> struct constraint_sink
{
    QS* qs;
    std::size_t count = 0;

    template <std::size_t deg> void add(const quicksilver_gf2<QS, deg>& x)
    {
#ifdef SETH_CONSTRAINT_TRACE
        // Test hook: SETH_CONSTRAINT_TRACE(index, value) sees the prover's value of every
        // constraint (0 for an honest witness). Never defined in production builds.
        if constexpr (!QS::is_verifier)
            SETH_CONSTRAINT_TRACE(count, x.value());
#endif
        qs->add_constraint(quicksilver_gfsecpar<QS, deg>(x));
        ++count;
    }
};

// Constraints for row `row` of P (eqs. 14-16), then calls visit_z(pos, z) with the degree-3
// share of z_row[pos] for every pos in [0, N).
template <typename QS, std::size_t N, typename VisitZ>
static void row_constraints(constraint_sink<QS>& sink, std::size_t row, VisitZ&& visit_z)
{
    const QS* qs = sink.qs;
    constexpr std::size_t P1 = SETH_MU1 * (SETH_MU1 - 1) / 2; // 6 pairs in v1
    constexpr std::size_t P2 = SETH_MU2 * (SETH_MU2 - 1) / 2; // 15 pairs in v2

    // Load v1 (4 bits) and v2 (6 bits) of this row.
    auto v1 = qs->template const_gf2_array<SETH_MU1>();
    auto v2 = qs->template const_gf2_array<SETH_MU2>();
    const std::size_t base = SETH_ROW_BITS * row;
    for (std::size_t j = 0; j < SETH_MU1; ++j)
        v1[j] = qs->get_witness_bit(base + j);
    for (std::size_t j = 0; j < SETH_MU2; ++j)
        v2[j] = qs->get_witness_bit(base + SETH_MU1 + j);

    // Degree-2 pair products, lexicographic order (seth_pair_index).
    auto p1 = qs->template const_gf2_array<P1, 2>();
    auto p2 = qs->template const_gf2_array<P2, 2>();
    for (std::size_t i = 0; i < SETH_MU1; ++i)
        for (std::size_t j = i + 1; j < SETH_MU1; ++j)
            p1[seth_pair_index(i, j, SETH_MU1)] = v1[i] * v1[j];
    for (std::size_t i = 0; i < SETH_MU2; ++i)
        for (std::size_t j = i + 1; j < SETH_MU2; ++j)
            p2[seth_pair_index(i, j, SETH_MU2)] = v2[i] * v2[j];

    // Eq. 14: no three ones in either part, i.e. wt(v1), wt(v2) < 3.
    for (std::size_t i = 0; i < SETH_MU1; ++i)
        for (std::size_t j = i + 1; j < SETH_MU1; ++j)
            for (std::size_t l = j + 1; l < SETH_MU1; ++l)
                sink.add(p1[seth_pair_index(i, j, SETH_MU1)] * v1[l]);
    for (std::size_t i = 0; i < SETH_MU2; ++i)
        for (std::size_t j = i + 1; j < SETH_MU2; ++j)
            for (std::size_t l = j + 1; l < SETH_MU2; ++l)
                sink.add(p2[seth_pair_index(i, j, SETH_MU2)] * v2[l]);

    // Eq. 15: sum of pairs + sum of singles = 1, i.e. C(w,2) + w odd, so w in {1, 2}
    // (given w < 3 from eq. 14).
    {
        auto s = qs->template const_gf2_array<1, 2>()[0];
        for (std::size_t i = 0; i < P1; ++i)
            s += p1[i];
        for (std::size_t j = 0; j < SETH_MU1; ++j)
            s += quicksilver_gf2<QS, 2>(v1[j]);
        sink.add(s + poly1::set_one());
    }
    {
        auto s = qs->template const_gf2_array<1, 2>()[0];
        for (std::size_t i = 0; i < P2; ++i)
            s += p2[i];
        for (std::size_t j = 0; j < SETH_MU2; ++j)
            s += quicksilver_gf2<QS, 2>(v2[j]);
        sink.add(s + poly1::set_one());
    }

    // Eq. 16: wt(v1) + wt(v2) odd, so {wt(v1), wt(v2)} = {1, 2}.
    {
        auto s = qs->template const_gf2_array<1, 1>()[0];
        for (std::size_t j = 0; j < SETH_MU1; ++j)
            s += v1[j];
        for (std::size_t j = 0; j < SETH_MU2; ++j)
            s += v2[j];
        sink.add(s + poly1::set_one());
    }

    // z_row[pos] = product of the three bits set in the encoding of pos (degree 3).
    for (std::size_t pos = 0; pos < N; ++pos)
    {
        const seth_encoding e = SETH_ENCODINGS[pos];
        if (std::popcount(e.v1) == 1)
        {
            // wt(v1) = 1, wt(v2) = 2: z = v1[a] * v2[b] * v2[c]
            const std::size_t a = std::countr_zero(e.v1);
            const std::size_t b = std::countr_zero(e.v2);
            const std::size_t c = std::countr_zero(static_cast<unsigned>(e.v2 & (e.v2 - 1)));
            visit_z(pos, v1[a] * p2[seth_pair_index(b, c, SETH_MU2)]);
        }
        else
        {
            // wt(v1) = 2, wt(v2) = 1: z = v1[a] * v1[b] * v2[c]
            const std::size_t a = std::countr_zero(e.v1);
            const std::size_t b = std::countr_zero(static_cast<unsigned>(e.v1 & (e.v1 - 1)));
            const std::size_t c = std::countr_zero(e.v2);
            visit_z(pos, p1[seth_pair_index(a, b, SETH_MU1)] * v2[c]);
        }
    }
}

} // namespace seth_detail

template <typename P, bool verifier>
void owf_constraints(quicksilver_state<P::secpar_v, verifier, P::OWF_CONSTS::QS_DEGREE>* state,
                     const public_key<P>* pk)
{
    using QS = quicksilver_state<P::secpar_v, verifier, P::OWF_CONSTS::QS_DEGREE>;
    using OC = P::OWF_CONSTS;
    constexpr std::size_t N = OC::SEP_N;
    constexpr std::size_t K = OC::SEP_K;
    constexpr std::size_t KP = OC::SEP_KP;
    constexpr std::size_t M = OC::SEP_M;
    static_assert(OC::QS_DEGREE == 3, "the SETH constraints have degree 3");

    using z_t = quicksilver_gf2<QS, 3>;
    const z_t zero3 = state->template const_gf2_array<1, 3>()[0];

    // colsum[l] = sum_i z_i[l]                                   (for eq. 12)
    // X[(a N + l) M + t] = bit t of (G' P)[a][l]
    //                    = sum_i bit_t(G'[a][i]) z_i[l]          (for eq. 13)
    // Fixed-size arrays (no heap): the NIST build links without the C++ runtime.
    auto colsum = state->template const_gf2_array<N, 3>();
    auto X = state->template const_gf2_array<KP * N * M, 3>();

    seth_detail::constraint_sink<QS> sink{state};

    for (std::size_t i = 0; i < N; ++i)
    {
        seth_detail::row_constraints<QS, N>(sink, i,
                                            [&](std::size_t l, const z_t& z)
                                            {
                                                colsum[l] += z;
                                                for (std::size_t a = 0; a < KP; ++a)
                                                {
                                                    const uint8_t g = pk->G[a][i];
                                                    for (std::size_t t = 0; t < M; ++t)
                                                        if ((g >> t) & 1)
                                                            X[(a * N + l) * M + t] += z;
                                                }
                                            });
    }

    // Eq. 12: every column of P has exactly one 1. Over F_2 this says each column sum is odd;
    // with at most one 1 per row (eqs. 14-16) and n rows, pigeonhole makes every column and
    // every row weight exactly 1. This also rules out the 96 - n unused encodings (eq. 11).
    for (std::size_t l = 0; l < N; ++l)
        sink.add(colsum[l] + poly1::set_one());

    // Eq. 13: (G' P H^T)[a][b] = sum_l H[b][l] * (G' P)[a][l] = 0 in GF(2^m), as m GF(2)
    // equations. Multiplication by H[b][l] is the GF(2)-linear map gf2m_mul_matrix.
    std::array<std::array<uint8_t, M>, (N - K) * N> hmat;
    for (std::size_t b = 0; b < N - K; ++b)
        for (std::size_t l = 0; l < N; ++l)
            hmat[b * N + l] = gf2m_mul_matrix<M>(pk->H[b][l]);

    for (std::size_t a = 0; a < KP; ++a)
        for (std::size_t b = 0; b < N - K; ++b)
            for (std::size_t s = 0; s < M; ++s)
            {
                z_t y = zero3;
                for (std::size_t l = 0; l < N; ++l)
                {
                    const uint8_t row = hmat[b * N + l][s];
                    for (std::size_t t = 0; t < M; ++t)
                        if ((row >> t) & 1)
                            y += X[(a * N + l) * M + t];
                }
                sink.add(y);
            }

    FAEST_ASSERT(sink.count == OC::OWF_NUM_CONSTRAINTS);
}

} // namespace faest

#endif
