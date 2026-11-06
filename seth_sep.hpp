#ifndef SETH_SEP_HPP
#define SETH_SEP_HPP

#include <array>
#include <cstddef>
#include <cstdint>

namespace faest
{

// ---------------------------------------------------------------------------------------------
// GF(2^m), m in {1, 2, 4}. An element is stored in the low m bits of a uint8_t, bit t being the
// coefficient of x^t.
//
// Moduli:
//   m = 1: GF(2)
//   m = 2: x^2 + x + 1
//   m = 4: x^4 + x + 1
// ---------------------------------------------------------------------------------------------

template <std::size_t M> constexpr uint8_t gf2m_modulus()
{
    static_assert(M == 1 || M == 2 || M == 4, "SETH supports m in {1, 2, 4}");
    if constexpr (M == 1)
        return 0b10;
    else if constexpr (M == 2)
        return 0b111;
    else
        return 0b10011;
}

template <std::size_t M> constexpr uint8_t gf2m_mul(uint8_t a, uint8_t b)
{
    constexpr uint8_t mask = (1u << M) - 1;
    constexpr uint8_t mod = gf2m_modulus<M>();
    a &= mask;
    b &= mask;
    uint8_t r = 0;
    for (std::size_t i = 0; i < M; ++i)
    {
        if ((b >> i) & 1)
            r ^= a;
        // a <- a * x mod modulus
        a = static_cast<uint8_t>(a << 1);
        if ((a >> M) & 1)
            a ^= mod;
    }
    return r & mask;
}

// Multiplication by a fixed h in GF(2^m) is GF(2)-linear. Returns the m x m bit matrix as
// row masks: bit t of row s is the coefficient of x^s in h * x^t. Hence
//   bit s of (h * y) = XOR over t of (row[s] >> t & 1) * (bit t of y).
template <std::size_t M> constexpr std::array<uint8_t, M> gf2m_mul_matrix(uint8_t h)
{
    std::array<uint8_t, M> rows{};
    for (std::size_t t = 0; t < M; ++t)
    {
        const uint8_t col = gf2m_mul<M>(h, static_cast<uint8_t>(1u << t));
        for (std::size_t s = 0; s < M; ++s)
            if ((col >> s) & 1)
                rows[s] |= static_cast<uint8_t>(1u << t);
    }
    return rows;
}

constexpr std::size_t SETH_MU1 = 4;
constexpr std::size_t SETH_MU2 = 6;
constexpr std::size_t SETH_ROW_BITS = SETH_MU1 + SETH_MU2;
constexpr std::size_t SETH_MAX_N = 96;

struct seth_encoding
{
    uint8_t v1; // 4-bit mask
    uint8_t v2; // 6-bit mask

    constexpr uint16_t word() const { return static_cast<uint16_t>(v1 | (v2 << SETH_MU1)); }
};

constexpr std::array<seth_encoding, SETH_MAX_N> seth_make_encodings()
{
    std::array<seth_encoding, SETH_MAX_N> enc{};
    std::size_t pos = 0;
    for (std::size_t a = 0; a < SETH_MU1; ++a)
        for (std::size_t b = 0; b < SETH_MU2; ++b)
            for (std::size_t c = b + 1; c < SETH_MU2; ++c)
                enc[pos++] = {static_cast<uint8_t>(1u << a),
                              static_cast<uint8_t>((1u << b) | (1u << c))};
    for (std::size_t a = 0; a < SETH_MU1; ++a)
        for (std::size_t b = a + 1; b < SETH_MU1; ++b)
            for (std::size_t c = 0; c < SETH_MU2; ++c)
                enc[pos++] = {static_cast<uint8_t>((1u << a) | (1u << b)),
                              static_cast<uint8_t>(1u << c)};
    return enc;
}

constexpr std::array<seth_encoding, SETH_MAX_N> SETH_ENCODINGS = seth_make_encodings();

// 10-bit witness word of a position (bits 0..3 = v1, 4..9 = v2).
constexpr uint16_t seth_encode_position(std::size_t pos) { return SETH_ENCODINGS[pos].word(); }

// Inverse of seth_encode_position; returns SETH_MAX_N if the word is not a valid encoding.
constexpr std::size_t seth_decode_position(uint16_t word)
{
    for (std::size_t pos = 0; pos < SETH_MAX_N; ++pos)
        if (SETH_ENCODINGS[pos].word() == word)
            return pos;
    return SETH_MAX_N;
}

// Index of the pair {i, j}, i < j, of [0, len) in lexicographic order.
constexpr std::size_t seth_pair_index(std::size_t i, std::size_t j, std::size_t len)
{
    return i * len - i * (i + 1) / 2 + (j - i - 1);
}

constexpr std::size_t SETH_ROW_CONSTRAINTS = 4 + 20 + 2 + 1; // C(4,3) + C(6,3) + 2 + 1

template <std::size_t N, std::size_t K, std::size_t KP, std::size_t M> struct SEP_CONSTANTS
{
    static_assert(N <= SETH_MAX_N, "the (4,6) encoding covers at most 96 positions");
    static_assert(KP < K && K < N, "need k' < k < n");
    static_assert(M == 1 || M == 2 || M == 4, "SETH supports m in {1, 2, 4}");

    constexpr static std::size_t SEP_N = N;
    constexpr static std::size_t SEP_K = K;
    constexpr static std::size_t SEP_KP = KP;
    constexpr static std::size_t SEP_M = M;

    // Maximum degree of the constraints (delta of the encoding).
    constexpr static std::size_t QS_DEGREE = 3;

    // 10 bits per row, padded to a whole number of bytes (FAEST requires WITNESS_BITS % 8 == 0).
    // Padding bits are zero in the witness and unused by the constraints.
    constexpr static std::size_t WITNESS_BITS_UNPADDED = SETH_ROW_BITS * N;
    constexpr static std::size_t WITNESS_BITS = ((WITNESS_BITS_UNPADDED + 7) / 8) * 8;

    constexpr static std::size_t OWF_NUM_CONSTRAINTS =
        SETH_ROW_CONSTRAINTS * N + N + KP * (N - K) * M;
};

} // namespace faest

#endif
