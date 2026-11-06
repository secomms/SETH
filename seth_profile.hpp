#ifndef SETH_PROFILE_HPP
#define SETH_PROFILE_HPP

// Phase profiling for SETH signing and verification.
//
// Compiled in only when SETH_PROFILE is defined (test/profile_seth.cpp does this); otherwise every
// macro expands to nothing and the library is unchanged.
//
//   SETH_PROF_SCOPE(phase)   time the rest of the enclosing scope into `phase`
//   SETH_PROF_BEGIN(phase) ... SETH_PROF_END(phase)   time a region
//   SETH_PROF_COUNT(counter) increment an event counter
//
// Phases and counters are fixed enums so that the hot path is a single rdtsc and an add.

#ifdef SETH_PROFILE

#include <cstdint>
#include <x86intrin.h>

namespace faest::seth_prof
{

enum phase : unsigned
{
    SIGN_TOTAL,
    SIGN_UNPACK_SK,     // key unpacking, permutation and witness derivation
    SIGN_VOLE_COMMIT,   // GGM trees / BAVC commit + small VOLEs
    SIGN_VOLE_CHECK,    // VOLE consistency check (sender)
    SIGN_TRANSPOSE,     // transposition of the VOLE MACs
    SIGN_CONSTRAINTS,   // SETH constraint system (prover)
    SIGN_QS_PROVE,      // QuickSilver finalization
    SIGN_GRIND_OPEN,    // grinding + BAVC opening (all attempts)
    VERIFY_TOTAL,
    VERIFY_RECONSTRUCT, // BAVC reconstruction + small VOLEs
    VERIFY_VOLE_CHECK,  // VOLE consistency check (receiver) + correction
    VERIFY_TRANSPOSE,
    VERIFY_UNPACK_PK,   // public key unpacking (expansion of H)
    VERIFY_CONSTRAINTS, // SETH constraint system (verifier)
    VERIFY_QS_VERIFY,   // QuickSilver finalization + final hash
    NUM_PHASES
};

enum counter : unsigned
{
    GRIND_HASH_BATCHES,   // 4-way hashes of the challenge
    GRIND_DELTA_ZERO_OK,  // candidates whose Delta zero bits are zero
    GRIND_EXTRA_OK,       // ... and whose extra grinding bits are zero
    GRIND_OPEN_ATTEMPTS,  // BAVC openings tried
    GRIND_OPEN_SUCCESS,   // BAVC openings that fit in T_open
    NUM_COUNTERS
};

inline const char* phase_name(unsigned p)
{
    static const char* names[NUM_PHASES] = {
        "sign: total",          "  unpack sk + witness", "  VOLE commit (BAVC)",
        "  VOLE check",         "  transpose",           "  SETH constraints",
        "  QuickSilver prove",  "  grinding + open",     "verify: total",
        "  VOLE reconstruct",   "  VOLE check + corr.",  "  transpose",
        "  unpack pk",          "  SETH constraints",    "  QuickSilver verify"};
    return names[p];
}

inline const char* counter_name(unsigned c)
{
    static const char* names[NUM_COUNTERS] = {
        "grinding: 4-way hash batches", "grinding: Delta zero bits ok",
        "grinding: extra bits ok", "BAVC open attempts", "BAVC open successes"};
    return names[c];
}

struct state
{
    uint64_t cycles[NUM_PHASES] = {};
    uint64_t counts[NUM_COUNTERS] = {};
};

inline state& global()
{
    static state s;
    return s;
}

struct scope
{
    unsigned p;
    uint64_t t0;
    explicit scope(unsigned phase) : p(phase), t0(__rdtsc()) {}
    ~scope() { global().cycles[p] += __rdtsc() - t0; }
};

} // namespace faest::seth_prof

#define SETH_PROF_CONCAT2(a, b) a##b
#define SETH_PROF_CONCAT(a, b) SETH_PROF_CONCAT2(a, b)
#define SETH_PROF_SCOPE(phase)                                                                     \
    ::faest::seth_prof::scope SETH_PROF_CONCAT(seth_prof_scope_, __LINE__)(                        \
        ::faest::seth_prof::phase)
#define SETH_PROF_COUNT(c) (++::faest::seth_prof::global().counts[::faest::seth_prof::c])
// Time a region that is not a scope (its variables are used afterwards).
#define SETH_PROF_BEGIN(phase) const uint64_t seth_prof_t0_##phase = __rdtsc()
#define SETH_PROF_END(phase)                                                                       \
    (::faest::seth_prof::global().cycles[::faest::seth_prof::phase] +=                             \
     __rdtsc() - seth_prof_t0_##phase)

#else

#define SETH_PROF_SCOPE(phase)
#define SETH_PROF_COUNT(c) ((void)0)
#define SETH_PROF_BEGIN(phase)
#define SETH_PROF_END(phase) ((void)0)

#endif

#endif
