// SETH: explicit instantiations of signing, verification and key handling for every SETH
// parameter set. The VOLE implementation files are included so that the templates they define
// are instantiated here for the SETH parameter sets (vole_commit.cpp and small_vole.cpp only
// instantiate FAEST's own parameter sets, which the unchanged FAEST regression tests use).

#include "faest.inc"
#include "small_vole.inc"
#include "vole_commit.inc"

namespace faest
{

#define SETH_INSTANTIATE(P)                                                                        \
    template bool faest_sign<P>(uint8_t*, const uint8_t*, size_t, const uint8_t*, const uint8_t*, \
                                size_t);                                                           \
    template bool faest_verify<P>(const uint8_t*, const uint8_t*, size_t, const uint8_t*);         \
    template bool seth_keygen<P>(uint8_t*, uint8_t*, const uint8_t*);                              \
    template bool faest_unpack_secret_key<P>(secret_key<P>*, const uint8_t*);                      \
    template void faest_unpack_public_key<P>(public_key<P>*, const uint8_t*);                      \
    template void faest_pack_public_key<P>(uint8_t*, const public_key<P>*);

SETH_INSTANTIATE(seth::seth_4_74_s)
SETH_INSTANTIATE(seth::seth_2_95_s)
SETH_INSTANTIATE(seth::seth_2_86_s)
SETH_INSTANTIATE(seth::seth_2_78_s)
SETH_INSTANTIATE(seth::seth_2_76_s)
SETH_INSTANTIATE(seth::seth_4_74_f)
SETH_INSTANTIATE(seth::seth_2_95_f)
SETH_INSTANTIATE(seth::seth_2_86_f)
SETH_INSTANTIATE(seth::seth_2_78_f)
SETH_INSTANTIATE(seth::seth_2_76_f)

#undef SETH_INSTANTIATE

} // namespace faest
