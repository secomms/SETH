// SETH: explicit instantiations of the constraint system (prover and verifier) for every SETH
// parameter set.

#include "faest_keys.hpp"
#include "owf_proof.inc"

namespace faest
{

#define SETH_INSTANTIATE(P)                                                                        \
    template void owf_constraints<P, false>(                                                       \
        quicksilver_state<P::secpar_v, false, P::OWF_CONSTS::QS_DEGREE>*, const public_key<P>*);   \
    template void owf_constraints<P, true>(                                                        \
        quicksilver_state<P::secpar_v, true, P::OWF_CONSTS::QS_DEGREE>*, const public_key<P>*);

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
