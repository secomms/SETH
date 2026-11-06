catch2 = subproject('catch2', default_options : ['tests=false'])
catch2_with_main_dep = catch2.get_variable('catch2_with_main_dep')

# FAEST unit tests for the VOLEitH machinery that SETH reuses unchanged (VOLE commitment, BAVC,
# QuickSilver, PRGs, polynomials, ...). Tests of FAEST's AES keys and constraints are not built.
faest_machinery_tests = executable('faest_machinery_tests',
  'test_aes.cpp',
  'test_aes_tvs.cpp',
  'test_block.cpp',
  'test_bavc_tvs.cpp',
  'test_gfsmall.cpp',
  'test_gfsmall_tvs.cpp',
  'test_polynomials.cpp',
  'test_polynomials_tvs.cpp',
  'test_quicksilver.cpp',
  'test_prg.cpp',
  'test_prg_tvs.cpp',
  'test_small_vole.cpp',
  'test_universal_hash.cpp',
  'test_transpose.cpp',
  'test_vector_com.cpp',
  'test_vole_commit.cpp',
  'test_vole_commit_tvs.cpp',
  'test_vole_commit_tvs_v2.cpp',
  dependencies : [catch2_with_main_dep, faest_dep],
  build_by_default : false,
)
test('faest_machinery_tests', faest_machinery_tests, timeout : 1800)

# SETH constraint system: honest provers, and cheating provers (assertions disabled).
seth_constraints = executable('test_seth_constraints',
  'test_seth_constraints.cpp',
  dependencies : [faest_dep],
)
test('seth_constraints', seth_constraints)
seth_constraints_cheating = executable('test_seth_constraints_cheating',
  'test_seth_constraints.cpp',
  cpp_args : ['-DSETH_TEST_CHEATING'],
  dependencies : [faest_dep],
)
test('seth_constraints_cheating', seth_constraints_cheating)

# Constant-time sorting network and uniform permutation sampling (seth_sort.hpp).
seth_permutation = executable('test_seth_permutation',
  'test_seth_permutation.cpp',
  dependencies : [faest_dep],
)
test('seth_permutation', seth_permutation)

# Full SETH signature scheme: keygen, sign, verify, tampering, sizes.
seth_scheme = executable('test_seth_scheme',
  'test_seth_scheme.cpp',
  dependencies : [faest_dep, randomness_os_dep],
)
test('seth_scheme', seth_scheme, timeout : 600)

# The verifier enforces the extra grinding bits.
seth_grinding = executable('test_seth_grinding',
  'test_seth_grinding.cpp',
  dependencies : [faest_dep, randomness_os_dep],
)
test('seth_grinding', seth_grinding, timeout : 600)

# Benchmark (cycles) for all SETH parameter sets.
executable('bench_seth',
  'bench_seth.cpp',
  dependencies : [faest_dep, randomness_os_dep],
)

# Phase profiler (seth_profile.hpp). Built from sources with SETH_PROFILE, NOT against
# libfaest, so the instrumented sign/verify are the only definitions.
executable('profile_seth',
  'profile_seth.cpp',
  '../aes.cpp',
  '../polynomials_constants.cpp',
  '../vector_com.cpp',
  '../sha3/KeccakHash-times4.c',
  '../sha3/KeccakSponge-times4.c',
  cpp_args : ['-DSETH_PROFILE'],
  c_args : ['-DSETH_PROFILE'],
  include_directories : faest_include_dirs,
  dependencies : [xkcp, randomness_os_dep],
)

# Constant-time check, run under valgrind: valgrind ./build/test/ct_check_seth (expect 0 errors).
if meson.get_compiler('cpp').has_header('valgrind/memcheck.h')
  executable('ct_check_seth',
    'ct_check_seth.cpp',
    dependencies : [faest_dep],
  )
endif
