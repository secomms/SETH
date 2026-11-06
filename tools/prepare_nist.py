# SPDX-License-Identifier: MIT

import sys
import shutil
import subprocess
import os
from pathlib import Path

# SETH parameter sets: name -> (secret key, public key, signature) sizes in bytes.
# These must match FAEST_SECRET_KEY_BYTES / FAEST_PUBLIC_KEY_BYTES / FAEST_SIGNATURE_BYTES
# (api.cpp static_asserts them); test/test_seth_scheme prints the values.
seth_sizes = {
    'seth_4_74_s': (139, 123, 3593),
    'seth_2_95_s': (206, 190, 3879),
    'seth_2_86_s': (206, 190, 3758),
    'seth_2_78_s': (202, 186, 3648),
    'seth_2_76_s': (211, 195, 3615),
    'seth_4_74_f': (139, 123, 4564),
    'seth_2_95_f': (206, 190, 4980),
    'seth_2_86_f': (206, 190, 4804),
    'seth_2_78_f': (202, 186, 4644),
    'seth_2_76_f': (211, 195, 4596),
}

def generate(
    project_root: Path, build_root: Path, target_root: Path, param_name: str
) -> None:
    target = (target_root / "Additional_Implementations/avx2" / param_name).absolute()
    target_kat = (target_root / "KAT" / param_name).absolute()
    print(
        f"Preparing {param_name}: root: {project_root}, build root: {build_root}, target: {target}"
    )
    target.mkdir(parents=True, exist_ok=True)
    (target / "avx2").mkdir(parents=True, exist_ok=True)
    target_kat.mkdir(parents=True, exist_ok=True)

    target_sha3 = target / "sha3"
    target_sha3.mkdir(parents=True, exist_ok=True)
    target_nist_kat = target / "NIST-KATs"
    target_nist_kat.mkdir(parents=True, exist_ok=True)
    target_tests = target / "tests"
    target_tests.mkdir(parents=True, exist_ok=True)

    sha3_sources = project_root / "sha3"
    xkcp_sources = project_root / "subprojects/xkcp"
    test_sources = project_root / "tests"
    tools_sources = project_root / "tools"

    # copy FAEST implementation
    for glob in ["*.c", "*.cpp", "*.h", "*.hpp", "*.inc"]:
        for source in project_root.glob(glob):
            shutil.copy(source, target)
    for glob in ["avx2/*.cpp", "avx2/*.hpp", "avx2/*.inc"]:
        for source in project_root.glob(glob):
            shutil.copy(source, target / "avx2")
    (target / "common").mkdir(parents=True, exist_ok=True)
    for glob in ["common/*.cpp", "common/*.hpp", "common/*.inc"]:
        for source in project_root.glob(glob):
            shutil.copy(source, target / "common")

    # find parameters.
    sk_size, pk_size, sig_size = seth_sizes[param_name]
    params_type = 'seth::' + param_name

    # generate files
    for source in ['api.h', 'api.cpp']:
        subprocess.call(['sed',
            '-e', f's/%SECRETKEYBYTES%/{sk_size}/g',
            '-e', f's/%PUBLICKEYBYTES%/{pk_size}/g',
            '-e', f's/%SIGBYTES%/{sig_size}/g',
            '-e', f's/%VERSION%/{param_name}/g',
            '-e', f's/%PARAMSTYPE%/{params_type}/g',
            project_root / (source + '.in')], stdout=open(target / source, 'w'))

    # copy sha3 sources
    for source in sha3_sources.glob("*.c"):
        shutil.copy(source, target_sha3)
    for header in sha3_sources.glob("*.h"):
        shutil.copy(header, target_sha3)
    for source in sha3_sources.glob("*.macros"):
        shutil.copy(source, target_sha3)
    for source in sha3_sources.glob("*.inc"):
        shutil.copy(source, target_sha3)
    sha3_sources = sha3_sources / "opt64"
    for source in sha3_sources.glob("*.c"):
        shutil.copy(source, target_sha3)
    for header in sha3_sources.glob("*.h"):
        shutil.copy(header, target_sha3)
    for source in sha3_sources.glob("*.macros"):
        shutil.copy(source, target_sha3)
    for source in sha3_sources.glob("*.inc"):
        shutil.copy(source, target_sha3)

    # copy XKCP sources
    for glob in [
        'config.h',
        'lib/high/Keccak/FIPS202/KeccakHash.*',
        'lib/high/Keccak/KeccakSponge.*',
        'lib/common/*',
        'lib/low/common/*.h',  # not SnP-implementations.c (needs SnP variants we do not ship)
        'lib/low/KeccakP-1600/common/*',
        'lib/low/KeccakP-1600/AVX2/*',
        'lib/low/KeccakP-1600/AVX2/SnP/*',  # KeccakP-1600-SnP.h in the pinned XKCP revision
        # layout of the XKCP revision pinned in subprojects/xkcp.wrap (as in its meson.build)
        'lib/low/KeccakP-1600-times4/AVX2/*',
        'lib/low/KeccakP-1600-times4/AVX2/SnP/*']:
        for source in xkcp_sources.glob(glob):
            if source.is_file():  # some globs also match directories in newer XKCP checkouts
                shutil.copy(source, target_sha3)

    # copy tests
    for test_source in ("api_test.c",):
        shutil.copy(tools_sources / test_source, target_tests)
    # copy NIST files
    for tool_source in ("rng.c", "rng.h", "PQCgenKAT_sign.c"):
        shutil.copy(tools_sources / tool_source, target_nist_kat)
    for tool_source in ("Makefile",):
        shutil.copy(tools_sources / tool_source, target)

    # build and create KATs
    print(f"Building {param_name}")
    cpu_count = os.cpu_count()
    subprocess.check_call(
        ["make"] if cpu_count is None else ["make", "-j", str(max(2, cpu_count - 1))],
        cwd=target,
    )

    print(f"running api_test")
    subprocess.check_call(target_tests / "api_test", cwd=target_kat)

    print(f"Generating KATs for {param_name}")
    subprocess.check_call(target_nist_kat / "PQCgenKAT_sign", cwd=target_kat)

    subprocess.check_call(["make", "clean"], cwd=target)


def main():
    project_root = Path(sys.argv[1])
    build_root = Path(sys.argv[2])
    target_root = Path(sys.argv[3])
    param_names = sys.argv[4:]

    for param_name in param_names:
        generate(project_root, build_root, target_root, param_name)


if __name__ == "__main__":
    main()
