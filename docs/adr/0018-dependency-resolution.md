# ADR-0018 — Dependencies resolve through find_package, with a FetchContent fallback

- Status: **Accepted**
- Date: 2026-12-22
- Last revised: 2026-12-22
- Stage: post-1.0.0 (build hygiene)
- Owner approval: approved (2026-12-23) for replacing vendored submodules with
  `find_package` + `FetchContent`, and for the repo-owned
  AsmJit-1.25 inheritance patch over patching the fork.

## 1. Context

Stages 2 and 8 vendored the decoder and code generator as git submodules under
`thirdparty/` (`zydis`, `asmjit`) and taught `cmake/zydis.cmake` and
`cmake/asmjit.cmake` to prefer the repository-local tree over a pinned
`FetchContent` archive. Three properties of that arrangement became a problem
after the `v1.0.0` release:

1. **Submodules are a checkout burden** for consumers and CI: a fresh clone
   without `--recursive` gets empty directories, and the resolver treated a
   non-empty directory without `CMakeLists.txt` as a hard error.
2. **No `find_package` path existed**, so a user who already had Zydis 4.1.1 or
   AsmJit installed (vcpkg, Conan, a distro package, or a previous
   `cmake --install`) still downloaded and built a second copy. That is
   especially wrong for AsmJit, which is a *public* dependency
   (ADR-0015): two AsmJit copies in one binary is an ODR/ABI hazard, and the
   exported `asmjit::asmjit` target already exists in the installed package.
3. **The `thirdparty/` trees are dead weight** in the repository: three
   gitlinks plus a two-line `CMakeLists.txt` that no longer expresses policy
   on its own.

## 2. Decision

### 2.1 Resolution order

Each dependency resolves in this order, and the first match wins:

1. **Explicit local source** — `VEILHOOK_ZYDIS_SOURCE_DIR`,
   `VEILHOOK_ZYCORE_SOURCE_DIR`, `VEILHOOK_ASMJIT_SOURCE_DIR`. A
   supplied-but-invalid path is a configure error; it never falls back to a
   different revision.
2. **Installed package** — `find_package(zydis CONFIG)`,
   `find_package(Zycore CONFIG)`, `find_package(asmjit CONFIG)`.
3. **`FetchContent`** of the pinned upstream archive, verified by SHA-256.

Zycore is resolved only when Zydis is built from source: an explicit
`VEILHOOK_ZYCORE_SOURCE_DIR`, then the Zycore bundled in the local Zydis
checkout (`<zydis>/dependencies/zycore`), then `find_package(Zycore)`, then the
pinned Zycore 1.5.1 archive. An installed Zydis package already depends on its
own Zycore, so nothing else is needed.

### 2.2 Pins

| Component | Pin | Archive SHA-256 |
| --- | --- | --- |
| Zydis | upstream tag `v4.1.1` | `45c6d4d499a1cc80780f7834747c637509777c01dca1e98c5e7c0bfaccdb1514` |
| Zycore | commit `53f6d2730d29b7d6399154501bc65c1c89f0b0fd` (1.5.1) | `20037edf4beb001eb825b99e959afb1949b7a94a1648180bc2995329275496f5` |
| AsmJit | `mikay1337/asmjit` commit `c5e044a02494a0f01c2399940b7cd50e59880d67` (1.25.0) | `8d170bc40b5c8808ef3ebfa404e15b15f94c454f1ee4f25e4c8d9e2d9ac0fea2` |

The Zydis URL moves from the pinned commit to the release tag; the tag archive
contains the same 4.1.1 decoder sources and does not contain its Zycore
submodule, which is why Zycore stays pinned separately at the revision the
4.1.1 release was built against.

AsmJit keeps coming from the fork, because that is the source the project
tested against. AsmJit 1.25 is an upstream-master snapshot (it is not a
VeilHook-specific fork), so it is pinned to the exact commit rather than a
branch, and the fork stream matches upstream commit-for-commit.

### 2.3 Upstream patch: AsmJit 1.25 seals its emitter classes

AsmJit 1.25 declares `class ASMJIT_VIRTAPI Assembler final`
(`asmjit/x86/x86_assembler.h`), and `Builder`/`Compiler` likewise. The public
`CodeBuilder` derives from `asmjit::x86::Assembler` (ADR-0015), so an unpatched
1.25 tree fails to compile with `C3246: cannot inherit from ... as it has been
declared as 'final'`.

Sealing the class is an upstream ABI policy, not a feature VeilHook depends on,
so the repository owns a one-line patch:
`cmake/asmjit-1.25-allow-inheritance.cmake` removes the `final` specifier from
the `x86::Assembler` declaration.

- The `FetchContent` declaration applies it with `PATCH_COMMAND` on
  `SOURCE_DIR`, so a fresh download is patched before it is added.
- The script is idempotent (re-running on a patched tree is a no-op) and
  **fails loudly** if the tree is not AsmJit 1.25.0 or the expected declaration
  is missing, so a future AsmJit revision cannot silently inherit an unapplied
  patch.
- An explicit `VEILHOOK_ASMJIT_SOURCE_DIR` tree is **never modified**: configure
  fails with the exact patch command to run.
- An installed AsmJit package is checked too, because it ships its headers to
  consumers. A package built from sealed sources is rejected with the same
  explanation, since the consumer's `CodeBuilder` would otherwise fail in their
  build rather than here.

The alternative — patching the fork and pinning that commit — was rejected
because it puts a VeilHook-specific change into a third-party repository and
makes the pin depend on someone else's branch state. A repository-owned patch
is reviewable, reproducible, and applies to the pristine upstream archive.

### 2.4 Verification that survives a package

`find_package` results are still checked:

- Zydis: the package must provide `Zydis::Zydis`; source builds are still
  forced to static targets and checked for `ZYDIS_STATIC_BUILD`.
- AsmJit: the package must provide `asmjit::asmjit`, must not be sealed
  (§2.3), and must be an imported **STATIC** library (a shared AsmJit is a
  configure error). Because upstream AsmJit ships no
  `-config-version.cmake`, the version is read from
  `asmjit/core/build_defs.h` (1.19+) or `asmjit/core/api-config.h` (1.18) via
  the imported target's include directories; a mismatch with 1.25.0 is a
  configure **warning**, since the version is a matter of the consumer's
  chosen package, not of VeilHook's build.
- Source builds keep the existing compile-definition and target-type checks,
  the version check on either the 1.19+ or 1.18 tree layout, the inheritance
  check, and the `SYSTEM` property on third-party targets.

### 2.5 What is removed

- `thirdparty/` (gitlinks, `thirdparty/CMakeLists.txt`) and `.gitmodules`.
- Any documentation that described submodules as the preferred path.

`FetchContent` keeps populating `out/build/<preset>/_deps`, and
`add_subdirectory` keeps using the build-tree `thirdparty/` directory names for
source builds, so nothing outside the repository changes.

### 2.6 ASan

An installed AsmJit is already compiled, so the sanitizer flags cannot be
propagated to it. An ASan build with an installed AsmJit prints a status line
that states the requirement; the source-tree path keeps propagating
`VEILHOOK_SANITIZER_FLAGS` to the AsmJit target — this is verified by the
`msvc-x64-asan` preset, which passes 33/33 against the fetched 1.25 tree.

## 3. Consequences

- A clone without submodules, a plain `cmake --preset`, and `vcpkg`-provided or
  distro-provided Zydis/AsmJit all configure.
- A developer who wants to patch a dependency sets the
  `VEILHOOK_*_SOURCE_DIR` override; nothing is silently substituted.
- The only network dependency is a `FetchContent` archive with a SHA-256 pin.
- The installed package surface is unchanged: `VeilHookConfig.cmake` still
  calls `find_dependency(asmjit CONFIG)` (and `find_dependency(zydis CONFIG)`
  for static builds), and those packages are installed next to VeilHook when
  built from source.
- Because `find_package` can now win, the AsmJit API version a consumer compiles
  against is the installed one; VeilHook warns when it differs from the tested
  version instead of hard-failing, which keeps the resolver useful for
  downstream packagers. The inheritance check is the one exception: a sealed
  AsmJit cannot build VeilHook at all, so it is a hard error wherever it
  appears.
- AsmJit 1.25 changes the ABI namespace to `asmjit::v1_25`; that is internal to
  the header macros, so no VeilHook source change is needed. The `final`
  removal does not change the AsmJit ABI — it only re-enables inheritance.

## 4. Verification

All five presets were configured from a clean build directory and ran the full
suite: `msvc-x64-debug` (33/33), `msvc-x64-release` (33/33),
`msvc-x64-shared` (34/34), `clang-cl-x64-debug` (33/33), `msvc-x64-asan`
(33/33). Both resolver paths were exercised: an installed `asmjit`/`zydis`
package (from a prior `cmake --install`) and the `FetchContent` archives with
`zydis_DIR`/`asmjit_DIR`/`Zycore_DIR` reported NOTFOUND.

Negative paths were checked as well: a local source tree that still declares
`Assembler final` and an installed package built from sealed sources both fail
configure with the patch command in the message, and re-running the patch on an
already-patched tree is a no-op.
