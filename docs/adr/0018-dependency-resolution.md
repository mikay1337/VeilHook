# ADR-0018 — Dependencies are built from source: pinned master archives, no find_package

- Status: **Accepted** (supersedes the earlier `find_package`-first revision)
- Date: 2026-12-22
- Last revised: 2026-12-24
- Stage: post-1.0.0 (build hygiene)
- Owner approval: approved (2026-12-23) for removing vendored submodules and
  for the repo-owned AsmJit-1.25 inheritance patch; approved (2026-12-24) for
  dropping `find_package` entirely and tracking upstream `master` through
  commit pins.

## 1. Context

Stages 2 and 8 vendored the decoder and code generator as git submodules under
`thirdparty/` (`zydis`, `asmjit`) and taught `cmake/zydis.cmake` and
`cmake/asmjit.cmake` to prefer the repository-local tree over a pinned
`FetchContent` archive. Three properties of that arrangement became a problem
after the `v1.0.0` release:

1. **Submodules are a checkout burden** for consumers and CI: a fresh clone
   without `--recursive` gets empty directories, and the resolver treated a
   non-empty directory without `CMakeLists.txt` as a hard error.
2. **The build could silently use a different library than the one tested.**
   An intermediate revision resolved through `find_package` first, so an
   installed Zydis or AsmJit won. That is a real hazard: Zydis' 4.1.1 → 5.0.0
   transition changed the decoder structures VeilHook reads, and AsmJit is a
   *public* dependency (ADR-0015) where two copies in one binary is an ODR/ABI
   hazard. The library that is linked must be the library that was built and
   tested here.
3. **The `thirdparty/` trees are dead weight** in the repository: three
   gitlinks plus a two-line `CMakeLists.txt` that no longer expresses policy
   on its own.

## 2. Decision

### 2.1 Resolution order

Each dependency resolves in this order, and the first match wins:

1. **A target already provided by the embedding project** — `asmjit::asmjit` or
   `Zydis::Zydis`. Nothing is fetched, validated or configured; the existing
   target is consumed as-is. This is what `add_subdirectory(VeilHook)` callers
   get, and it is checked with `if (TARGET ...)`, not `find_package`.
2. **Explicit local source** — `VEILHOOK_ZYDIS_SOURCE_DIR`,
   `VEILHOOK_ZYCORE_SOURCE_DIR`, `VEILHOOK_ASMJIT_SOURCE_DIR`. A
   supplied-but-invalid path is a configure error; it never falls back to a
   different revision.
3. **`FetchContent`** of the pinned upstream archive, verified by SHA-256.

Zycore is resolved only when Zydis is built from source: an explicit
`VEILHOOK_ZYCORE_SOURCE_DIR`, then the Zycore bundled in the local Zydis
checkout (`<zydis>/dependencies/zycore`), then the pinned Zycore archive.

**`find_package` is not used for the dependencies.** The only remaining
`find_dependency` calls are inside the *installed* `VeilHookConfig.cmake`, where
they resolve the packages that VeilHook itself installs next to it.

### 2.2 Pins: upstream `master`, locked to a commit

The dependency versions track upstream `master`, but each is pinned to an exact
commit so a build cannot change without a repository change and keeps its
integrity check (a `master` branch reference would drop the SHA-256 pin and let
upstream break the build at any time).

| Component | Upstream master commit | Version | Archive SHA-256 |
| --- | --- | --- | --- |
| Zydis | `4dccded0896c210b605fad30e14548870aa27ff3` | 5.0.0 | `577ca39a22913dfe474782e53830e55c8a1773ff894caba18f6df54785379057` |
| Zycore | `958804c4e26e72d40ac328f8a11fe3dd043fb74f` | 1.5.2 | `1063fcedad365de030110f137e910728c20a9c2f74f0288c037d6098474eccc9` |
| AsmJit | `c5e044a02494a0f01c2399940b7cd50e59880d67` (via `mikay1337/asmjit`) | 1.25.0 | `8d170bc40b5c8808ef3ebfa404e15b15f94c454f1ee4f25e4c8d9e2d9ac0fea2` |

The Zydis archive does not contain its Zycore submodule, which is why Zycore is
pinned separately at the revision upstream `master` builds against.

AsmJit comes from the fork because that is the source the project tested
against. That fork's `master` is a snapshot of upstream `asmjit/asmjit` master
(commit-for-commit), so it is pinned to the exact commit rather than a branch.

### 2.3 Zydis 5.0 API change

Zydis 5.0 removed `ZydisDecodedOperandMemDisp_::has_displacement`; displacement
presence is now stated by the raw displacement size. The single translation
unit that includes Zydis (`src/platform/windows/x64/ZydisDecoder.cpp`) reads
`mem.disp.size != 0` instead. Every other Zydis symbol the backend uses
(`ZydisDecoderInit`, `ZydisDecoderDecodeFull`, `ZydisCalcAbsoluteAddress`,
`ZydisRegisterGetString`, `ZydisMnemonicGetString`,
`ZydisRegisterGetLargestEnclosing`, the encoding/attribute/register enums) is
unchanged in 5.0.

Zydis and Zycore are still built with the decoder only: encoder, formatter,
segment API, tools, examples, tests, documentation, and shared libraries are
all off.

### 2.4 Upstream patch: AsmJit 1.25 seals its emitter classes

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
- A target provided by the embedding project is not checked or patched; the
  embedding project owns it.

The alternative — patching the fork and pinning that commit — was rejected
because it puts a VeilHook-specific change into a third-party repository and
makes the pin depend on someone else's branch state. A repository-owned patch
is reviewable, reproducible, and applies to the pristine upstream archive.

### 2.5 Verification after configuration

Source builds are checked, not trusted:

- Zydis and Zycore must be `STATIC_LIBRARY` targets and must define
  `ZYDIS_STATIC_BUILD` / `ZYCORE_STATIC_BUILD`.
- AsmJit must be a `STATIC_LIBRARY`, must define `ASMJIT_STATIC`, and must not
  be sealed (§2.4). A local tree whose declared version, layout or assembler
  declaration does not match the pin is a configure error.
- Zydis and Zycore declare their version in their own `CMakeLists.txt`, which is
  checked against the pin for both local and fetched trees.
- Third-party targets are marked `SYSTEM`, so warning and tidy policies apply to
  project code rather than upstream sources.

### 2.6 What is removed

- `thirdparty/` (gitlinks, `thirdparty/CMakeLists.txt`) and `.gitmodules`.
- The `find_package` path and the `asmjit_DIR`/`zydis_DIR`/`Zycore_DIR`
  plumbing in the installed-consumer test: the dependencies are now always
  installed next to VeilHook, so the consumer finds them through the prefix.

`FetchContent` populates `out/build/<preset>/_deps`, and `add_subdirectory`
keeps using the build-tree `thirdparty/` directory names, so nothing outside
the repository changes.

### 2.7 ASan

Every dependency is compiled in this build tree, so `VEILHOOK_SANITIZER_FLAGS`
is propagated to the AsmJit target and the ABI fingerprints agree. This is
verified by the `msvc-x64-asan` preset.

## 3. Consequences

- A clone without submodules and a plain `cmake --preset` configure; no vcpkg
  manifest or toolchain file is required.
- A build always links the dependency version recorded here. An installed
  Zydis or AsmJit on the machine cannot change what is built, which removes the
  class of failure where VeilHook silently compiled against a newer decoder.
- A developer who wants to use a different tree sets the
  `VEILHOOK_*_SOURCE_DIR` override; nothing is silently substituted.
- The only network dependency is a `FetchContent` archive with a SHA-256 pin.
- Updating a dependency is a deliberate, reviewable change: bump the revision,
  the version and the archive hash in the matching `cmake/*.cmake`, then rerun
  the suite. Following a moving `master` automatically is explicitly not a
  goal.
- The installed package surface is unchanged: `VeilHookConfig.cmake` still
  calls `find_dependency(asmjit CONFIG)` (and `find_dependency(zydis CONFIG)`
  for static builds), and those packages are installed next to VeilHook.
- AsmJit 1.25 changes the ABI namespace to `asmjit::v1_25`; that is internal to
  the header macros, so no VeilHook source change is needed. The `final`
  removal does not change the AsmJit ABI — it only re-enables inheritance.

## 4. Verification

All five presets were configured from a clean build directory and ran the full
suite against the FetchContent archives:

| Preset | Result |
| --- | --- |
| `msvc-x64-debug` | 33/33 |
| `msvc-x64-release` | 33/33 |
| `msvc-x64-shared` | 34/34 |
| `clang-cl-x64-debug` | 33/33 |
| `msvc-x64-asan` | 33/33 |

The negative paths were checked as well: a local source tree that still
declares `Assembler final` and a local tree whose Zydis/Zycore version does not
match the pin both fail configure with the cause in the message, and
re-running the patch on an already-patched tree is a no-op.
