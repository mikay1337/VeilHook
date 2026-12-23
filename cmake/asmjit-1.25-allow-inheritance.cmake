#==============================================================================
# AsmJit 1.25 source patch: make x86::Assembler inheritable
#
# AsmJit 1.25 sealed its emitter classes (`class ASMJIT_VIRTAPI Assembler
# final`), which breaks VeilHook's public `CodeBuilder`, which derives from
# `asmjit::x86::Assembler` (ADR-0015). Sealing the class is an upstream ABI
# policy choice, not a feature VeilHook relies on, so the patch removes the
# single `final` specifier.
#
# Invoked as a FetchContent PATCH_COMMAND and idempotently by configure:
#
#   cmake -DASMJIT_DIR=<source tree> -P cmake/asmjit-1.25-allow-inheritance.cmake
#
# The script fails loudly when the expected declaration or version is missing,
# so a new AsmJit revision cannot silently inherit an unapplied patch.
#==============================================================================

if (NOT DEFINED ASMJIT_DIR OR "${ASMJIT_DIR}" STREQUAL "")
    message(FATAL_ERROR "asmjit-1.25-allow-inheritance.cmake: ASMJIT_DIR is required")
endif()

set(_version_header "${ASMJIT_DIR}/asmjit/core/build_defs.h")
set(_assembler_header "${ASMJIT_DIR}/asmjit/x86/x86_assembler.h")

foreach(_required IN ITEMS "${_version_header}" "${_assembler_header}")
    if (NOT EXISTS "${_required}")
        message(FATAL_ERROR
            "asmjit-1.25-allow-inheritance.cmake: '${_required}' is missing; "
            "this patch only applies to the AsmJit 1.25 source layout.")
    endif()
endforeach()

file(READ "${_version_header}" _build_defs)
if (NOT _build_defs MATCHES "ASMJIT_LIBRARY_MAKE_VERSION\\(1, 25, 0\\)")
    message(FATAL_ERROR
        "asmjit-1.25-allow-inheritance.cmake: the tree does not declare AsmJit "
        "1.25.0; review this patch against the new revision instead of "
        "applying it blindly.")
endif()

file(READ "${_assembler_header}" _assembler)
if (_assembler MATCHES "class ASMJIT_VIRTAPI Assembler final")
    string(REPLACE
        "class ASMJIT_VIRTAPI Assembler final"
        "class ASMJIT_VIRTAPI Assembler"
        _assembler_patched "${_assembler}")
    file(WRITE "${_assembler_header}" "${_assembler_patched}")
    message(STATUS "[asmjit] patch: x86::Assembler is inheritable (VeilHook CodeBuilder)")
elseif (_assembler MATCHES "class ASMJIT_VIRTAPI Assembler[ \t\r\n]")
    # Already applied (FetchContent re-populate or a pre-patched source tree).
else()
    message(FATAL_ERROR
        "asmjit-1.25-allow-inheritance.cmake: no "
        "'class ASMJIT_VIRTAPI Assembler' declaration found in "
        "'${_assembler_header}'; the upstream layout changed.")
endif()
