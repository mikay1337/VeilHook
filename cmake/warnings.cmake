#==============================================================================
# Warning policy (PRD §12 Stage 0: "Warning policy, formatting, static
# analysis, sanitizer options").
#
# Only warnings that are stable and actionable for the supported toolchains are
# enabled. A warning that fires on valid code becomes project-wide noise and
# hides real defects.
#==============================================================================

include_guard(GLOBAL)

add_library(veilhook_warnings INTERFACE)
add_library(VeilHook::warnings ALIAS veilhook_warnings)

if (VEILHOOK_COMPILER_MSVC OR VEILHOOK_COMPILER_CLANG_CL)
    target_compile_options(veilhook_warnings INTERFACE
        /W4
        # C4251 fires on any standard-library member of an exported class,
        # including trivially copyable types such as std::string_view that need
        # no dll interface at all. Microsoft documents it as a false positive
        # for STL members, and there is no portable way to export them, so it
        # is disabled project-wide instead of sprinkling pragmas.
        /wd4251
        # C4275 fires on CodeBuilder (VEILHOOK_API) deriving from
        # asmjit::x86::Assembler, whose interface is header-inline; the base
        # carries no dll state (consumers compile the same AsmJit headers
        # and link the installed AsmJit), so the warning is benign.
        /wd4275
        /w14244   # 'operator': signed/unsigned mismatch
        /w14254   # operator on constant
        /w14263   # member function does not override any base class virtual
        /w14265   # class has virtual functions but non-virtual destructor
        /w14287   # unsigned/negative constant mismatch
        /w14296   # expression is always true/false
        /w14311   # pointer truncation
        /w14545   # expression before comma has no effect
        /w14546   # expression before comma has no effect
        /w14547   # expression before comma has no effect
        /w14549   # expression before comma has no effect
        /w14555   # expression has no effect
        /w14619   # pragma warning: there is no warning number
        /w14640   # thread-unsafe static initialization
        /w14826   # conversion is sign-extended
        /w14905   # wide string literal cast to 'LPSTR'
        /w14906   # string literal cast to 'LPWSTR'
        /w14928   # illegal copy-initialization
    )

    if (VEILHOOK_WARNINGS_AS_ERRORS)
        target_compile_options(veilhook_warnings INTERFACE /WX)
    endif()
endif()

if (VEILHOOK_ENABLE_CLANG_TIDY)
    find_program(VEILHOOK_CLANG_TIDY_EXE NAMES clang-tidy clang-tidy.exe)
    if (NOT VEILHOOK_CLANG_TIDY_EXE)
        message(WARNING
            "VEILHOOK_ENABLE_CLANG_TIDY=ON but clang-tidy was not found. "
            "Static analysis will be skipped.")
    else()
        set(CMAKE_CXX_CLANG_TIDY "${VEILHOOK_CLANG_TIDY_EXE}")
    endif()
endif()
