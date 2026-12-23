# Installed-consumer smoke test driver (Stage 13; ADR-0017).
#
# Invoked by CTest with -D variables from tests/CMakeLists.txt. It installs
# the current build into a test-local prefix, configures the consumer project
# against that prefix with find_package(VeilHook CONFIG), builds it, and runs
# the resulting executable.

foreach(required BUILD_DIR SOURCE_DIR PREFIX CONSUMER_BUILD GENERATOR
         CMAKE_BUILD_TYPE CMAKE_CXX_COMPILER CMAKE_CXX_COMPILER_ID
         CMAKE_CXX_COMPILER_VERSION)
    if (NOT DEFINED ${required} OR "${${required}}" STREQUAL "")
        message(FATAL_ERROR "run_consumer_test.cmake: missing ${required}")
    endif()
endforeach()

file(REMOVE_RECURSE "${PREFIX}" "${CONSUMER_BUILD}")

execute_process(
    COMMAND "${CMAKE_COMMAND}" --install "${BUILD_DIR}" --prefix "${PREFIX}"
    RESULT_VARIABLE install_result
    OUTPUT_VARIABLE install_output
    ERROR_VARIABLE install_error)
if (NOT install_result EQUAL 0)
    message(FATAL_ERROR
        "install failed (${install_result}):\n${install_output}\n${install_error}")
endif()

set(configure_args
    -S "${SOURCE_DIR}"
    -B "${CONSUMER_BUILD}"
    -G "${GENERATOR}"
    "-DCMAKE_BUILD_TYPE=${CMAKE_BUILD_TYPE}"
    "-DCMAKE_PREFIX_PATH=${PREFIX}"
    "-DCMAKE_CXX_COMPILER=${CMAKE_CXX_COMPILER}"
    "-DVEILHOOK_CONSUMER_SHARED=${VEILHOOK_SHARED}")
if (DEFINED CMAKE_C_COMPILER AND NOT "${CMAKE_C_COMPILER}" STREQUAL "")
    list(APPEND configure_args "-DCMAKE_C_COMPILER=${CMAKE_C_COMPILER}")
endif()
if (DEFINED CMAKE_MAKE_PROGRAM AND NOT "${CMAKE_MAKE_PROGRAM}" STREQUAL "")
    list(APPEND configure_args "-DCMAKE_MAKE_PROGRAM=${CMAKE_MAKE_PROGRAM}")
endif()

# Dependency packages resolved through find_package in the parent build are not
# installed into PREFIX, so pass their package directories along (ADR-0018).
if (DEFINED EXTRA_CONFIGURE_ARGS)
    list(APPEND configure_args ${EXTRA_CONFIGURE_ARGS})
endif()

execute_process(
    COMMAND "${CMAKE_COMMAND}" ${configure_args}
    RESULT_VARIABLE configure_result
    OUTPUT_VARIABLE configure_output
    ERROR_VARIABLE configure_error)
if (NOT configure_result EQUAL 0)
    message(FATAL_ERROR
        "consumer configure failed (${configure_result}):\n${configure_output}\n${configure_error}")
endif()

execute_process(
    COMMAND "${CMAKE_COMMAND}" --build "${CONSUMER_BUILD}" --config "${CMAKE_BUILD_TYPE}"
    RESULT_VARIABLE build_result
    OUTPUT_VARIABLE build_output
    ERROR_VARIABLE build_error)
if (NOT build_result EQUAL 0)
    message(FATAL_ERROR
        "consumer build failed (${build_result}):\n${build_output}\n${build_error}")
endif()

if (DEFINED ASAN_RUNTIME_DIR AND NOT "${ASAN_RUNTIME_DIR}" STREQUAL "")
    set(ENV{PATH} "${ASAN_RUNTIME_DIR};$ENV{PATH}")
endif()

find_program(CONSUMER_EXE veilhook_consumer
    PATHS "${CONSUMER_BUILD}" "${CONSUMER_BUILD}/bin"
    NO_DEFAULT_PATH)
if (NOT CONSUMER_EXE)
    message(FATAL_ERROR "consumer executable not found under ${CONSUMER_BUILD}")
endif()

execute_process(
    COMMAND "${CONSUMER_EXE}"
    RESULT_VARIABLE run_result
    OUTPUT_VARIABLE run_output
    ERROR_VARIABLE run_error)
message(STATUS "consumer output:\n${run_output}")
if (NOT run_result EQUAL 0)
    message(FATAL_ERROR
        "consumer run failed (${run_result}):\n${run_output}\n${run_error}")
endif()
