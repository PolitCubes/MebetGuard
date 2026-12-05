# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 PolitCubes
cmake_minimum_required(VERSION 3.18)

# Mebet Anticheat — native client guard of PolitCubes.
# Output per platform: the wrapper executable and the agent library (ТЗ §1: 1 exe + 1 dll).

# Version. Not kept in this file: CI tags every merge into master vX.Y.Z (minor + 1; a PR labelled "patch" or
# "major" bumps that part instead) — CHANGELOG.md, «Версии».
#   MEBET_VERSION       — X.Y.Z of this build: from CI (environment), else the latest vX.Y.Z tag behind HEAD, else 0.0.0.
#   MEBET_VERSION_LABEL — what the reports, the version resource and guard/version.txt say: X.Y.Z for the tagged
#                         commit itself, X.Y.Z-dev.<commit> for anything after it (a PR, a local build).
set(MEBET_VERSION "$ENV{MEBET_VERSION}")
set(MEBET_VERSION_LABEL "$ENV{MEBET_VERSION_LABEL}")
if(NOT MEBET_VERSION)
    execute_process(COMMAND git describe --tags --long --match "v[0-9]*.[0-9]*.[0-9]*"
                    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}" OUTPUT_VARIABLE _mebet_describe
                    OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET RESULT_VARIABLE _mebet_describe_rc)
    if(_mebet_describe_rc EQUAL 0 AND _mebet_describe MATCHES "^v([0-9]+\\.[0-9]+\\.[0-9]+)-([0-9]+)-g([0-9a-f]+)$")
        set(MEBET_VERSION "${CMAKE_MATCH_1}")
        if(CMAKE_MATCH_2 EQUAL 0)
            set(_mebet_label "${CMAKE_MATCH_1}")
        else()
            set(_mebet_label "${CMAKE_MATCH_1}-dev.${CMAKE_MATCH_3}")
        endif()
        if(NOT MEBET_VERSION_LABEL)
            set(MEBET_VERSION_LABEL "${_mebet_label}")
        endif()
    else()
        set(MEBET_VERSION "0.0.0")
    endif()
endif()
if(NOT MEBET_VERSION MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+$")
    message(FATAL_ERROR "MEBET_VERSION must be X.Y.Z, got '${MEBET_VERSION}'")
endif()
if(NOT MEBET_VERSION_LABEL)
    set(MEBET_VERSION_LABEL "${MEBET_VERSION}-dev")
endif()
if(NOT MEBET_VERSION_LABEL MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+(-[A-Za-z0-9.]+)?$")
    message(FATAL_ERROR "MEBET_VERSION_LABEL must be X.Y.Z or X.Y.Z-<letters, digits, dots>, got '${MEBET_VERSION_LABEL}'")
endif()

project(MebetGuard VERSION ${MEBET_VERSION} LANGUAGES C CXX)
message(STATUS "Mebet: version ${MEBET_VERSION_LABEL}")
# For the launcher: guard/version.txt beside the platform folders (tools/ci/build-win.ps1, build-posix.sh).
file(WRITE "${CMAKE_BINARY_DIR}/version.txt" "${MEBET_VERSION_LABEL}\n")

set(MEBET_BUILD_KIND "release" CACHE STRING
    "release: every module on, the build players get; test: VM/WSL off (stand); devtest: also dev_mode off (dev-mode CI). test and devtest are never signed")
set_property(CACHE MEBET_BUILD_KIND PROPERTY STRINGS release test devtest)
if(NOT MEBET_BUILD_KIND MATCHES "^(release|test|devtest)$")
    message(FATAL_ERROR "MEBET_BUILD_KIND must be release, test or devtest")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

# Static CRT everywhere on Windows: no vcruntime140.dll import that could be proxied, and
# the JVM's own runtime DLLs are never mixed with ours.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

find_package(Python3 REQUIRED COMPONENTS Interpreter)

# --- JNI / JVMTI headers from a JDK (not stored in the repository) -------------------------
set(MEBET_JAVA_HOME "$ENV{JAVA_HOME}" CACHE PATH "JDK whose include/ provides jni.h and jvmti.h")
# Not cached separately: a cached hit would survive a changed MEBET_JAVA_HOME and keep the headers of
# the old JDK (an x86 build silently took a 64-bit JDK's jni.h that way). An explicit
# -DMEBET_JNI_INCLUDE still wins.
find_path(MEBET_JNI_INCLUDE_FOUND jni.h PATHS "${MEBET_JAVA_HOME}/include" NO_DEFAULT_PATH)
if(MEBET_JNI_INCLUDE_FOUND)
    set(MEBET_JNI_INCLUDE "${MEBET_JNI_INCLUDE_FOUND}" CACHE PATH "JDK include/ with jni.h (defaults to MEBET_JAVA_HOME)")
    unset(MEBET_JNI_INCLUDE_FOUND CACHE)
endif()
if(NOT MEBET_JNI_INCLUDE)
    message(FATAL_ERROR "jni.h not found: set JAVA_HOME or -DMEBET_JAVA_HOME to a JDK")
endif()
if(WIN32)
    set(MEBET_JNI_MD win32)
elseif(APPLE)
    set(MEBET_JNI_MD darwin)
else()
    set(MEBET_JNI_MD linux)
endif()
set(MEBET_JNI_INCLUDES "${MEBET_JNI_INCLUDE}" "${MEBET_JNI_INCLUDE}/${MEBET_JNI_MD}")

# --- Target OS / architecture for the generated tables ------------------------------------
if(WIN32)
    set(MEBET_OS windows)
    # The Visual Studio generator names the arch (-A); with Ninja it is the compiler's own, set by the
    # developer environment it runs in (vcvarsall x64_arm64): ARM64 has 8-byte pointers like x64.
    string(TOLOWER "${CMAKE_GENERATOR_PLATFORM}${CMAKE_VS_PLATFORM_NAME}${CMAKE_CXX_COMPILER_ARCHITECTURE_ID}" _plat)
    if(_plat MATCHES "arm64")
        set(MEBET_ARCH arm64)
    elseif(_plat MATCHES "win32" OR CMAKE_SIZEOF_VOID_P EQUAL 4)
        set(MEBET_ARCH x86)
    else()
        set(MEBET_ARCH x64)
    endif()
elseif(APPLE)
    set(MEBET_OS macos)
    list(LENGTH CMAKE_OSX_ARCHITECTURES _n)
    if(_n GREATER 1)
        set(MEBET_ARCH universal)
    elseif(CMAKE_OSX_ARCHITECTURES MATCHES "x86_64" OR (NOT CMAKE_OSX_ARCHITECTURES AND CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64"))
        set(MEBET_ARCH x64)
    else()
        set(MEBET_ARCH arm64)
    endif()
else()
    set(MEBET_OS linux)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
        set(MEBET_ARCH arm64)
    else()
        set(MEBET_ARCH x64)
    endif()
endif()
message(STATUS "Mebet: ${MEBET_OS}/${MEBET_ARCH}, build kind ${MEBET_BUILD_KIND}")

# x86: keep frame pointers (/Oy-) in everything the guard links. Who asked for memory is told by walking
# the caller's frames (the EBP chain), and with /O2 an x86 compiler omits them. The Visual Studio
# generator passes /Oy- by itself (an MSBuild default), Ninja does not: an x86 guard built with it could
# not name the module behind an allocation and closed an honest game at start with foreign_code (215).
if(MSVC AND MEBET_ARCH STREQUAL "x86")
    string(APPEND CMAKE_C_FLAGS " /Oy-")
    string(APPEND CMAKE_CXX_FLAGS " /Oy-")
endif()

# The JNI/JVMTI calling convention is the machine's (__stdcall on Windows x86), and the headers
# decide it: a 64-bit JDK's jni.h there declares JNICALL empty (jni_md.h is picked by arch), so an
# x86 build against a 64-bit JDK produces a __cdecl Agent_OnLoad where the 32-bit JVM calls
# __stdcall — the JVM dies in JNI_CreateJavaVM before the VM is up. Refuse the mismatch here
# rather than at run time.
if(WIN32 AND MEBET_ARCH STREQUAL "x86")
    find_path(MEBET_JNI_ARCH_INCLUDE jni_md.h PATHS "${MEBET_JNI_INCLUDE}/win32" NO_DEFAULT_PATH)
    if(NOT MEBET_JNI_ARCH_INCLUDE)
        message(FATAL_ERROR "jni_md.h not found under ${MEBET_JNI_INCLUDE}/win32")
    endif()
    file(READ "${MEBET_JNI_ARCH_INCLUDE}/jni_md.h" _jni_md)
    if(NOT _jni_md MATCHES "define JNICALL __stdcall")
        message(FATAL_ERROR
            "an x86 build needs a 32-bit JDK's headers, but ${MEBET_JNI_INCLUDE} has no __stdcall "
            "JNICALL (it is a 64-bit JDK): pass -DMEBET_JAVA_HOME to a 32-bit JDK, e.g. "
            "C:/Program Files (x86)/<vendor>/<jdk>")
    endif()
    unset(MEBET_JNI_ARCH_INCLUDE CACHE)
endif()

find_package(Git QUIET)
set(MEBET_COMMIT "")
if(GIT_FOUND)
    execute_process(COMMAND "${GIT_EXECUTABLE}" rev-parse --short=12 HEAD
                    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}" OUTPUT_VARIABLE MEBET_COMMIT
                    OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
endif()

# --- Config → C++ tables (ТЗ §3: lists and levels are baked into the build) ---------------
set(MEBET_GEN "${CMAKE_BINARY_DIR}/generated")
file(MAKE_DIRECTORY "${MEBET_GEN}")
# Every file under config/ (config/README.md: common/ and one folder per mode) is an input of the generator.
file(GLOB_RECURSE MEBET_CONFIG_INPUTS CONFIGURE_DEPENDS
     "${CMAKE_SOURCE_DIR}/config/*.json" "${CMAKE_SOURCE_DIR}/config/*.pem" "${CMAKE_SOURCE_DIR}/config/*.txt")
# GlitchTip DSNs come from the environment at configure time (CI: the GLITCHTIP_ERRORS_DSN /
# GLITCHTIP_REPORTS_DSN repository secrets, release builds only), never from git: config/common/
# reporting.json keeps them empty. They go through a file in the build tree, not the command line,
# so no build log shows them; the file is rewritten only when a value changes. No variable = that
# channel is silent in this build (forks, local builds).
set(MEBET_DSN_FILE "${MEBET_GEN}/dsn_override.txt")
set(_mebet_dsn "errors_dsn=$ENV{MEBET_ERRORS_DSN}\nreports_dsn=$ENV{MEBET_REPORTS_DSN}\n")
set(_mebet_dsn_old "")
if(EXISTS "${MEBET_DSN_FILE}")
    file(READ "${MEBET_DSN_FILE}" _mebet_dsn_old)
endif()
if(NOT _mebet_dsn STREQUAL _mebet_dsn_old)
    file(WRITE "${MEBET_DSN_FILE}" "${_mebet_dsn}")
endif()
if("$ENV{MEBET_ERRORS_DSN}$ENV{MEBET_REPORTS_DSN}" STREQUAL "")
    message(STATUS "Mebet: no GlitchTip DSN in the environment, reporting channels silent")
else()
    message(STATUS "Mebet: GlitchTip DSN(s) from the environment")
endif()
unset(_mebet_dsn)
unset(_mebet_dsn_old)
add_custom_command(
    OUTPUT "${MEBET_GEN}/mebet_config.hpp" "${MEBET_GEN}/mebet_trust_data.hpp"
    COMMAND Python3::Interpreter "${CMAKE_SOURCE_DIR}/tools/gen_config.py"
            --config "${CMAKE_SOURCE_DIR}/config" --out "${MEBET_GEN}" --kind ${MEBET_BUILD_KIND}
            --os ${MEBET_OS} --arch ${MEBET_ARCH} --version ${MEBET_VERSION_LABEL} --commit "${MEBET_COMMIT}"
            --dsn-file "${MEBET_DSN_FILE}"
    DEPENDS ${MEBET_CONFIG_INPUTS} "${CMAKE_SOURCE_DIR}/tools/gen_config.py" "${MEBET_DSN_FILE}"
    COMMENT "Generating guard tables from config/"
    VERBATIM)
add_custom_target(mebet_config DEPENDS "${MEBET_GEN}/mebet_config.hpp" "${MEBET_GEN}/mebet_trust_data.hpp")
configure_file("${CMAKE_SOURCE_DIR}/cmake/mebet_version.h.in" "${MEBET_GEN}/mebet_version.h" @ONLY)

# --- Shared, platform-neutral code --------------------------------------------------------
add_library(mebet_common STATIC
    src/common/sha256.cpp
    src/common/strings.cpp
    src/common/json_writer.cpp
    src/common/jvm_args.cpp
    src/common/report.cpp)
target_include_directories(mebet_common PUBLIC src/common "${MEBET_GEN}")
add_dependencies(mebet_common mebet_config)
set_target_properties(mebet_common PROPERTIES POSITION_INDEPENDENT_CODE ON)

# GlitchTip delivery smoke (tests/native/report_smoke.cpp, .github/workflows/glitchtip.yml): the
# guard's report code and transport in a small executable. Off by default, never shipped.
option(MEBET_REPORT_SMOKE "Build mebet_report_smoke (GlitchTip delivery check)" OFF)

if(WIN32)
    add_subdirectory(src/windows)
else()
    add_subdirectory(src/posix)
endif()
