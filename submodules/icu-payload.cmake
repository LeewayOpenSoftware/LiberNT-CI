# SPDX-License-Identifier: GPL-3.0-only
# SPDX-FileCopyrightText: 2026 Ahmed ARIF
#
# Full ICU built by LiberNT from the pinned upstream Unicode ICU source archive.
# It replaces the converter-only build artifact in the installed image.

set(ICU_PAYLOAD_RELEASE "72.1-1")
set(ICU_PAYLOAD_VERSION "72.1")
set(ICU_PAYLOAD_SOURCE_TAG "release-72-1")
set(ICU_PAYLOAD_SOURCE_URL "https://github.com/unicode-org/icu/releases/download/release-72-1/icu4c-72_1-src.tgz")
set(ICU_PAYLOAD_SOURCE_SHA256 "a2d2d38217092a7ed56635e34467f92f976b370e20182ad325edea6681a71d68")
set(ICU_PAYLOAD_TOOLCHAIN "llvm-mingw-20260616")
set(ICU_PAYLOAD_EXPORT_COUNT 1560)
set(ICU_PAYLOAD_MIN_SIZE 20000000)
set(ICU_PAYLOAD_SHA256_arm64 "9d5d74e3f85066116953d168303d0577e2a218bfc48ed12b003fb9339906e8c8")
set(ICU_PAYLOAD_SHA256_amd64 "5c583b89b122298d6e9765a2537ad30dea7327a1a1ac13a62ab9048aa67f53aa")
set(ICU_PAYLOAD_SHA256_i386 "fe20c270f6a464309844ba4a79203cb0b8aa70d61f0bfc15ffcf46a39d60492e")
set(ICU_PAYLOAD "" CACHE FILEPATH "Local native ICU payload .zip used instead of downloading the release asset")
set(ICU_WOW64_PAYLOAD "" CACHE FILEPATH "Local i386 ICU payload .zip for SysWOW64")

include("${CMAKE_CURRENT_LIST_DIR}/payload-download.cmake")

if(ARM64EC_RUNTIME)
    return()
endif()

find_program(ICU_PAYLOAD_PYTHON_EXECUTABLE NAMES python3 python REQUIRED NO_CMAKE_FIND_ROOT_PATH)

function(_libernt_prepare_icu_payload payload_arch local_payload output_dll output_license output_provenance)
    set(_payload_hash "${ICU_PAYLOAD_SHA256_${payload_arch}}")
    if(NOT _payload_hash)
        message(FATAL_ERROR "No hashed ICU payload for ${payload_arch} release ${ICU_PAYLOAD_RELEASE}")
    endif()

    set(_payload_name "libernt-icu-${ICU_PAYLOAD_RELEASE}-${payload_arch}.zip")
    set(_payload_dir "${REACTOS_BINARY_DIR}/submodules/icu-payload")
    set(_payload_extract "${_payload_dir}/${ICU_PAYLOAD_RELEASE}/${payload_arch}")
    file(MAKE_DIRECTORY "${_payload_dir}")

    if(NOT "${local_payload}" STREQUAL "")
        get_filename_component(_payload_zip "${local_payload}" ABSOLUTE)
        if(NOT EXISTS "${_payload_zip}")
            message(FATAL_ERROR "ICU payload does not exist: ${_payload_zip}")
        endif()
    else()
        set(_payload_zip "${_payload_dir}/${_payload_name}")
        libernt_download_payload(LiberNT/LiberNT "icu-${ICU_PAYLOAD_RELEASE}" "${_payload_name}"
            "${_payload_zip}" "${_payload_hash}" _payload_error)
        if(NOT _payload_error STREQUAL "")
            message(FATAL_ERROR "Downloading the required ICU payload failed: ${_payload_error}")
        endif()
    endif()

    file(SHA256 "${_payload_zip}" _payload_zip_hash)
    if(NOT _payload_zip_hash STREQUAL _payload_hash)
        message(FATAL_ERROR "ICU payload ${_payload_zip} has SHA256 ${_payload_zip_hash}, expected ${_payload_hash}")
    endif()

    set(_payload_stamp "${_payload_extract}/.payload-sha256")
    set(_payload_extracted_hash "")
    if(EXISTS "${_payload_stamp}")
        file(READ "${_payload_stamp}" _payload_extracted_hash)
    endif()
    if(NOT _payload_extracted_hash STREQUAL _payload_zip_hash)
        file(REMOVE_RECURSE "${_payload_extract}")
        file(MAKE_DIRECTORY "${_payload_extract}")
        file(ARCHIVE_EXTRACT INPUT "${_payload_zip}" DESTINATION "${_payload_extract}")
        file(WRITE "${_payload_stamp}" "${_payload_zip_hash}")
    endif()
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_payload_zip}")

    set(_payload_dll "${_payload_extract}/system32/icu.dll")
    set(_payload_license "${_payload_extract}/licenses/ICU-LICENSE")
    set(_payload_manifest "${_payload_extract}/payload.json")
    foreach(_payload_file "${_payload_dll}" "${_payload_license}" "${_payload_manifest}")
        if(NOT EXISTS "${_payload_file}")
            message(FATAL_ERROR "The ICU payload lacks ${_payload_file}")
        endif()
    endforeach()

    execute_process(
        COMMAND "${ICU_PAYLOAD_PYTHON_EXECUTABLE}" "${REACTOS_SOURCE_DIR}/sdk/tools/icu_payload_verify.py"
            --dll "${_payload_dll}" --manifest "${_payload_manifest}"
            --arch "${payload_arch}" --release "${ICU_PAYLOAD_RELEASE}"
            --icu-version "${ICU_PAYLOAD_VERSION}" --min-size "${ICU_PAYLOAD_MIN_SIZE}"
            --export-count "${ICU_PAYLOAD_EXPORT_COUNT}"
            --require-export u_getVersion --require-export u_strlen
            --require-export ulocdata_getCLDRVersion --require-export ucol_clone
        RESULT_VARIABLE _verify_result
        OUTPUT_VARIABLE _verify_output
        ERROR_VARIABLE _verify_error
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_STRIP_TRAILING_WHITESPACE)
    if(NOT _verify_result EQUAL 0)
        message(FATAL_ERROR "${_verify_error}")
    endif()

    # The published 72.1-1 archive predates the corrected SPDX identifier in
    # its internal manifest. This installed provenance file is authoritative;
    # the complete upstream notice file is installed beside it.
    set(_payload_provenance "${_payload_extract}/ICU-PAYLOAD.json")
    file(WRITE "${_payload_provenance}"
        "{\n"
        "  \"name\": \"libernt-icu\",\n"
        "  \"release\": \"${ICU_PAYLOAD_RELEASE}\",\n"
        "  \"arch\": \"${payload_arch}\",\n"
        "  \"icu\": \"${ICU_PAYLOAD_VERSION}\",\n"
        "  \"license\": \"Unicode-DFS-2016\",\n"
        "  \"third_party_notices\": \"ICU-LICENSE\",\n"
        "  \"source_tag\": \"${ICU_PAYLOAD_SOURCE_TAG}\",\n"
        "  \"source_url\": \"${ICU_PAYLOAD_SOURCE_URL}\",\n"
        "  \"source_sha256\": \"${ICU_PAYLOAD_SOURCE_SHA256}\",\n"
        "  \"toolchain\": \"${ICU_PAYLOAD_TOOLCHAIN}\",\n"
        "  \"payload_sha256\": \"${_payload_zip_hash}\"\n"
        "}\n")

    file(SIZE "${_payload_zip}" _payload_zip_size)
    message(STATUS "ICU ${ICU_PAYLOAD_RELEASE} ${payload_arch}: ${_verify_output}; "
        "zip ${_payload_zip_size} bytes; source SHA256 ${ICU_PAYLOAD_SOURCE_SHA256}")

    set(${output_dll} "${_payload_dll}" PARENT_SCOPE)
    set(${output_license} "${_payload_license}" PARENT_SCOPE)
    set(${output_provenance} "${_payload_provenance}" PARENT_SCOPE)
endfunction()

_libernt_prepare_icu_payload("${ARCH}" "${ICU_PAYLOAD}"
    _icu_native_dll _icu_native_license _icu_native_provenance)
add_cd_file(FILE "${_icu_native_dll}" DESTINATION reactos/system32 NAME_ON_CD icu.dll FOR all)
add_cd_file(FILE "${_icu_native_license}" DESTINATION reactos/3rdParty NAME_ON_CD ICU-LICENSE FOR all)
add_cd_file(FILE "${_icu_native_provenance}" DESTINATION reactos/3rdParty NAME_ON_CD ICU-PAYLOAD.json FOR all)
set_property(GLOBAL APPEND PROPERTY CI_SYSTEM_FILES "${_icu_native_dll}")

if(ENABLE_WOW64 AND NOT ARCH STREQUAL "i386")
    _libernt_prepare_icu_payload(i386 "${ICU_WOW64_PAYLOAD}"
        _icu_wow64_dll _icu_wow64_license _icu_wow64_provenance)
    add_cd_file(FILE "${_icu_wow64_dll}" DESTINATION reactos/SysWOW64 NAME_ON_CD icu.dll FOR all)
    add_cd_file(FILE "${_icu_wow64_license}" DESTINATION reactos/3rdParty NAME_ON_CD ICU-LICENSE-x86 FOR all)
    add_cd_file(FILE "${_icu_wow64_provenance}" DESTINATION reactos/3rdParty NAME_ON_CD ICU-PAYLOAD-x86.json FOR all)
    set_property(GLOBAL APPEND PROPERTY CI_SYSTEM_FILES "${_icu_wow64_dll}")
endif()
