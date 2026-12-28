# SPDX-License-Identifier: Apache-2.0
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT CMAKE_C_COMPILER_ID STREQUAL "Clang"
   OR NOT CMAKE_C_COMPILER_VERSION MATCHES "^19[.]")
  message(FATAL_ERROR "Live patching requires Linux and Clang 19. Set CC=clang-19 or configure with -DVPP_ENABLE_LIVEPATCH=OFF.")
endif()
enable_language(CXX)
find_package(LLVM 19.1 REQUIRED CONFIG HINTS /usr/lib/llvm-19/lib/cmake/llvm)
find_package(OpenSSL 1.1.1 REQUIRED)
set(VPP_USE_LTO OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
string(RANDOM LENGTH 32 ALPHABET 0123456789abcdef VPP_PATCH_BUILD)
file(WRITE "${CMAKE_BINARY_DIR}/livepatch-build-id" "${VPP_PATCH_BUILD}\n")
# A release archive records its revision during extraction. A dirty checkout
# can still build and load manual packages but cannot be a commit baseline.
set(revision_file "${CMAKE_BINARY_DIR}/livepatch-commit")
file(REMOVE "${revision_file}")
if(EXISTS "${CMAKE_SOURCE_DIR}/../.git")
  execute_process(COMMAND git status --porcelain --untracked-files=all -- .
    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}" OUTPUT_VARIABLE changes RESULT_VARIABLE status)
  if(status EQUAL 0 AND NOT changes)
    execute_process(COMMAND git rev-parse --verify HEAD
      WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}" OUTPUT_VARIABLE revision RESULT_VARIABLE status)
    if(status EQUAL 0)
      file(WRITE "${revision_file}" "${revision}")
    endif()
  endif()
endif()
add_compile_definitions(VPP_PATCH_BUILD="${VPP_PATCH_BUILD}")
add_library(vpp_patch_pass MODULE tools/vpp-livepatch/pass.cpp)
target_include_directories(vpp_patch_pass SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS})
target_compile_features(vpp_patch_pass PRIVATE cxx_std_17)
target_compile_options(vpp_patch_pass PRIVATE -fno-rtti)
# The pass runs inside the host compiler, outside the sanitized VPP process.
if(VPP_ENABLE_SANITIZE_ADDR)
  target_compile_options(vpp_patch_pass PRIVATE -fno-sanitize=address)
  target_link_options(vpp_patch_pass PRIVATE -fno-sanitize=address)
endif()
target_link_libraries(vpp_patch_pass PRIVATE LLVM)
# Ninja may start compiling consumers before a library dependency has
# linked. The compiler needs the actual module file for every C object.
add_custom_target(vpp_patch_pass_ready DEPENDS "$<TARGET_FILE:vpp_patch_pass>")
install(PROGRAMS tools/vpp-livepatch/vpp-livepatch DESTINATION ${VPP_RUNTIME_DIR} COMPONENT vpp-dev)
install(FILES "${CMAKE_BINARY_DIR}/livepatch-build-id" DESTINATION share/vpp COMPONENT vpp-dev)

function(vpp_patch_instrument target)
  add_dependencies(${target} vpp_patch_pass_ready)
  target_compile_options(${target} PRIVATE
    "$<$<COMPILE_LANGUAGE:C>:-fpass-plugin=$<TARGET_FILE:vpp_patch_pass>>")
endfunction()
