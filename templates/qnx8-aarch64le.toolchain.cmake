# QNX SDP 8.0 AArch64 Little-Endian Cross-Compilation Toolchain
# Source qnxsdp-env.sh before invoking cmake:
#   source $QNX_SDP_ROOT/qnxsdp-env.sh
cmake_minimum_required(VERSION 3.22)

set(CMAKE_SYSTEM_NAME QNX)
set(CMAKE_SYSTEM_PROCESSOR aarch64)

set(QNX_ARCH_TUPLE gcc_ntoaarch64le)

set(CMAKE_C_COMPILER qcc)
set(CMAKE_C_COMPILER_TARGET ${QNX_ARCH_TUPLE})

# QNX SDP 8.0: use q++ directly (qcc -lang-c++ is deprecated)
set(CMAKE_CXX_COMPILER q++)
set(CMAKE_CXX_COMPILER_TARGET ${QNX_ARCH_TUPLE})

if(DEFINED ENV{QNX_TARGET})
    set(CMAKE_SYSROOT "$ENV{QNX_TARGET}/aarch64le")
    set(CMAKE_FIND_ROOT_PATH "$ENV{QNX_TARGET}/aarch64le")
endif()

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
