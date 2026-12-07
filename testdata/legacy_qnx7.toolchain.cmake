# Legacy QNX 7.x toolchain with deprecated flags
cmake_minimum_required(VERSION 3.16)
set(CMAKE_SYSTEM_NAME QNX)
set(CMAKE_C_COMPILER qcc)
set(CMAKE_C_COMPILER_TARGET gcc_ntoarmv7le)
set(CMAKE_CXX_COMPILER qcc)
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -lang-c++")
add_definitions(-DUSE_IO_PKT)
link_libraries(socket)
