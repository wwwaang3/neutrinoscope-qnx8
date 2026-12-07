cmake_minimum_required(VERSION 3.22)
project(qnx8_rt_demo C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

add_executable(qnx8_rt_demo src/main.c)
target_compile_options(qnx8_rt_demo PRIVATE -Wall -Wextra -Werror)
target_compile_definitions(qnx8_rt_demo PRIVATE _QNX_SOURCE)
