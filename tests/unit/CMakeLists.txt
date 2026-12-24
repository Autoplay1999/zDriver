cmake_minimum_required(VERSION 3.20)
project(zDriverUnitTests CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(UnitTest UnitTest.cpp)

target_include_directories(UnitTest PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../../external/nirvana/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../../external/zlib)

target_link_libraries(UnitTest PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../../out/deps/zlib.lib
    bcrypt)
