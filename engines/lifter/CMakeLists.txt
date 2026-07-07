# MeruDevTools native IL lifter (C++/LLVM 18).
#
# Mergen-style x86_64 -> LLVM IR lifting for native VM devirtualization,
# with an optional VTIL-Core bridge. Builds a static library `meru_lifter`
# plus a thin CLI `meru-lift` that the Rust orchestrator invokes.
#
# LLVM is optional: when LLVM 18 is not found the lifter builds in
# "IR-text stub" mode so the rest of the toolchain (and CI) stays green.
cmake_minimum_required(VERSION 3.20)
project(meru_lifter LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(MERU_LIFTER_WITH_LLVM "Link against LLVM 18 for real IR emission" ON)
option(MERU_LIFTER_WITH_VTIL "Enable VTIL-Core bridge" OFF)

set(MERU_LIFTER_SOURCES
    core/PeLoader.cpp
    core/LiftDriver.cpp
    semantics/X86Semantics.cpp
    analysis/DevirtPasses.cpp
    vtil_bridge/VtilBridge.cpp
)

add_library(meru_lifter STATIC ${MERU_LIFTER_SOURCES})
target_include_directories(meru_lifter PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

if(MERU_LIFTER_WITH_LLVM)
    find_package(LLVM 18 CONFIG QUIET)
    if(LLVM_FOUND)
        message(STATUS "meru_lifter: LLVM ${LLVM_PACKAGE_VERSION} at ${LLVM_DIR}")
        target_include_directories(meru_lifter PRIVATE ${LLVM_INCLUDE_DIRS})
        target_compile_definitions(meru_lifter PRIVATE ${LLVM_DEFINITIONS} MERU_HAVE_LLVM=1)
        llvm_map_components_to_libnames(LLVM_LIBS core support irreader passes analysis)
        target_link_libraries(meru_lifter PRIVATE ${LLVM_LIBS})
    else()
        message(WARNING "meru_lifter: LLVM 18 not found -> building IR-text stub mode")
        target_compile_definitions(meru_lifter PRIVATE MERU_HAVE_LLVM=0)
    endif()
else()
    target_compile_definitions(meru_lifter PRIVATE MERU_HAVE_LLVM=0)
endif()

if(MERU_LIFTER_WITH_VTIL)
    target_compile_definitions(meru_lifter PRIVATE MERU_HAVE_VTIL=1)
endif()

add_executable(meru-lift core/main.cpp)
target_link_libraries(meru-lift PRIVATE meru_lifter)

enable_testing()
add_executable(meru_lifter_tests test/LifterTests.cpp)
target_link_libraries(meru_lifter_tests PRIVATE meru_lifter)
add_test(NAME meru_lifter_tests COMMAND meru_lifter_tests)
