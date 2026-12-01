# Wrapper project: builds upstream PhASAR as a subproject (sanitized, static) and the harnesses
# against its library targets. Configured by mayhem/build.sh.
cmake_minimum_required(VERSION 3.23...4.2)
project(phasar_fuzz LANGUAGES C CXX)

add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../.. phasar)

set(FUZZ_ENGINE "" CACHE STRING "libFuzzer link flag")
set(STANDALONE_MAIN "" CACHE FILEPATH "run-once driver (C)")

set(PHASAR_FUZZ_LIBS phasar_llvm_pointer phasar_llvm_controlflow phasar_llvm_typehierarchy
    phasar_taintconfig phasar_llvm_db)

set(LSAN_OFF_SRC "" CACHE FILEPATH "mayhem/lsan_off.cc (passed by build.sh)")
add_library(fuzz_lsan_off OBJECT ${LSAN_OFF_SRC})
add_library(fuzz_standalone_main OBJECT ${STANDALONE_MAIN})
set_source_files_properties(${STANDALONE_MAIN} PROPERTIES LANGUAGE C)

foreach(h fuzz_alias_ir fuzz_icfg_ir fuzz_ifds_ir fuzz_aliasset_json fuzz_callgraph_json fuzz_taintconfig_json
          fuzz_typehierarchy_json)
  add_executable(${h} ${h}.cpp $<TARGET_OBJECTS:fuzz_lsan_off>)
  target_link_libraries(${h} PRIVATE ${PHASAR_FUZZ_LIBS})
  target_link_options(${h} PRIVATE ${FUZZ_ENGINE})
  target_compile_features(${h} PRIVATE cxx_std_20)
  add_executable(${h}-standalone ${h}.cpp $<TARGET_OBJECTS:fuzz_lsan_off>
                 $<TARGET_OBJECTS:fuzz_standalone_main>)
  target_link_libraries(${h}-standalone PRIVATE ${PHASAR_FUZZ_LIBS})
  target_compile_features(${h}-standalone PRIVATE cxx_std_20)
endforeach()

# The IFDS/IDE solver target additionally needs the (heavier) data-flow analysis library.
foreach(h fuzz_ifds_ir fuzz_ifds_ir-standalone)
  target_link_libraries(${h} PRIVATE phasar_llvm_ifdside)
endforeach()

add_executable(phasar_selftest selftest.cpp $<TARGET_OBJECTS:fuzz_lsan_off>)
target_link_libraries(phasar_selftest PRIVATE ${PHASAR_FUZZ_LIBS})
target_compile_features(phasar_selftest PRIVATE cxx_std_20)
