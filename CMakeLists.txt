cmake_minimum_required(VERSION 3.16)
project(Win32ProcessMonitor CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
add_compile_definitions(UNICODE _UNICODE)

add_library(rules STATIC RuleEngine.cpp)
target_include_directories(rules PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

add_executable(ProcessMonitor main.cpp GetProcess.cpp ProcessesMonitor.cpp)
target_link_libraries(ProcessMonitor PRIVATE rules)

add_executable(rule_engine_tests tests/rule_engine_tests.cpp)
target_link_libraries(rule_engine_tests PRIVATE rules)

# Demo helper named like a PDF reader so that the rule can be triggered safely.
add_executable(SumatraPDF tools/fake_pdf_reader.cpp)

if(MINGW)
  target_link_options(ProcessMonitor PRIVATE -municode)
endif()

enable_testing()
add_test(NAME rule_engine_tests COMMAND rule_engine_tests)
