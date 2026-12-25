cmake_minimum_required(VERSION 3.22.1)

project(discordshield_native C)

file(GLOB BYE_DPI_SRC "${CMAKE_CURRENT_SOURCE_DIR}/byedpi/*.c")

add_library(byedpi SHARED
    ${BYE_DPI_SRC}
    byedpi_jni.c
    hev_jni.c
)

target_include_directories(byedpi PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/byedpi")

target_compile_options(byedpi PRIVATE -std=c99 -O2 -D_XOPEN_SOURCE=700 -Wno-unused-parameter -Wno-sign-compare)
target_compile_definitions(byedpi PRIVATE ANDROID_APP)

target_link_libraries(byedpi PRIVATE android log dl)
target_link_options(byedpi PRIVATE "-Wl,--wrap=daemon" "-Wl,-z,max-page-size=16384")
