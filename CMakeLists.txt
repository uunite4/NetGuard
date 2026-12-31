
cmake_minimum_required(VERSION 3.21)

project(NetGuard
    VERSION 1.0
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Dependencies
find_package(PcapPlusPlus CONFIG REQUIRED)
find_package(Slint CONFIG REQUIRED)

# Application
add_executable(NetGuard
    src/main.cpp
    src/onPacketArrives.cpp
)

target_include_directories(NetGuard PRIVATE
    ${PROJECT_SOURCE_DIR}/include
)

# Slint UI
SLINT_TARGET_SOURCES(NetGuard
    gui/main.slint
)

# Linking
target_link_libraries(NetGuard PRIVATE
    PcapPlusPlus::Common++
    PcapPlusPlus::Packet++
    PcapPlusPlus::Pcap++
    Slint::Slint
)
