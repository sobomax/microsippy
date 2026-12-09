# ESP32 "classic" OpenEth SIP guest, run on QEMU's "esp32" machine.
#
# The five lines below are the ESP-IDF project boilerplate, in this exact
# order, for the build system to find the project root.
cmake_minimum_required(VERSION 3.5)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(sip_guest)
