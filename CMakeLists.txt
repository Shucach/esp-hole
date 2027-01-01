# EspHole - network-wide DNS ad blocker for ESP32-C3 / ESP32-S3 (ESP-IDF v5.5)
cmake_minimum_required(VERSION 3.16)

set(PROJECT_VER "1.2.0")
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
# lwIP remembers the MAC addresses of 10 hosts only.  A DNS server talks to every
# host in the network: with more active ones the entries, also the gateway's,
# would be thrown out all the time.  Not more than needed: an address that does
# not answer holds 3 packets in the heap for seconds (with a queue of 1 a client
# that asks A + AAAA + HTTPS at once would lose answers).
idf_build_set_property(COMPILE_DEFINITIONS "ARP_TABLE_SIZE=20" APPEND)
project(esphole)
