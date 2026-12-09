#!/bin/bash -eu
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
################################################################################

# OSS-Fuzz build script for nsjail dependency-free packet and option parsers.
# Links only standalone parsing translation units (no protobuf/libnl required).

COMMON_FUZZ_FLAGS=(
  -std=c++20
  -fno-exceptions
  -D_GNU_SOURCE
  -D_FILE_OFFSET_BITS=64
  -I.
  -Wall
  -Wextra
  -Wno-unused
  -Wno-unused-parameter
)

$CXX $CXXFLAGS "${COMMON_FUZZ_FLAGS[@]}" \
  fuzz/nstun_packet_fuzzer.cc \
  nstun/ip.cc \
  nstun/udp.cc \
  nstun/icmp.cc \
  nstun/encap.cc \
  $LIB_FUZZING_ENGINE \
  -o "$OUT/nstun_packet_fuzzer"

$CXX $CXXFLAGS "${COMMON_FUZZ_FLAGS[@]}" \
  fuzz/nstun_encap_fuzzer.cc \
  nstun/encap.cc \
  $LIB_FUZZING_ENGINE \
  -o "$OUT/nstun_encap_fuzzer"

$CXX $CXXFLAGS "${COMMON_FUZZ_FLAGS[@]}" \
  fuzz/mnt_options_fuzzer.cc \
  $LIB_FUZZING_ENGINE \
  -o "$OUT/mnt_options_fuzzer"

cp fuzz/nstun_encap.dict "$OUT/nstun_encap_fuzzer.dict"

for target in nstun_packet nstun_encap mnt_options; do
  if [ -d "fuzz/corpus/${target}" ]; then
    zip -q -j "$OUT/${target}_fuzzer_seed_corpus.zip" "fuzz/corpus/${target}"/*
  fi
done
