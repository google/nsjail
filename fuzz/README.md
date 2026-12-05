# nsjail Fuzzing Harnesses (libFuzzer / OSS-Fuzz)

Standalone, dependency-free fuzz targets for untrusted input parsers in `nsjail` (no `protobuf` or `libnl` required):

| Target | Entry Points Covered |
|---|---|
| `fuzz/nstun_packet_fuzzer.cc` | `nstun::handle_ip4`, `nstun::handle_ip6`, IPv6 extension-header chain (`skip_ipv6_ext_headers`), `nstun::handle_udp4/6`, `nstun::handle_icmp4/6`, and ICMP error/echo reply construction (both raw and structure-aware checksum-fixup modes; zero real host sockets). |
| `fuzz/nstun_encap_fuzzer.cc` | `nstun::parse_socks5_auth_reply`, `nstun::parse_socks5_connect_reply`, `nstun::find_end_of_headers`, `nstun::parse_http_connect_reply`, and `nstun::socks5_udp_unwrap_for_flow` (IPv4 and IPv6). |
| `fuzz/mnt_options_fuzzer.cc` | `mnt::extractGenericMountOptions` flag isolation and idempotency invariants. |

## Building & Running Locally

### With libFuzzer + ASan/UBSan (Clang)
```bash
make fuzz
./fuzz/nstun_packet_fuzzer fuzz/corpus/nstun_packet -max_total_time=60
./fuzz/nstun_encap_fuzzer -dict=fuzz/nstun_encap.dict fuzz/corpus/nstun_encap -max_total_time=60
./fuzz/mnt_options_fuzzer fuzz/corpus/mnt_options -max_total_time=60
```

### Standalone Seed Corpus Smoke Test (GCC or Clang, no libFuzzer required)
```bash
make fuzz-smoke
```

### OSS-Fuzz
`infra/oss-fuzz/build.sh` compiles all three targets using `$CXX`, `$CXXFLAGS`, and `$LIB_FUZZING_ENGINE`, installs `nstun_encap_fuzzer.dict`, and packages `fuzz/corpus/*` into `$OUT/*_seed_corpus.zip`.
