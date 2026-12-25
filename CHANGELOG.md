# CHANGELOG

## [0.2.2] - 2026-12-25

### Changed

- The published package holds the library source, README, CHANGELOG and license only.
- Documentation matches the code: the skipped-key limits (1,000 per chain step, 2,000 in total), the serde formats to use, and the imports the usage example needs.

## [0.2.1] - 2026-11-23

### Changed

- Documentation: the background on Signal's work now separates PQXDH (2023, session setup) from SPQR (announced 2025), and says this crate uses a simplified form of the epoch design rather than the ML-KEM Braid.
- Crate description updated to match.
- The published package is smaller.

## [0.2.0] - 2026-05-02

- Hybrid Double Ratchet: ML-KEM-768 + X25519, SCKA epoch model
- State serialization with versioned binary format (v1)
- Optional serde support
- Full zeroize coverage on all key material
- Tested by the maintainer before release (the test code is not published): an adversarial suite (replay attacks, skip-cache exhaustion, cross-epoch out-of-order delivery, session isolation), cargo-fuzz targets for header decoding and state deserialization, Criterion benchmarks for DH ratchet latency and within-epoch throughput, Miri for undefined behaviour, and proptest property tests
