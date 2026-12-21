<p align="right">🌐 <strong>English</strong> · <a href="./README.ko.md">한국어</a></p>

![PQC DevOps Transition Core](./assets/banner.en.svg)

<p align="center">
  <a href="./CHANGELOG.md"><img alt="Status: SDK prototype 0.2.0" src="https://img.shields.io/badge/status-SDK%20prototype%200.2.0-10b7a0?style=flat-square"></a>
  <a href="https://github.com/KSign-Security-Lab/pqc-devops-core/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/KSign-Security-Lab/pqc-devops-core/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/KSign-Security-Lab/pqc-devops-guide"><img alt="Companion repository: Guide" src="https://img.shields.io/badge/companion-Guide-9b7ff9?style=flat-square"></a>
  <a href="./LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache--2.0-64748b?style=flat-square"></a>
</p>

**The implementation layer for DevOps-driven post-quantum cryptography (PQC) transition.** It brings together a Crypto-Agility SDK, legacy-to-SDC API mapping templates, reusable C/Java snippets, and a PIU knowledge base.

> **Project stage:** The **Crypto-Agility SDK** has a working C prototype, `libsdc` 0.2.0 (see [below](#crypto-agility-sdk-c--prototype) and the [changelog](./CHANGELOG.md)). The other components are still planned. There are no tagged releases or published packages yet, and the API may change before 1.0.

<p align="center">
  <a href="#target-architecture">Architecture</a> ·
  <a href="#components">Components</a> ·
  <a href="#crypto-agility-sdk-c--prototype">SDK</a> ·
  <a href="#implementation-principles">Principles</a> ·
  <a href="https://github.com/KSign-Security-Lab/pqc-devops-core/issues">Roadmap ↗</a>
</p>

## What this repository builds

The goal is to reduce application-level coupling to specific cryptographic libraries during PQC migration. Rather than embedding a particular provider across business logic, the target system defines a standardized integration surface and reusable transition components.

The **[Guide repository](https://github.com/KSign-Security-Lab/pqc-devops-guide)** owns the process definitions, interface specifications, CI architecture, and verification criteria. **Core** turns selected specifications into implementations.

## Target architecture

![Planned data flow from legacy crypto calls to mapping rules, SDC API and cryptographic providers, supported by PIU data and snippets](./assets/architecture.en.svg)

*Target component flow. The diagram describes intended responsibilities; only the SDC API and provider layer exist today, as the C SDK prototype.*

### Transition path

1. **Detect and map** legacy cryptographic API calls using versioned YAML/JSON transition rules. *(planned)*
2. **Use a standardized API boundary** to separate application code from specific cryptographic implementations. *(prototype: `sdc.h`)*
3. **Bind cryptographic providers** through the Crypto-Agility SDK without hardwiring an algorithm to business logic. *(prototype: runtime provider registry)*
4. **Evaluate resource constraints** using PIU profiles, implementation metadata, and reusable C/Java snippets. *(planned)*

## Components

| Component | Responsibilities | Status | Issue |
|:--|:--|:--|:--|
| **Crypto-Agility SDK** | Algorithm-neutral access, provider binding, and resource-availability checks | **C prototype 0.2.0**: algorithm-neutral API and runtime provider selection. Resource-availability checks not yet implemented | [#5](https://github.com/KSign-Security-Lab/pqc-devops-core/issues/5) |
| **Transition Templates** | YAML/JSON rules for detecting legacy calls and mapping them to standardized SDC APIs | Planned | [#3](https://github.com/KSign-Security-Lab/pqc-devops-core/issues/3) |
| **PQC Snippet Library** | Reusable C/Java examples, Worst Condition Resource Reservation (WCRR), hardware-aware allocation strategies | Planned | [#4](https://github.com/KSign-Security-Lab/pqc-devops-core/issues/4) |
| **PIU Knowledge Base** | Single Source of Truth (SSOT) for PIU metadata, algorithms, hardware profiles, thresholds, and verification data | Planned | [#7](https://github.com/KSign-Security-Lab/pqc-devops-core/issues/7) |

Individual issues remain the source of truth for the precise scope and acceptance criteria.

## Crypto-Agility SDK (C) — prototype

`libsdc` exposes **one C API** (`include/sdc/sdc.h`) for AEAD, hashing, MACs, HKDF, PBKDF2, signatures, KEMs and key exchange. Application code names an *algorithm*; a provider registry decides which library performs each operation.

| Algorithm | OpenSSL 3 | Nettle | libgcrypt | liboqs |
|:--|:-:|:-:|:-:|:-:|
| AES-128/256-GCM, ChaCha20-Poly1305 | ✓ | ✓ | ✓ | |
| SHA-224/256/384/512, SHA3-256/384/512 | ✓ | ✓ | ✓ | |
| BLAKE2b-512 | ✓ | | ✓ | |
| HMAC-SHA256/512, PBKDF2-HMAC-SHA256 | ✓ | ✓ | ✓ | |
| HKDF-SHA256/512 | ✓ | ✓ | via HMAC¹ | |
| Ed25519, ECDSA-P256-SHA256, X25519 | ✓ | ✓ | ✓ | |
| ML-KEM-512/768/1024, ML-DSA-44/65/87 | | | | ✓ |

¹ Composed by the SDK core from algorithms the providers do offer; `sdc_ctx_provider_for()` reports `"core"`. The experimental hybrid KEM **X25519-ML-KEM-768** is built the same way from X25519, ML-KEM-768 and SHA3-256, so it works with any provider combination that has all three.

### Build and test

Requirements: CMake ≥ 3.16, a C compiler, pkg-config, and development packages for OpenSSL ≥ 3.0, Nettle/Hogweed ≥ 3.6 + GMP, and libgcrypt ≥ 1.8. liboqs is used if installed; otherwise version 0.12.0 is downloaded and built automatically. On Ubuntu 22.04 (the CI platform):

```bash
sudo apt-get install -y cmake libssl-dev nettle-dev libgmp-dev libgcrypt20-dev
cmake -S . -B build
cmake --build build -j
ctest --test-dir build --output-on-failure
```

| CMake option | Default | Effect |
|:--|:-:|:--|
| `SDC_WITH_OPENSSL` / `SDC_WITH_NETTLE` / `SDC_WITH_GCRYPT` / `SDC_WITH_LIBOQS` | `ON` | Build that provider |
| `SDC_FETCH_LIBOQS` | `ON` | Download liboqs if it is not installed |
| `SDC_BUILD_EXAMPLES` | `ON` | Build the example programs |
| `SDC_SANITIZE` | `OFF` | Build with ASan + UBSan |
| `SDC_WERROR` | `OFF` | Treat warnings as errors (CI uses `ON`) |

The test suite covers known-answer vectors, cross-provider interoperability, encodings, the hybrid KEM and the example programs. [CI](./.github/workflows/ci.yml) runs it with all providers, with sanitizers, and with each provider on its own.

**Install** — `cmake --install build --prefix <dir>` installs `libsdc` (shared and static), `sdc/sdc.h` and a relocatable `sdc.pc`, so consumers can use `pkg-config --cflags --libs sdc`.

### Use

```c
#include <sdc/sdc.h>

sdc_ctx *ctx;
sdc_ctx_new(&ctx, NULL);               /* default order, or "nettle,openssl" */

uint8_t out[sizeof msg + 16];
size_t out_len = sizeof out;
sdc_status st = sdc_aead_encrypt(ctx, SDC_ALG_AES_256_GCM, key, 32, nonce, 12,
                                 aad, aad_len, msg, sizeof msg, out, &out_len);
printf("served by %s\n", sdc_ctx_provider_for(ctx, SDC_ALG_AES_256_GCM));
sdc_ctx_free(ctx);
```

Switch the backend without recompiling: `SDC_PROVIDER=gcrypt ./build/examples/sdc_demo`. Keys and signatures use canonical encodings (documented in `sdc.h`), so a key generated by one provider works with another — the cross-provider test (`tests/test_interop.c`) checks this.

More: [API overview](./docs/API.md) · [Adding a provider](./docs/ADDING_A_PROVIDER.md) · [File formats](./docs/FILE_FORMATS.md) · [Example programs](./examples/README.md) (provider listing, hashing, file encryption, sealing to a public key, signing, key exchange, benchmarks).

### Repository layout

```text
include/sdc/sdc.h    public API
src/core/            algorithm table, provider registry, encodings, hybrid KEM
src/providers/       OpenSSL, Nettle, libgcrypt and liboqs backends
tests/               KAT, API, interop, encoding, hybrid and example smoke tests
examples/            command-line example programs
docs/                API overview, provider guide, file formats
cmake/               liboqs fetch, pkg-config template
```

## Implementation principles

| Principle | Design direction |
|:--|:--|
| **Algorithm neutrality** | Keep application-facing interfaces distinct from crypto-provider selection. *Applied in the SDK prototype.* |
| **Controlled migration** | Express call-detection and mapping decisions as reviewable YAML/JSON rules. |
| **Resource awareness** | Evaluate the `A + B ≤ C` safety condition proposed for the SDK; variable definitions and enforcement behavior remain to be specified. |
| **Hardware-aware reuse** | Connect C/Java snippets and PIU profiling data to resource allocation and verification decisions. |
| **Traceability** | Tie implementation changes to [Guide specifications](https://github.com/KSign-Security-Lab/pqc-devops-guide/issues) and issue-level verification evidence. |

## Get involved

```bash
git clone https://github.com/KSign-Security-Lab/pqc-devops-core.git
cd pqc-devops-core
```

To build the SDK prototype, see [Build and test](#build-and-test). To add a crypto library backend, follow [Adding a provider](./docs/ADDING_A_PROVIDER.md). Other work starts from the **[implementation issue tracker](https://github.com/KSign-Security-Lab/pqc-devops-core/issues)**.

**Development loop**

1. Read the related [Guide specification issue](https://github.com/KSign-Security-Lab/pqc-devops-guide/issues).
2. Select a [Core implementation issue](https://github.com/KSign-Security-Lab/pqc-devops-core/issues) and describe the proposed API/data boundary.
3. Branch from `develop` and add implementation, tests, and resource measurements as the component becomes available.
4. Open a pull request linking the requirement and the corresponding verification evidence; CI must pass.

## Related resources

- **[PQC DevOps Guide](https://github.com/KSign-Security-Lab/pqc-devops-guide)** — specifications, architecture, CI integration, and governance.
- **[NIST PQC project](https://csrc.nist.gov/projects/post-quantum-cryptography/)** — external standards context, **not** an implementation conformance claim.

## Acknowledgement

This work was supported by Institute of Information & communications Technology Planning & Evaluation (IITP) grant funded by the Korea government (MSIT) (No. RS-2026-25528270, DevOps-based Post Quantum Cryptography Switching Automation Technology and Open Platform Technology).

본 연구성과는 과학기술정보통신부・정보통신기획평가원의 '범국가양자내성암호전환핵심기술개발' 사업(No. RS-2026-25528270, DevOps 기반 양자내성암호 전환 자동화 기술 및 오픈플랫폼 개발)으로 수행한 결과입니다.

---

<sub>Maintained by **KSign Security Lab** · Licensed under <a href="./LICENSE">Apache License 2.0</a>.</sub>
