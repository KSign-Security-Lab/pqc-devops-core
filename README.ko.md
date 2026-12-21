<p align="right">🌐 <a href="./README.md">English</a> · <strong>한국어</strong></p>

![PQC DevOps 전환 Core](./assets/banner.ko.svg)

<p align="center">
  <a href="./CHANGELOG.md"><img alt="상태: SDK 프로토타입 0.2.0" src="https://img.shields.io/badge/status-SDK%20prototype%200.2.0-10b7a0?style=flat-square"></a>
  <a href="https://github.com/KSign-Security-Lab/pqc-devops-core/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/KSign-Security-Lab/pqc-devops-core/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/KSign-Security-Lab/pqc-devops-guide"><img alt="연관 저장소: Guide" src="https://img.shields.io/badge/companion-Guide-9b7ff9?style=flat-square"></a>
  <a href="./LICENSE"><img alt="라이선스: Apache 2.0" src="https://img.shields.io/badge/license-Apache--2.0-64748b?style=flat-square"></a>
</p>

**DevOps 기반 양자내성암호(PQC) 전환을 위한 핵심 구현 저장소입니다.** Crypto-Agility SDK, 레거시-SDC API 전환 템플릿, C/Java 스니핏, PIU 지식베이스를 개발합니다.

> **프로젝트 단계:** **Crypto-Agility SDK**는 동작하는 C 프로토타입 `libsdc` 0.2.0이 있습니다([아래](#crypto-agility-sdk-c--프로토타입) 및 [변경 이력](./CHANGELOG.md) 참고). 나머지 컴포넌트는 계획 단계입니다. 아직 태그된 릴리스나 배포된 패키지는 없으며, 1.0 이전에는 API가 변경될 수 있습니다.

<p align="center">
  <a href="#목표-아키텍처">아키텍처</a> ·
  <a href="#컴포넌트">컴포넌트</a> ·
  <a href="#crypto-agility-sdk-c--프로토타입">SDK</a> ·
  <a href="#구현-원칙">구현 원칙</a> ·
  <a href="https://github.com/KSign-Security-Lab/pqc-devops-core/issues">로드맵 ↗</a>
</p>

## 개발 목적

PQC 전환 과정에서 애플리케이션이 특정 암호 라이브러리에 직접 종속되는 문제를 줄이는 것이 목표입니다. 비즈니스 로직에 암호 구현체를 고정하는 대신, 공통 API와 재사용 가능한 전환 컴포넌트를 제공하는 구조를 지향합니다.

**[Guide 저장소](https://github.com/KSign-Security-Lab/pqc-devops-guide)**는 공정·API·CI 구조·검증 기준을 정의하고, **Core**는 그 명세를 기반으로 필요한 기능을 구현합니다.

## 목표 아키텍처

![레거시 암호 호출에서 전환 규칙, SDC API, 암호 구현체로 이어지는 목표 컴포넌트 구조와 PIU 데이터 및 스니핏](./assets/architecture.ko.svg)

*구현 목표를 설명하는 개념도입니다. 현재는 SDC API와 Provider 계층만 C SDK 프로토타입으로 구현되어 있습니다.*

### 전환 흐름

1. **탐지·매핑:** YAML/JSON 전환 규칙으로 레거시 암호 API 호출을 탐지하고 SDC-API 호출로 매핑합니다. *(계획)*
2. **표준 API 계층:** 애플리케이션 코드와 실제 암호 구현체 사이에 알고리즘 중립 인터페이스를 정의합니다. *(프로토타입: `sdc.h`)*
3. **구현체 연동:** Crypto-Agility SDK를 통해 알고리즘을 비즈니스 로직에 고정하지 않고 암호 라이브러리를 선택·연결합니다. *(프로토타입: 런타임 Provider 레지스트리)*
4. **자원 제약 평가:** PIU 프로파일, 구현 메타데이터, C/Java 스니핏을 활용해 자원 요구사항을 점검합니다. *(계획)*

## 컴포넌트

| 컴포넌트 | 개발 범위 | 상태 | Issue |
|:--|:--|:--|:--|
| **Crypto-Agility SDK** | 알고리즘 중립 API 접근, Provider 연동, 자원 가용성 검사 | **C 프로토타입 0.2.0**: 알고리즘 중립 API와 런타임 Provider 선택 구현. 자원 가용성 검사는 미구현 | [#5](https://github.com/KSign-Security-Lab/pqc-devops-core/issues/5) |
| **전환 템플릿** | 레거시 암호 API 탐지 및 표준 SDC-API 매핑을 위한 YAML/JSON 규칙 | 계획 | [#3](https://github.com/KSign-Security-Lab/pqc-devops-core/issues/3) |
| **PQC 스니핏 라이브러리** | C/Java 재사용 코드, 최악 조건 자원 예약(WCRR), 하드웨어별 자원 할당 전략 | 계획 | [#4](https://github.com/KSign-Security-Lab/pqc-devops-core/issues/4) |
| **PIU 지식베이스** | PIU 메타데이터, 알고리즘, 하드웨어 프로파일, 임계치, 검증 데이터의 SSOT | 계획 | [#7](https://github.com/KSign-Security-Lab/pqc-devops-core/issues/7) |

세부 범위와 완료 조건은 각 Issue를 기준으로 관리합니다.

## Crypto-Agility SDK (C) — 프로토타입

`libsdc`는 AEAD, 해시, MAC, HKDF, PBKDF2, 전자서명, KEM, 키 교환을 위한 **단일 C API**(`include/sdc/sdc.h`)를 제공합니다. 애플리케이션은 *알고리즘*만 지정하고, 각 연산을 수행할 라이브러리는 Provider 레지스트리가 선택합니다.

| 알고리즘 | OpenSSL 3 | Nettle | libgcrypt | liboqs |
|:--|:-:|:-:|:-:|:-:|
| AES-128/256-GCM, ChaCha20-Poly1305 | ✓ | ✓ | ✓ | |
| SHA-224/256/384/512, SHA3-256/384/512 | ✓ | ✓ | ✓ | |
| BLAKE2b-512 | ✓ | | ✓ | |
| HMAC-SHA256/512, PBKDF2-HMAC-SHA256 | ✓ | ✓ | ✓ | |
| HKDF-SHA256/512 | ✓ | ✓ | HMAC 기반¹ | |
| Ed25519, ECDSA-P256-SHA256, X25519 | ✓ | ✓ | ✓ | |
| ML-KEM-512/768/1024, ML-DSA-44/65/87 | | | | ✓ |

¹ Provider가 제공하는 알고리즘을 SDK 코어가 조합해 제공하며, `sdc_ctx_provider_for()`는 `"core"`를 반환합니다. 실험적 하이브리드 KEM **X25519-ML-KEM-768**도 같은 방식으로 X25519, ML-KEM-768, SHA3-256을 조합하므로, 세 알고리즘을 모두 가진 어떤 Provider 조합에서도 동작합니다.

### 빌드 및 테스트

필요 사항: CMake 3.16 이상, C 컴파일러, pkg-config, 그리고 OpenSSL 3.0 이상, Nettle/Hogweed 3.6 이상 + GMP, libgcrypt 1.8 이상의 개발 패키지. liboqs는 설치되어 있으면 사용하고, 없으면 0.12.0 버전을 자동으로 내려받아 빌드합니다. Ubuntu 22.04(CI 환경) 기준:

```bash
sudo apt-get install -y cmake libssl-dev nettle-dev libgmp-dev libgcrypt20-dev
cmake -S . -B build
cmake --build build -j
ctest --test-dir build --output-on-failure
```

| CMake 옵션 | 기본값 | 설명 |
|:--|:-:|:--|
| `SDC_WITH_OPENSSL` / `SDC_WITH_NETTLE` / `SDC_WITH_GCRYPT` / `SDC_WITH_LIBOQS` | `ON` | 해당 Provider 빌드 |
| `SDC_FETCH_LIBOQS` | `ON` | liboqs가 없으면 자동으로 내려받기 |
| `SDC_BUILD_EXAMPLES` | `ON` | 예제 프로그램 빌드 |
| `SDC_SANITIZE` | `OFF` | ASan + UBSan으로 빌드 |
| `SDC_WERROR` | `OFF` | 경고를 오류로 처리(CI는 `ON`) |

테스트는 KAT 벡터, 교차 Provider 호환성, 인코딩, 하이브리드 KEM, 예제 프로그램을 검증합니다. [CI](./.github/workflows/ci.yml)는 전체 Provider, Sanitizer, 그리고 각 Provider 단독 구성으로 테스트를 실행합니다.

**설치** — `cmake --install build --prefix <dir>`로 `libsdc`(공유·정적 라이브러리), `sdc/sdc.h`, 위치 이동이 가능한 `sdc.pc`가 설치되며, `pkg-config --cflags --libs sdc`로 사용할 수 있습니다.

### 사용 예

```c
#include <sdc/sdc.h>

sdc_ctx *ctx;
sdc_ctx_new(&ctx, NULL);               /* 기본 순서, 또는 "nettle,openssl" */

uint8_t out[sizeof msg + 16];
size_t out_len = sizeof out;
sdc_status st = sdc_aead_encrypt(ctx, SDC_ALG_AES_256_GCM, key, 32, nonce, 12,
                                 aad, aad_len, msg, sizeof msg, out, &out_len);
printf("served by %s\n", sdc_ctx_provider_for(ctx, SDC_ALG_AES_256_GCM));
sdc_ctx_free(ctx);
```

재컴파일 없이 백엔드 전환: `SDC_PROVIDER=gcrypt ./build/examples/sdc_demo`. 키와 서명은 Provider와 무관한 표준 인코딩(`sdc.h`에 명시)을 사용하므로 한 Provider로 생성한 키를 다른 Provider에서도 쓸 수 있으며, 교차 Provider 테스트(`tests/test_interop.c`)가 이를 검증합니다.

더 보기: [API 개요](./docs/API.md) · [Provider 추가 방법](./docs/ADDING_A_PROVIDER.md) · [파일 형식](./docs/FILE_FORMATS.md) · [예제 프로그램](./examples/README.md) (Provider 목록, 해시, 파일 암호화, 공개키 기반 봉인, 서명, 키 교환, 벤치마크).

### 저장소 구조

```text
include/sdc/sdc.h    공개 API
src/core/            알고리즘 테이블, Provider 레지스트리, 인코딩, 하이브리드 KEM
src/providers/       OpenSSL, Nettle, libgcrypt, liboqs 백엔드
tests/               KAT, API, 호환성, 인코딩, 하이브리드, 예제 스모크 테스트
examples/            명령줄 예제 프로그램
docs/                API 개요, Provider 가이드, 파일 형식
cmake/               liboqs 다운로드, pkg-config 템플릿
```

## 구현 원칙

| 원칙 | 설계 방향 |
|:--|:--|
| **알고리즘 중립성** | 애플리케이션에 노출되는 인터페이스와 암호 구현체의 선택을 분리합니다. *SDK 프로토타입에 적용됨.* |
| **통제 가능한 전환** | API 탐지·매핑 규칙을 검토할 수 있는 YAML/JSON 파일로 표현합니다. |
| **자원 가용성** | SDK 과제에서 제시된 `A + B ≤ C` 안전 조건을 검토합니다. 각 변수의 정의와 적용 방식은 추후 명세에서 확정합니다. |
| **하드웨어별 재사용성** | C/Java 스니핏과 PIU 프로파일 정보를 자원 할당·검증 과정에 연결합니다. |
| **추적성** | 구현 변경사항을 [Guide 명세](https://github.com/KSign-Security-Lab/pqc-devops-guide/issues) 및 검증 증적과 연결합니다. |

## 개발 참여

```bash
git clone https://github.com/KSign-Security-Lab/pqc-devops-core.git
cd pqc-devops-core
```

SDK 프로토타입 빌드 방법은 [빌드 및 테스트](#빌드-및-테스트)를, 새 암호 라이브러리 백엔드 추가는 [Provider 추가 방법](./docs/ADDING_A_PROVIDER.md)을 참고하세요. 그 외 작업은 **[구현 Issue](https://github.com/KSign-Security-Lab/pqc-devops-core/issues)**를 기준으로 진행합니다.

**작업 흐름**

1. 관련 [Guide 설계 Issue](https://github.com/KSign-Security-Lab/pqc-devops-guide/issues)와 요구사항을 확인합니다.
2. [Core 구현 Issue](https://github.com/KSign-Security-Lab/pqc-devops-core/issues)를 선택하고 API 및 데이터 경계를 명확히 합니다.
3. `develop`에서 브랜치를 만들고, 구현과 함께 테스트 및 자원 측정 결과를 추가합니다.
4. 요구사항과 검증 증적을 연결한 Pull Request로 변경사항을 제출합니다. CI를 통과해야 합니다.

## 연관 자료

- **[PQC DevOps Guide](https://github.com/KSign-Security-Lab/pqc-devops-guide)** — 설계 명세, 아키텍처, CI 연동, 거버넌스.
- **[NIST PQC 프로젝트](https://csrc.nist.gov/projects/post-quantum-cryptography/)** — 외부 표준 참고 자료이며, 구현의 표준 준수·인증을 의미하지 않습니다.

## Acknowledgement

This work was supported by Institute of Information & communications Technology Planning & Evaluation (IITP) grant funded by the Korea government (MSIT) (No. RS-2026-25528270, DevOps-based Post Quantum Cryptography Switching Automation Technology and Open Platform Technology).

본 연구성과는 과학기술정보통신부・정보통신기획평가원의 '범국가양자내성암호전환핵심기술개발' 사업(No. RS-2026-25528270, DevOps 기반 양자내성암호 전환 자동화 기술 및 오픈플랫폼 개발)으로 수행한 결과입니다.

---

<sub>**KSign Security Lab** · <a href="./LICENSE">Apache License 2.0</a></sub>
