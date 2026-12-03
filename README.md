# Infinikey (`IKEY`) & `EMAC`

**Exact $32$-Bit Integer Unit-Circle Cryptography, Sponge Hashing, Warped-Tangent Key Transport, and Epoch-Keyed Authentication**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Language: C99](https://img.shields.io/badge/C-C99%20Freestanding-informational)
![Arithmetic: Pure uint32_t](https://img.shields.io/badge/ALU-Strict%2032--Bit%20Integer%20(Zero%20FPU)-success)

> [!WARNING]
> **Experimental Cryptography Notice:** The algorithms and constructions in this repository (`IKEY`, `IHASH`, `IKEY-TAN-KEM`, and `EMAC`) are **experimental** and are published for research, peer cryptanalysis, and engineering review. They have **not** yet undergone independent third-party security auditing and must be thoroughly reviewed before use in any security-critical or production system.

**Infinikey (`IKEY`)** is a self-contained C99 cryptographic suite built around two geometric metaphors—a **rotary combination lock** and **exact algebraic trigonometry on the radius-$1$ unit circle**—implemented strictly in **$32$-bit unsigned integer arithmetic (`uint32_t`)** with **zero floating-point instructions (`IEEE-754`)** and **zero $64$-bit integer types (`uint64_t`)**. Every translation unit compiles under `-mgeneral-regs-only` and passes `objdump` verification guaranteeing zero x87, MMX, SSE, AVX, or FPU register usage, making the suite suitable for OS kernels, bare-metal $32$-bit microcontrollers without FPUs, and deterministic WebAssembly builds.

---

## Formal Mathematical Specifications

The abstract mathematical primitives, security models (information-theoretic vs. computational hardness), formal security proofs, concrete parameter sets, and failure-mode analyses are documented separately from the C reference implementation:

* **[`docs/SPEC-IKEY.md`](docs/SPEC-IKEY.md)** — *Formal Specification and Security Analysis of Infinikey (`IKEY`)* (`IKEY-Sym`, `IHASH-256/512`, `IKEY-TAN-KEM`, and `IKEY-PQTAN-768`)
* **[`docs/SPEC-EMAC.md`](docs/SPEC-EMAC.md)** — *Formal Specification and Security Analysis of `EMAC` (Epoch-Based Message Authentication Code)*
* **[`docs/TEST-VECTORS.md`](docs/TEST-VECTORS.md)** — *Official Reproducible Known-Answer Test (`KAT`) Vectors* (`./ikey kat`)

---

## Architecture Overview

```mermaid
flowchart TD
    subgraph Core["Exact 32-Bit Unit-Circle & Symbolic Pi Core"]
        UC["16 Special Unit-Circle Angles in Z_(2^31-1)[sqrt(2), sqrt(3)] (X^2 + Y^2 == 1)"]
        PI["Symbolic Pi Register (pi/12 Ticks, 32-Bit BAM, Hex Pi Constants)"]
        ARX["16-Slot Non-Commutative ARX Combination Tumblers"]
    end

    UC --> IKEY["IKEY-Sym: Duplex Stream Cipher, MAC & SIV AEAD (Unlimited Key + Optional IV)"]
    PI --> IKEY
    ARX --> IKEY

    UC --> IHASH["IHASH-256 / IHASH-512: Keyless SHA-Like Sponge Hash & XOF"]
    PI --> IHASH
    ARX --> IHASH

    WT["Warped-Tangent Curve: x^2 + y^2 == 1 + d*x^2*y^2 (mod 2^255 - 19)"] --> KEM["Crypto-Agile PQ KEM Suite (--pq-max / --pq-lwe / --pq-code / --pq-1024)"]
    MLWE["Module-LWE-1024: Z_3329[X]/(X^256 + 1), k=4"] --> KEM
    ULWE["Unstructured LWE-1344: n=1344, q=2^16 (No Rings)"] --> KEM
    CODE["Unit-Circle Multi-Lap Code-HQC-256: F_2[X]/(X^57637 - 1)"] --> KEM
    IKEY --> KEM

    IHASH --> EMAC["EMAC & EMAC-PQ: Epoch-Keyed HMAC + Schnorr or Hash-Based FORS/Hypertree"]
    WT --> EMAC
```

### Suite Primitives at a Glance

| Primitive | Header / Source | Role | Key Mathematical Property |
| :--- | :--- | :--- | :--- |
| **`IKEY-Sym`** | [`ikey.h`](ikey.h), [`ikey.c`](ikey.c) | Symmetric Stream Cipher, `MAC`, and `IKEY-SIV` AEAD | Exact $r=1$ unit-circle rotor over $\mathbb{Z}_{2^{31}-1}[\sqrt{2}, \sqrt{3}]$ + non-commutative ARX tumblers; accepts arbitrary-length keys and optional IVs |
| **`IHASH`** | [`ihash.h`](ihash.h), [`ihash.c`](ihash.c) | Keyless SHA-like Cryptographic Hash (`256` / `512` / `XOF`) | $128$-bit rate, $\ge 384$-bit capacity sponge with $16$ quarter-round ARX layers coupled to the $r=1$ rotor |
| **`IKEY-TAN-KEM`** | [`ikey_tan.h`](ikey_tan.h), [`ikey_tan.c`](ikey_tan.c) | Compact Classical Key Encapsulation (`32 B` pubkey) | Projective Warped-Tangent Addition Law $\tan(\alpha \oplus \beta)$ over $\mathbb{F}_{2^{255}-19}$ in $32 \times 8$-bit `uint32_t` limbs |
| **`IKEY-ULWE-1344`** | [`ikey_lwe.h`](ikey_lwe.h), [`ikey_lwe.c`](ikey_lwe.c) | **Unstructured LWE KEM (`--pq-lwe`, NIST Cat-5)** | Plain unstructured LWE ($n=1344, \bar{n}=8, q=2^{16}$, $\sigma=1.4$, FO CCA2); structurally immune to structured-lattice quantum algorithms |
| **`IKEY-CODE-HQC256`** | [`ikey_code.h`](ikey_code.h), [`ikey_code.c`](ikey_code.c) | **Unit-Circle Code-Based KEM (`--pq-code`, NIST Cat-5)** | Non-lattice binary QCSD over $\mathbb{F}_2[X]/(X^{57637}-1)$ driven by multi-lap $2\pi$ round trips around the exact $r=1$ unit circle + RS$[90,32,59] \circ 5\times\mathrm{RM}(1,7)$ ECC |
| **`IKEY-PQ-MAX`** | [`ikey_pq.h`](ikey_pq.h), [`ikey_pq.c`](ikey_pq.c) | **Crypto-Agile Quad-Hybrid KEM (`--pq` / `--pq-max`)** | Self-describing `"IKPQ"` headers combining **Warped-Tangent + MLWE-1024 ($k=4$) + Unstructured LWE-1344 + Unit-Circle Code-HQC-256** via `IHASH-512` |
| **`EMAC` & `EMAC-PQ`** | [`emac.h`](emac.h), [`emac.c`](emac.c), [`emac_pq.c`](emac_pq.c) | Epoch-Keyed MAC for Browser $\to$ Backend Auth (`--pq`) | `IHMAC-512` keyed by Epoch Time $T$ + $252$-bit Schnorr proof (classical) **or** stateless `IHASH` FORS + 8-layer WOTS+ Merkle Hypertree (`EMAC-PQ`, zero ECC, zero lattices) |
| **`IKEY-Util`** | [`ikey_util.h`](ikey_util.h), [`ikey_util.c`](ikey_util.c) | CSPRNG Key/IV Gen, Auto-IV & Text Codecs | OS CSPRNG + `IHASH-XOF` whitening, `--auto-iv` wrappers, and `Hex` / `Base64` / `Base64URL` / `Base32` codecs |

---

## Core Mathematical Concepts

### 1. Exact Radius-$1$ Unit Circle Without Floating Point
On the unit circle ($r = 1$), the $16$ canonical angles ($0, \frac{\pi}{6}, \frac{\pi}{4}, \frac{\pi}{3}, \frac{\pi}{2}, \dots, \frac{11\pi}{6}$) map 1-to-1 onto a $4$-bit nibble (`0x0`–`0xF`). Rather than approximating irrationals with floats, `IKEY` embeds $(\cos\theta_k, \sin\theta_k)$ inside the exact $32$-bit integer ring:

$$R = \mathbb{Z}_{2^{31}-1}[\sqrt{2}, \sqrt{3}] = \{ c_1 + c_2\sqrt{2} + c_3\sqrt{3} + c_6\sqrt{6} \pmod{2^{31}-1} \}$$

Because $2 \cdot 2^{30} \equiv 1 \pmod{2^{31}-1}$, $\frac{1}{2} \equiv \text{0x40000000}$ is an exact integer, and **$\cos^2\theta_k + \sin^2\theta_k \equiv (1, 0, 0, 0)$ holds identically forever** with zero rounding drift across arbitrarily many rotations.

### 2. Symbolic $\pi$ & Rotary Combination Lock (`IKEY-Sym` & `IHASH`)
* **Symbolic $\pi$ Register:** Tracks exact discrete $\frac{\pi}{12}$ ticks ($\pi \equiv 12$, $2\pi \equiv 24$), $32$-bit Binary Angular Measurement ($\pi \equiv \text{0x80000000}$), symbolic $(a + b_\pi \cdot \pi)$ lanes, and the hexadecimal words of fractional $\pi$ (`0x243F6A88`, `0x85A308D3`, ...).
* **Non-Commutative Tumbler Catches:** Pure circle rotations commute ($\theta_1 + \theta_2 = \theta_2 + \theta_1$). `IKEY` gates each key nibble's unit-circle rotation through $16$ $32$-bit ARX tumblers so turn order and direction strictly scramble the state (`"AB" != "BA"`), while continuous plaintext+ciphertext duplex feedback erases repeating plaintext signatures (`"HTTP/1.1..."`, `0x00` runs).

### 3. Projective Warped-Tangent Key Transport (`IKEY-TAN-KEM`)
Representing tangent projectively as $[X : Y]$ ($\tan\theta = X/Y$) avoids division-by-zero at vertical asymptotes ($\tan\frac{\pi}{2} = [1:0]$). On the circular Edwards curve $x^2 + y^2 \equiv 1 + \frac{121665}{121666} x^2 y^2 \pmod{2^{255}-19}$, tangent addition obeys the exact **Warped-Tangent Law**:

$$\tan(\alpha \oplus \beta) = \left(\frac{\tan\alpha + \tan\beta}{1 - \tan\alpha\tan\beta}\right) \cdot \left(\frac{1 - d x_1 x_2 y_1 y_2}{1 + d x_1 x_2 y_1 y_2}\right) \pmod{2^{255}-19}$$

`tan-seal` encapsulates and `IKEY-SIV`-authenticates symmetric keys up to **$1\text{ MiB}$ (`1,048,576` bytes)** under one-time ephemeral tangent keys (`+48` bytes envelope overhead).

### 4. `EMAC`: Epoch Time as the HMAC Key (Browser $\to$ Backend Auth)
`EMAC` uses the current UTC Epoch timestamp $T = (\text{sec}, \text{nsec})$ directly as the **RFC-2104 HMAC key** over `IHASH-512`, coupled with a $252$-bit Warped-Tangent Schnorr proof:
* **Registration ($T_1$):** Browser hashes the password locally (`rjf = emac hash "password"`) and sends only `rjf` to the backend. Plaintext never leaves the browser.
* **Login ($T_2 > T_1$, days or months later):** Browser hashes the password again (`djt = emac hash "password"`), producing a completely different string `djt`.
* **Directed Validation:** Backend runs `emac check rjf djt`:
  * `check(rjf, djt)` $\implies$ **`VALID`** (verifies same underlying password + active transit age $\le \Delta_{\max}$, e.g. $30\text{ s}$).
  * `check(djt, rjf)` $\implies$ **`INVALID`** (`rjf` is earlier in time).
  * `check(rjf, rjf)` $\implies$ **`INVALID`** (blocks pass-the-hash replay if the backend database is breached!).
  * Rewinding or fast-forwarding the client's system clock is caught against the backend's clock.

---

## Build & Verification

Requires any standard C99 compiler (`gcc` or `clang`) and `make`—zero external libraries required.

```sh
make
make test
make demo
make check-no-fpu
```

* `./test_ikey` runs all **15 verification suites** ($r=1$ unit-circle algebra, $1\text{ MB}$ streamed keys, symbolic $\pi$ key tests, $128$-trial IV/SIV avalanche, $\chi^2$ known-plaintext signature erasure, `IHASH-256/512` sponge avalanche, Warped-Tangent addition theorem, $1\text{ MB}$ classical & legacy `--pq-768` key encapsulation, `Hex`/`Base64`/`Base64URL`/`Base32` codecs, CSPRNG & Auto-IV, `IKEY-PQTAN-1024` Cat-5, `IKEY-ULWE-1344` unstructured LWE, `IKEY-CODE-HQC256` multi-lap unit-circle code-based KEM & 29-symbol RS+RM ECC, and `IKEY-PQ-MAX` quad-hybrid 1 MiB encapsulation).
* `./test_emac` runs all **9 `EMAC` verification suites** (6 classical suites + 3 post-quantum hash-based `EMAC-PQ` suites covering 4-day registration-to-login flow, live nanosecond ordering, active timeframe bounds, clock-spoofing defenses, FORS/Hypertree tamper rejection, and post-2038 $32$-bit epoch rollover).
* `make demo` compiles and runs [`examples/demo_api.c`](examples/demo_api.c), demonstrating the C API end-to-end.
* `make check-no-fpu` disassembles all library object files to confirm zero floating-point/SIMD registers.

---

## Command-Line Usage

### 1. Secure Random Key & IV Generation (`gen-key` / `gen-iv`)
```sh
# Generate a 256-bit (32 B) key in hex (default) or Base64 / Base64URL / Base32
./ikey gen-key
./ikey gen-key -bytes 64 --base64
./ikey gen-iv  -bytes 16 --hex

# Generate a 1 MiB binary key file (writes raw bytes automatically with -out)
./ikey gen-key -mb 1 -out master_1mb.key
```

### 2. Encoding & Decoding Helpers (`encode` / `decode`)
Supports `hex`, `base64` (`b64`), `base64url` (`b64url`), and `base32` (`b32`), with whitespace-tolerant decoding:
```sh
printf "Unit circle!" | ./ikey encode base64url
printf "VW5pdCBjaXJjbGUh\n" | ./ikey decode base64url
```

### 3. Symmetric Encryption & Decryption (`enc` / `dec` with `--auto-iv` & Formats)
```sh
# Generate a Base64 key and encrypt/decrypt with automatic 16B CSPRNG IV + SIV + Base64URL
KEY=$(./ikey gen-key -bytes 64 --base64)
CT=$(printf "Top secret payload" | ./ikey enc --key-b64 "$KEY" --auto-iv --siv --base64url)
printf "%s\n" "$CT" | ./ikey dec --key-b64 "$KEY" --auto-iv --siv --base64url

# File encryption using an arbitrary-size key file
./ikey enc --key-file master_1mb.key --auto-iv --siv -in plain.txt -out cipher.ikey
./ikey dec --key-file master_1mb.key --auto-iv --siv -in cipher.ikey -out recovered.txt
```

### 4. Keyless SHA-Like Hashing (`./ikey hash`)
```sh
printf "hello world" | ./ikey hash -256
printf "hello world" | ./ikey hash -512 --base64url
./ikey hash -256 -in README.md
```

### 5. Testing, KAT Vectors, Statistical Inspector & Benchmarks
```sh
# Print all 16 exact 32-bit integer unit-circle angles
./ikey angles

# Print reproducible Known-Answer Test (KAT) vectors
./ikey kat

# Run chi-squared, monobit, serial-XOR & duplicate-block statistical analysis on ciphertext
./ikey enc -k "test-key" --auto-iv -in README.md | ./ikey inspect

# Run throughput (MiB/s) and latency (ops/s, us/op) benchmarks
./ikey bench
```

### 6. Ephemeral $1\text{ MiB}$ Key Transport (Crypto-Agile PQ Quad-Hybrid, Unstructured LWE, Unit-Circle Code, or Classical)
```sh
# Option A (Recommended — Maximum Immunity): Quad-Hybrid (--pq / --pq-max)
# Combines Warped-Tangent + MLWE-1024 + Unstructured LWE-1344 + Unit-Circle Code-HQC-256
./ikey tan-keygen --pq-max  -pub bob_max.pub  -sec bob_max.sec
./ikey gen-key -mb 1 -out master_1mb.key
./ikey tan-seal -peer bob_max.pub -in master_1mb.key -out master_1mb_max.kex
./ikey tan-open -sec bob_max.sec -pub bob_max.pub -in master_1mb_max.kex -out unwrapped_1mb.key

# Option B (Specialized Crypto-Agile Profiles — `tan-seal`/`tan-open` auto-detect headers):
./ikey tan-keygen --pq-lwe  -pub bob_lwe.pub  -sec bob_lwe.sec   # Unstructured LWE-1344 (no rings)
./ikey tan-keygen --pq-code -pub bob_code.pub -sec bob_code.sec  # Unit-Circle Multi-Lap Code-HQC-256
./ikey tan-keygen --pq-1024 -pub bob_1024.pub -sec bob_1024.sec  # Module-LWE-1024 (k=4, Cat-5)
./ikey tan-keygen --pq-768  -pub bob_768.pub  -sec bob_768.sec   # Legacy Module-LWE-768 (k=3, Cat-3)

# Option C: Ultra-compact 32-byte Classical Warped-Tangent mode (omit --pq*)
./ikey tan-keygen -pub session_bob.pub -sec session_bob.sec
./ikey tan-seal   -peer session_bob.pub -in master_1mb.key -out master_1mb.kex
./ikey tan-open   -sec session_bob.sec -pub session_bob.pub -in master_1mb.kex -out unwrapped_1mb.key
```

### 7. Browser-to-Backend Epoch Authentication (`./emac` Classical & `--pq` Hash-Based)
```sh
# Post-Quantum Hash-Based EMAC-PQ (zero elliptic curves, zero lattices):
RJF=$(./emac hash --pq "correct-horse-battery-staple")
./emac verify-reg "$RJF" --max 30
DJT=$(./emac hash --pq "correct-horse-battery-staple")
./emac check "$RJF" "$DJT" --max 30   # -> VALID (auto-detects EMAC-PQ!)
./emac check "$DJT" "$RJF" --max 30   # -> INVALID (second hash is earlier or equal in time)

# Compact Classical EMAC (205 chars, omit --pq):
RJF=$(./emac hash "correct-horse-battery-staple")
./emac verify-reg "$RJF" --max 30
DJT=$(./emac hash "correct-horse-battery-staple")
./emac check "$RJF" "$DJT" --max 30
```

---

## Concrete Parameter Profiles & Security Summary

| Profile | Primitive | Key / Token Size | Security Target | Primary Constraint / Notes |
| :--- | :--- | :--- | :--- | :--- |
| **`IKEY-MCU-256`** | `IKEY-Sym` + `SIV` | $32\text{ B}$ key, $16\text{ B}$ tag | $128$-bit AEAD / PQ-Grover | $\le 320\text{ B}$ stack RAM; immune to lattice attacks |
| **`IKEY-PQ-MAX`** | **`tan-keygen --pq` / `--pq-max`** | **$30,381\text{ B}$ pubkey, $+38,050\text{ B}$ wrap** | **Quad-Hybrid Cat-5 (`ECDLP` + `MLWE-1024` + `ULWE-1344` + `HQC-256`)** | **Defense-in-depth immunity against Shor & structured-lattice quantum algorithms (~3.6% overhead on 1 MiB keys)** |
| **`IKEY-ULWE-1344`** | `tan-keygen --pq-lwe` | $21,576\text{ B}$ pubkey, $+21,688\text{ B}$ wrap | NIST Cat-5 Unstructured LWE + `ECDLP` | Zero ring/module algebra; immune to structured-lattice algorithms |
| **`IKEY-CODE-HQC256`** | `tan-keygen --pq-code` | $7,277\text{ B}$ pubkey, $+14,498\text{ B}$ wrap | NIST Cat-5 Binary QCSD + `ECDLP` | Non-lattice code-based KEM via 113 $r=1$ unit-circle round trips |
| **`IKEY-PQTAN-1024`** | `tan-keygen --pq-1024` | $1,608\text{ B}$ pubkey, $+1,976\text{ B}$ wrap | NIST Cat-5 (`MLWE-1024`, $k=4$) + `ECDLP` | Upgraded structured Module-LWE profile |
| **`IKEY-PQTAN-768`** | `tan-keygen --pq-768` | $1,216\text{ B}$ pubkey, $+1,584\text{ B}$ wrap | NIST Cat-3 (`MLWE-768`, $k=3$) + `ECDLP` | Legacy compact structured-lattice hybrid |
| **`IKEY-TAN-1M`** | `tan-keygen` (default) | $32\text{ B}$ pubkey, $+48\text{ B}$ wrap | $126$-bit Classical ECDLP | Ultra-compact classical mode |
| **`IHASH-256` / `512`** | `IHASH` | $32\text{ B}$ / $64\text{ B}$ digest | $128$-bit / $192$-bit sponge bound | Deterministic keyless hash |
| **`EMAC-PQ-30`** | `emac hash --pq` | $12,813$-char Base32 ($8,008\text{ B}$) | $128$-bit PQ Stateless Hash-Based | Zero ECC, zero lattices (FORS $k=24,a=7$ + 8-layer WOTS+ Hypertree) |
| **`EMAC-WebAuth-30`** | `emac hash` | $205$-char Base32 ($128\text{ B}$) | $126$-bit Classical Schnorr | Compact classical mode; update DB token `rjf := djt` on login |

> **Research & Production Notice:** `IKEY`, `IHASH`, `IKEY-PQTAN-768`, and `EMAC` are original cryptographic constructions accompanied by formal specifications and reductions in [`docs/`](docs/), but have not yet undergone independent third-party cryptanalysis. Review [`docs/SPEC-IKEY.md`](docs/SPEC-IKEY.md) §7 and [`docs/SPEC-EMAC.md`](docs/SPEC-EMAC.md) §5 for complete operational bounds and failure modes before deploying in high-assurance production systems.

---

## Repository Layout

```text
.
├── LICENSE              # MIT License
├── Makefile             # C99 build (-mgeneral-regs-only) & zero-FPU verification
├── README.md            # Project overview, architecture & CLI guide
├── docs/
│   ├── SPEC-IKEY.md     # Formal paper & proofs: IKEY-Sym, IHASH, TAN-KEM & PQTAN-768
│   ├── SPEC-EMAC.md     # Formal paper & proofs: EMAC Epoch-Keyed Authentication
│   └── TEST-VECTORS.md  # Official Known-Answer Test (KAT) reference vectors
├── examples/
│   └── demo_api.c       # End-to-end C library quickstart (`make demo`)
├── ikey.h / ikey.c      # 16-angle unit-circle algebra, combination lock, stream & SIV
├── ihash.h / ihash.c    # Keyless SHA-like sponge hash family (IHASH-256 / 512 / XOF)
├── ikey_tan.h / .c      # Projective Warped-Tangent ephemeral key encapsulation
├── ikey_lwe.h / .c      # Unstructured LWE-1344 KEM (FrodoKEM-1344 Cat-5, no rings)
├── ikey_code.h / .c     # Unit-Circle Multi-Lap Code-Based KEM (HQC-256 Cat-5, non-lattice)
├── ikey_pq.h / .c       # Crypto-Agile PQ Hybrid Suite (`IKPQ` headers, MLWE-1024, Quad-MAX)
├── ikey_util.h / .c     # Hex/Base64/Base64URL/Base32 codecs, CSPRNG & Auto-IV helpers
├── emac.h / .c          # Classical Epoch-keyed HMAC + Warped-Tangent Schnorr auth
├── emac_pq.c            # Post-Quantum Hash-Based EMAC-PQ (FORS + WOTS+ Hypertree)
├── ikey_cli.c           # CLI toolkit (`./ikey`: enc/dec, gen-key/iv, kat, inspect, bench)
├── emac_cli.c           # CLI utility (`./emac`: classical & `--pq` hash-based)
├── test_ikey.c          # 15-suite algebraic, statistical, PQ & codec test runner
└── test_emac.c          # 9-suite classical + PQ EMAC verification test runner
```

## License

Released under the **[MIT License](LICENSE)**.
