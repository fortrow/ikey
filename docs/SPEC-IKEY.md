# Formal Specification and Security Analysis of Infinikey (`IKEY`)

**Document ID:** `IKEY-SPEC-1.0`  
**Status:** Formal Specification & Reference Parameterization  
**License:** MIT  

---

## Abstract

We specify **Infinikey (`IKEY`)**, a family of strictly $32$-bit integer cryptographic primitives constructed from exact algebraic trigonometry on the unit circle and its genus-$1$ elliptic deformation, requiring zero floating-point arithmetic (`IEEE-754`) and zero $64$-bit integer hardware instructions.

The specification defines two decoupled mathematical primitives:
1. **`IKEY-Sym` (Symmetric Duplex Cipher, MAC, and SIV AEAD):** Models a non-commutative rotary combination lock coupled to an exact radius-$1$ algebraic unit-circle rotor over the finite commutative ring $R = \mathbb{Z}_{M}[\sqrt{2}, \sqrt{3}]$ ($M = 2^{31} - 1$) and a symbolic $\pi$ state register. `IKEY-Sym` accepts keys of arbitrary bit-length (bounded per deployment profile) and an optional arbitrary-length initialization vector (`IV`), providing both single-pass duplex stream encryption and two-pass Synthetic IV (`IKEY-SIV`) deterministic authenticated encryption.
2. **`IKEY-TAN-KEM` (Asymmetric Ephemeral Key Encapsulation):** Operates in projective tangent coordinates $\tau = \tan\theta = X / Y$ on the complete circular Edwards curve $\mathcal{E} / \mathbb{F}_{p} : x^2 + y^2 = 1 + d x^2 y^2$ ($p = 2^{255}-19$, $d = 121665/121666 \bmod p$), transporting bounded high-entropy `IKEY-Sym` keys (up to $1\text{ MiB}$) under ephemeral-authenticated `IKEY-SIV` encapsulation.

We formalize the distinction between information-theoretic bounds and computational security reductions, prove algebraic invariants and security theorems in the Ideal Permutation / Random Oracle and Gap-CDH models, establish concrete hardware/network parameter sets, and catalog all operational failure modes.

---

## 1. Mathematical Preliminaries and Notation

| Symbol | Definition |
| :--- | :--- |
| $\mathbb{Z}_n$ | Residue ring $\mathbb{Z} / n\mathbb{Z}$ represented canonically in $\{0, 1, \dots, n-1\}$ |
| $\boxplus, \boxminus$ | Addition and subtraction modulo $2^{32}$ (`uint32_t` arithmetic) |
| $\oplus$ | Bitwise exclusive-OR (`XOR`) on $32$-bit words or byte strings |
| $\lll r, \ggg r$ | Cyclic $32$-bit left and right bit rotations by $r \bmod 32$ bits |
| $M$ | Mersenne prime $2^{31} - 1 = 2,147,483,647$ (`0x7FFFFFFF`) |
| $p$ | Crandall prime $2^{255} - 19$ |
| $\ell$ | Prime subgroup order $2^{252} + 27742317777372353535851937790883648493$ |
| $\|X\|$ | Length of byte string $X \in \{0,1\}^{8*}$ in bytes |
| $\mathsf{LE32}(w)$ | $4$-byte little-endian encoding of $w \in \mathbb{Z}_{2^{32}}$ |

### 1.1 Pure $32$-Bit Arithmetic Constraint

Every primitive in `IKEY` is defined over operations closed in $\mathbb{Z}_{2^{32}}$. No real-number ($\mathbb{R}$), floating-point (`binary32`/`binary64`), or wide $64$-bit integer (`uint64_t`) intermediate is required by the abstract specification.

---

## 2. Exact Unit-Circle Algebra Over $R = \mathbb{Z}_M[\sqrt{2}, \sqrt{3}]$

### 2.1 Construction of the Ring $R$

Let $\mathbb{F}_M = \mathbb{Z}/M\mathbb{Z}$ be the prime field of characteristic $M = 2^{31} - 1$. Observe that $2 \cdot 2^{30} = 2^{31} \equiv 1 \pmod M$; hence the multiplicative inverse of $2$ in $\mathbb{F}_M$ is the exact integer:

$$2^{-1} \equiv 2^{30} = \text{0x40000000} \pmod M$$

Define the rank-$4$ commutative $\mathbb{F}_M$-algebra:

$$R = \mathbb{F}_M[u, v] / (u^2 - 2,\; v^2 - 3)$$

Writing basis elements as $(1, \sqrt{2}, \sqrt{3}, \sqrt{6}) := (1, u, v, uv)$, every element $\alpha \in R$ is uniquely represented as an ordered quadruple $\alpha = (a_1, a_2, a_3, a_6) \in \mathbb{F}_M^4$:

$$\alpha = a_1 + a_2\sqrt{2} + a_3\sqrt{3} + a_6\sqrt{6}$$

Addition and subtraction in $R$ are component-wise in $\mathbb{F}_M$. Multiplication $\gamma = \alpha \cdot \beta = (c_1, c_2, c_3, c_6)$ is defined by the exact bilinear law:

$$\begin{aligned}
c_1 &= a_1 b_1 + 2 a_2 b_2 + 3 a_3 b_3 + 6 a_6 b_6 \pmod M \\
c_2 &= a_1 b_2 + a_2 b_1 + 3(a_3 b_6 + a_6 b_3) \pmod M \\
c_3 &= a_1 b_3 + a_3 b_1 + 2(a_2 b_6 + a_6 b_2) \pmod M \\
c_6 &= a_1 b_6 + a_6 b_1 + a_2 b_3 + a_3 b_2 \pmod M
\end{aligned}$$

*(Note on algebraic structure: Because $M \equiv 7 \pmod 8$ and $M \equiv 7 \pmod{12}$, $\left(\frac{2}{M}\right) = +1$ while $\left(\frac{3}{M}\right) = -1$, so $R \cong \mathbb{F}_{M^2} \times \mathbb{F}_{M^2}$ as a semisimple commutative ring with identity $(1,0,0,0)$. All algebraic trigonometric identities imported from $\mathbb{Z}[\frac{1}{2}, \sqrt{2}, \sqrt{3}]$ hold identically in $R$ under the canonical ring homomorphism $\varphi: \mathbb{Z}[\frac{1}{2}, \sqrt{2}, \sqrt{3}] \to R$.)*

### 2.2 The $16$ Exact Special Angles of the Unit Circle

A nibble $k \in \{0, 1, \dots, 15\}$ indexes the $16$ canonical angles $\Theta = \{\theta_0, \dots, \theta_{15}\}$ of the Euclidean unit circle, each an exact integer multiple $s_k \in \mathbb{Z}_{24}$ of $\frac{\pi}{12}$, paired with a $32$-bit Binary Angular Measurement $\mathsf{BAM}_k = \lfloor \frac{s_k}{24} \cdot 2^{32} \rfloor \in \mathbb{Z}_{2^{32}}$ and point $U_k = (C_k, S_k) \in R^2$:

| $k$ | $\theta_k$ | $s_k$ ($\times\frac{\pi}{12}$) | $\mathsf{BAM}_k$ | $C_k = \varphi(\cos\theta_k)$ | $S_k = \varphi(\sin\theta_k)$ |
| :-: | :-: | :-: | :-: | :-: | :-: |
| $0$ | $0$ | $0$ | `0x00000000` | $(1, 0, 0, 0)$ | $(0, 0, 0, 0)$ |
| $1$ | $\pi/6$ | $2$ | `0x15555555` | $(0, 0, 2^{-1}, 0)$ | $(2^{-1}, 0, 0, 0)$ |
| $2$ | $\pi/4$ | $3$ | `0x20000000` | $(0, 2^{-1}, 0, 0)$ | $(0, 2^{-1}, 0, 0)$ |
| $3$ | $\pi/3$ | $4$ | `0x2AAAAAAA` | $(2^{-1}, 0, 0, 0)$ | $(0, 0, 2^{-1}, 0)$ |
| $4$ | $\pi/2$ | $6$ | `0x40000000` | $(0, 0, 0, 0)$ | $(1, 0, 0, 0)$ |
| $5$ | $2\pi/3$ | $8$ | `0x55555555` | $(-2^{-1}, 0, 0, 0)$ | $(0, 0, 2^{-1}, 0)$ |
| $6$ | $3\pi/4$ | $9$ | `0x60000000` | $(0, -2^{-1}, 0, 0)$ | $(0, 2^{-1}, 0, 0)$ |
| $7$ | $5\pi/6$ | $10$ | `0x6AAAAAAA` | $(0, 0, -2^{-1}, 0)$ | $(2^{-1}, 0, 0, 0)$ |
| $8$ | $\pi$ | $12$ | `0x80000000` | $(-1, 0, 0, 0)$ | $(0, 0, 0, 0)$ |
| $9$ | $7\pi/6$ | $14$ | `0x95555555` | $(0, 0, -2^{-1}, 0)$ | $(-2^{-1}, 0, 0, 0)$ |
| $10$ | $5\pi/4$ | $15$ | `0xA0000000` | $(0, -2^{-1}, 0, 0)$ | $(0, -2^{-1}, 0, 0)$ |
| $11$ | $4\pi/3$ | $16$ | `0xAAAAAAAA` | $(-2^{-1}, 0, 0, 0)$ | $(0, 0, -2^{-1}, 0)$ |
| $12$ | $3\pi/2$ | $18$ | `0xC0000000` | $(0, 0, 0, 0)$ | $(-1, 0, 0, 0)$ |
| $13$ | $5\pi/3$ | $20$ | `0xD5555555` | $(2^{-1}, 0, 0, 0)$ | $(0, 0, -2^{-1}, 0)$ |
| $14$ | $7\pi/4$ | $21$ | `0xE0000000` | $(0, 2^{-1}, 0, 0)$ | $(0, -2^{-1}, 0, 0)$ |
| $15$ | $11\pi/6$ | $22$ | `0xEAAAAAAA` | $(0, 0, 2^{-1}, 0)$ | $(-2^{-1}, 0, 0, 0)$ |

For any point $P = (X, Y) \in R^2$, counter-clockwise ($\sigma = 0$) and clockwise ($\sigma = 1$) unit-circle rotation $\mathsf{Rot}(P, k, \sigma)$ are defined by:

$$\mathsf{Rot}((X, Y), k, \sigma) = \begin{cases}
(X C_k - Y S_k,\; X S_k + Y C_k) & \text{if } \sigma = 0 \\
(X C_k + Y S_k,\; Y C_k - X S_k) & \text{if } \sigma = 1
\end{cases}$$

**Proposition 1 (Exact Radius-$1$ Algebraic Invariance and Group Closure).**  
*For every $k \in \{0,\dots,15\}$, $C_k^2 + S_k^2 = (1,0,0,0)$ in $R$. Consequently, the generated rotation group $\langle \{\mathsf{Rot}(\cdot, k, \sigma)\} \rangle$ is finite of exact order $24$ (isomorphic to $\mathbb{Z}_{24}$), preserves the algebraic unit circle $\mathcal{S}^1(R) = \{(X,Y) \in R^2 : X^2 + Y^2 = 1\}$ without drift for all $N \ge 1$ iterations, and satisfies $\mathsf{Rot}(\mathsf{Rot}(P, k, 0), k, 1) = P$.*

*Proof.* Direct evaluation on each orbit type gives: $( \pm 1)^2 + 0^2 = 1$; $(2^{-1}\sqrt{2})^2 + (2^{-1}\sqrt{2})^2 = 4 \cdot 2^{-2} = 1$; and $(2^{-1}\sqrt{3})^2 + (2^{-1})^2 = 4 \cdot 2^{-2} = 1$ in $R$. For any $(X,Y) \in \mathcal{S}^1(R)$, $(XC_k \mp YS_k)^2 + (YC_k \pm XS_k)^2 = (X^2 + Y^2)(C_k^2 + S_k^2) = 1 \cdot 1 = 1$. Since $\varphi$ maps the $24$-th cyclotomic roots $\mathbb{Z}[\frac{1}{2}, \cos\frac{\pi}{12}, \sin\frac{\pi}{12}]$ homomorphically into $R^2$ and $\gcd(2, 3) = 1$ in $\{s_k\}$, the generated subgroup has exact order $24$. $\blacksquare$

---

## 3. Specification of `IKEY-Sym` (Symmetric Primitive)

### 3.1 Internal State Space $\Sigma$

An `IKEY-Sym` state $S \in \Sigma$ consists of:
1. **Combination Tumblers:** $T = (T_0, \dots, T_{15}) \in (\mathbb{Z}_{2^{32}})^{16}$ ($512$ bits).
2. **Unit-Circle Rotor:** $P = (X, Y) \in \mathcal{S}^1(R) \subset \mathbb{F}_M^8$ (lies on the $24$-state orbit of $(1,0)$).
3. **Symbolic $\pi$ Register:** $\Pi = (a, b_\pi, \tau_{24}, \beta_{32}) \in \mathbb{Z}_{2^{32}} \times \mathbb{Z}_{2^{32}} \times \mathbb{Z}_{24} \times \mathbb{Z}_{2^{32}}$.
4. **Dial & Counters:** Dial index $d \in \mathbb{Z}_{16}$, $64$-bit turn counter $(c_{\text{hi}}, c_{\text{lo}}) \in \mathbb{Z}_{2^{32}}^2$, and absorbed key byte counter $(L_{\text{hi}}, L_{\text{lo}}) \in \mathbb{Z}_{2^{32}}^2$.

Let $\mathsf{PI\_HEX}[0..15]$ denote the first sixteen $32$-bit big-endian hexadecimal words of the fractional part of $\pi - 3$:
`0x243F6A88`, `0x85A308D3`, `0x13198A2E`, `0x03707344`, `0xA4093822`, `0x299F31D0`, `0x082EFA98`, `0xEC4E6C89`, `0x452821E6`, `0x38D01377`, `0xBE5466CF`, `0x34E90C6Cu`, `0xC0AC29B7`, `0xC97C50DD`, `0x3F84D5B5`, `0xB5470917`.

### 3.2 Core State Transition $\mathsf{LockTurn}(S, \nu, \sigma, \Delta, \rho_{\text{step}})$

Given nibble $\nu \in \mathbb{Z}_{16}$, direction $\sigma \in \{0,1\}$, $32$-bit domain word $\Delta$, and rotor-step flag $\rho_{\text{step}} \in \{0,1\}$:

1. **Tumbler-Gated Angle Selection (Non-Commutativity Gate):**
   $$d_0 = d \bmod 16, \qquad k_{\text{eff}} = (\nu + (T_{d_0} \bmod 16)) \bmod 16$$
2. **Conditional Unit-Circle Rotation:**
   If $\rho_{\text{step}} = 1$, update $P \leftarrow \mathsf{Rot}(P, k_{\text{eff}}, \sigma)$.
3. **Symbolic $\pi$ Transition:**
   Let $\delta = s_{k_{\text{eff}}}$ if $\sigma = 0$, else $(24 - s_{k_{\text{eff}}}) \bmod 24$. Set $w = \mathbb{I}[\tau_{24} + \delta \ge 12]$, update $\tau_{24} \leftarrow (\tau_{24} + \delta) \bmod 24$, $\beta_{32} \leftarrow \beta_{32} \boxplus (-1)^\sigma \mathsf{BAM}_{k_{\text{eff}}}$, and:
   $$a' = \big((a \boxplus 3 b_\pi \boxplus (T_{d_0} \oplus \Delta)) \lll 7\big) \oplus \mathsf{BAM}_{k_{\text{eff}}}$$
   $$b_\pi' = \big((b_\pi \boxplus w \boxplus \text{0x3243F6A8}) \lll 13\big) \boxplus (a \oplus s_{k_{\text{eff}}})$$
4. **Rotor Folding and Quarter-Round ARX Tumbler Catch:**
   Compute $F_0, \dots, F_3 \in \mathbb{Z}_{2^{32}}$ by folding the $8$ coordinates of $P$ against $\mathsf{PI\_HEX}[\{0,5,10,15\}]$. Let $\text{step} = \nu \mathbin{|} 1$ (always odd, $\gcd(\text{step}, 16) = 1$), $d_1 = (d_0 + (-1)^\sigma \text{step}) \bmod 16$, $d_2 = (d_1 + 5) \bmod 16$, $d_3 = (d_1 + 11) \bmod 16$. Initialize:
   $$u_0 = T_{d_0} \boxplus \Delta \boxplus a', \quad u_1 = T_{d_1} \oplus F_{k_{\text{eff}} \bmod 4}, \quad u_2 = T_{d_2} \boxplus b_\pi' \boxplus c_{\text{lo}}, \quad u_3 = T_{d_3} \oplus \mathsf{BAM}_{k_{\text{eff}}}$$
   Apply the invertible ChaCha-type ARX quarter-round with rotation constants $(16, 12, 8, 7)$, write $(u_0, u_1, u_2, u_3)$ back to $(T_{d_0}, T_{d_1}, T_{d_2}, T_{d_3})$, update $d \leftarrow (d_1 \oplus (u_3 \bmod 16))$, and increment $(c_{\text{hi}}, c_{\text{lo}})$.

Define $\mathsf{FullRev}(S, \Delta)$ as $16$ sequential applications of $\mathsf{LockTurn}$ for $i = 0 \dots 15$ with $\nu_i = i \oplus (T_{(i+7)\bmod 16} \gg 28)$, $\sigma_i = i \bmod 2$, domain $\Delta \oplus \mathsf{PI\_HEX}[i]$, and $\rho_{\text{step}} = 1$.

### 3.3 Key Schedule, Optional IV, Duplex Stream, MAC, and SIV

1. **`KeyBegin`:** Sets $T_i = \mathsf{PI\_HEX}[i] \oplus \mathsf{BAM}_i$ for $i \in [0,15]$, $P = (1,0)$, and $\Pi = (3, 1, 12, \text{0x80000000})$.
2. **`KeyAbsorb(K)`:** For each byte $K_j$ of key $K$: splits $K_j$ into $\text{hi} = K_j \gg 4$ and $\text{lo} = K_j \mathbin{\&} \text{0xF}$, computes $\Delta_j = \text{0x494B4559} \oplus (K_j \cdot \text{0x9E3779B9}) \oplus L_{\text{lo}}$, applies $\mathsf{LockTurn}(S, \text{hi}, 0, \Delta_j, 1)$ and $\mathsf{LockTurn}(S, \text{lo}, 1, \Delta_j \lll 19, \mathbb{I}[L_{\text{lo}} \text{ even}])$, and increments $(L_{\text{hi}}, L_{\text{lo}})$.
3. **`KeyFinalize`:** Mixes $(L_{\text{hi}}, L_{\text{lo}})$ into $(T_0, T_8, a, b_\pi)$ and executes two $\mathsf{FullRev}$ passes with domain `0x55435231`.
4. **`SetIV(IV)`:**
   * If $|IV| > 0$: Domain-separates $T_4 \oplus \text{0x49565F31}$, absorbs every byte of $IV$ with reversed turn polarity $(\sigma=1, \sigma=0)$, mixes $|IV|$, and runs two $\mathsf{FullRev}$ passes.
   * If $|IV| = 0$: Domain-separates $T_4 \oplus \text{0x49565F30}$ and runs one $\mathsf{FullRev}$ pass.
5. **`DuplexEncrypt` / `DuplexDecrypt`:** For each byte index $i$:
   * **Squeeze:** Derives $(k_{\text{xor}}, k_{\text{add}}) \in \mathbb{Z}_{256}^2$ from $(T_d, T_{d+4}, T_{d+8}, T_{d+12}, P, \Pi)$.
   * **Transform:** $C_i = ((P_i \oplus k_{\text{xor}}) + k_{\text{add}}) \bmod 256$; inverse $P_i = ((C_i - k_{\text{add}}) \bmod 256) \oplus k_{\text{xor}}$.
   * **Duplex Feedback:** Feeds both $(P_i, C_i)$ into two $\mathsf{LockTurn}$ calls (stepping $P$ every $4$-th turn).
6. **`MAC` and `IKEY-SIV`:**
   * $\mathsf{MAC}(K, IV, M) \in \{0,1\}^{128}$ initializes with $(K, IV)$, domain-separates with `0x4D414331`, absorbs $M$ byte-by-byte, injects $|M|$, executes two $\mathsf{FullRev}$ passes, and folds $T, P, \Pi$ into $16$ bytes.
   * $\mathsf{SIV\text{-}Enc}(K, IV, M)$ computes synthetic tag $\tau = \mathsf{MAC}(K, IV, M)$, derives session state from $(K, IV, \tau)$, and outputs $(\tau, C)$. $\mathsf{SIV\text{-}Dec}(K, IV, \tau, C)$ recovers $M'$, recomputes $\tau' = \mathsf{MAC}(K, IV, M')$, and outputs $M'$ iff $\tau' = \tau$ in constant time, else zeroes $M'$ and returns $\perp$.

### 3.4 `IHASH-256`, `IHASH-512`, and `IHASH-XOF` (Keyless Sponge Hash Family)

To provide a standard keyless SHA-like cryptographic hash primitive over the same $32$-bit unit-circle algebra, `IHASH` instantiates a sponge over $\Sigma$ with rate $r = 128$ bits ($T_0..T_3$) and capacity $c \ge 384$ bits ($T_4..T_{15}$ plus $(P, \Pi)$):

1. **Initialization:** Calls `KeyBegin`, injects output-length domain constant $\mathsf{DOM}_b \in \{\text{0x49483235}, \text{0x49483531}, \text{0x4948584F}\}$ and $b \in \{256, 512, 0\}$ into capacity words $(T_4, T_5)$, and applies keyless permutation $\mathcal{P}_{\text{IHASH}}$.
2. **Permutation $\mathcal{P}_{\text{IHASH}}$:** Advances $P \in \mathcal{S}^1(R)$ across $4$ state-selected special angles, XOR-couples the $8$ exact $\mathbb{F}_M$ coordinates of $P$ and $\Pi$ into capacity words $T_{12}..T_{15}$, and executes $8$ column-plus-diagonal ARX double-rounds ($16$ quarter-round layers) over $T_0..T_{15}$.
3. **Absorb & Multi-Rate Padding:** Absorbs $16$-byte rate blocks via $T_{0..3} \leftarrow T_{0..3} \oplus \mathsf{LE32}(B_i)$ followed by $\mathcal{P}_{\text{IHASH}}$; appends multi-rate pad `0x06 ... 0x80` (`0x1F ... 0x80` for XOF), injects exact $64$-bit byte length $(L_{\text{hi}}, L_{\text{lo}})$ into capacity words $(T_8, T_9)$, and executes two finalization permutations before squeezing $b / 8$ bytes ($16$ bytes per permutation).

**Proposition 3 (Sponge Indifferentiability Bound of `IHASH`).**  
*Modeling $\mathcal{P}_{\text{IHASH}}$ as a random transformation on a state of effective capacity $c \ge 384$ bits, `IHASH` is indifferentiable from a Random Oracle up to $q \ll 2^{c/2} = 2^{192}$ permutation queries (Bertoni et al.), providing $\min(b/2, c/2) = 128$-bit collision resistance for `IHASH-256` and $192$-bit sponge-capacity collision resistance for `IHASH-512`.*

---

## 4. Specification of `IKEY-TAN-KEM` (Asymmetric Primitive)

### 4.1 The Circular Warped Unit Circle $\mathcal{E}(\mathbb{F}_p)$

Over $\mathbb{F}_p$ where $p = 2^{255} - 19$, define $d = +121665 \cdot 121666^{-1} \bmod p$ and the circular Edwards curve:

$$\mathcal{E}(\mathbb{F}_p) : x^2 + y^2 \equiv 1 + d x^2 y^2 \pmod p$$

**Proposition 2 (Isomorphism to Ed25519 & Completeness of the Warped-Tangent Law).**  
*Let $I = 2^{(p-1)/4} \bmod p$ so that $I^2 \equiv -1 \pmod p$. The map $\psi(x_{\text{ed}}, y_{\text{ed}}) = (I x_{\text{ed}}, y_{\text{ed}})$ is an $\mathbb{F}_p$-group isomorphism from the twisted Edwards curve $\mathcal{E}_{\text{Ed25519}}: -x_{\text{ed}}^2 + y_{\text{ed}}^2 = 1 + d_{\text{ed}} x_{\text{ed}}^2 y_{\text{ed}}^2$ ($d_{\text{ed}} = -121665/121666$) onto $\mathcal{E}(\mathbb{F}_p)$, preserving group structure $\#\mathcal{E}(\mathbb{F}_p) = 8\ell$. Moreover, the addition law on $\mathcal{E}(\mathbb{F}_p)$ is complete over $\mathbb{F}_p$, and for all points with $y_1, y_2, y_3 \neq 0$, the projective tangent $\tau = \tan\theta = x / y$ satisfies:*

$$\tau(P_1 \oplus P_2) = \left(\frac{\tau_1 + \tau_2}{1 - \tau_1 \tau_2}\right) \cdot \left(\frac{1 - d x_1 x_2 y_1 y_2}{1 + d x_1 x_2 y_1 y_2}\right) \pmod p$$

*Proof.* Substituting $x = I x_{\text{ed}}$ gives $x^2 + y_{\text{ed}}^2 = I^2 x_{\text{ed}}^2 + y_{\text{ed}}^2 = -x_{\text{ed}}^2 + y_{\text{ed}}^2 = 1 + d_{\text{ed}} x_{\text{ed}}^2 y_{\text{ed}}^2 = 1 - d_{\text{ed}} I^2 x_{\text{ed}}^2 y_{\text{ed}}^2 = 1 + d x^2 y_{\text{ed}}^2$. Since $p \equiv 5 \pmod 8$, $-1$ is a quadratic residue in $\mathbb{F}_p$, whereas $d_{\text{ed}}$ is a non-residue; hence $d = (-1)d_{\text{ed}}$ is a quadratic non-residue in $\mathbb{F}_p$ while $a = +1$ is a residue. By the Bernstein–Lange completeness theorem, $1 \pm d x_1 x_2 y_1 y_2 \neq 0$ for all $(x_1,y_1),(x_2,y_2) \in \mathcal{E}(\mathbb{F}_p)$. Dividing $x_3 = \frac{x_1 y_2 + y_1 x_2}{1 + d x_1 x_2 y_1 y_2}$ by $y_3 = \frac{y_1 y_2 - x_1 x_2}{1 - d x_1 x_2 y_1 y_2}$ and factoring out $y_1 y_2$ yields the Warped-Tangent Law. $\blacksquare$

### 4.2 Ephemeral Key Encapsulation (`Seal` / `Open`)

* **Generator $G$:** Unique point on $\mathcal{E}(\mathbb{F}_p)$ with $G_y = 4 \cdot 5^{-1} \bmod p$ and $G_x \bmod 2 = 0$; $G$ has exact prime order $\ell$.
* **Clamping $\mathsf{Clamp}(s)$:** Clears bits $0, 1, 2$ (multiplying by cofactor $8$), clears bit $255$, and sets bit $254$.
* **`KeyGen(seed)`:** Derives $s = \mathsf{Clamp}(\mathsf{IKEY}(seed, \text{dom}_{\text{kg}}))$, computes $Q = s \cdot G$ via a constant-time $256$-bit conditional-swap ladder in extended coordinates $(X:Y:Z:T)$, and encodes $\mathsf{pk} = (Q_y \mathbin{|} ((Q_x \bmod 2) \ll 255)) \in \{0,1\}^{256}$.
* **`Seal(pk_R, seed_eph, K_sym)`:**
  1. Decodes $Q_R \leftarrow \mathsf{Decode}(\mathsf{pk}_R)$ (rejecting non-canonical $y \ge p$ or non-square $x^2$).
  2. Generates ephemeral $(s_e, \mathsf{pk}_e) \leftarrow \mathsf{KeyGen}(\text{seed}_{\text{eph}})$ and computes $S = s_e \cdot Q_R$.
  3. If $S = (0,1)$ (rejecting all $8$-torsion points), aborts with $\perp$.
  4. Absorbs $(\mathsf{Encode}(S), \tau(S) = S_X S_Y^{-1}, \text{sort}(\mathsf{pk}_e, \mathsf{pk}_R))$ into `IKEY-Sym` to squeeze $W \in \{0,1\}^{512}$.
  5. Computes $(\text{tag}, C) = \mathsf{SIV\text{-}Enc}(W, \mathsf{pk}_e, K_{\text{sym}})$, zeroizes $(s_e, W)$, and outputs $\mathsf{env} = (\mathsf{pk}_e \parallel \text{tag} \parallel C)$.
* **`Open(sk_R, pk_R, env)`:** Decodes $\mathsf{pk}_e$, computes $S = \mathsf{Clamp}(\mathsf{sk}_R) \cdot Q_e$ (aborting if $S = (0,1)$), derives $W$, and returns $\mathsf{SIV\text{-}Dec}(W, \mathsf{pk}_e, \text{tag}, C)$.

### 4.3 Post-Quantum Hybrid Mode `IKEY-PQTAN-768` (`--pq` / `--lattice`)

To eliminate vulnerability to Shor's quantum period-finding algorithm on $\mathcal{E}(\mathbb{F}_p)$, `IKEY-PQTAN-768` pairs the Warped-Tangent exchange with a **Cyclotomic Unit-Circle Module-LWE** trapdoor (`NIST ML-KEM-768` / Category-$3$ parameterization):

1. **Cyclotomic Unit-Circle Ring $R_q$:**
   $$R_q = \mathbb{Z}_q[X] / (X^n + 1), \qquad n = 256,\quad q = 3329,\quad k = 3,\quad \eta = 2$$
   Over $\mathbb{C}$, the roots of $X^{256} + 1 = 0$ are the $512$-th primitive roots of unity $e^{i(2j+1)\pi/256}$ on the Euclidean unit circle. Over $\mathbb{Z}_{3329}$, negacyclic multiplication satisfies $X^{256} \equiv -1 \equiv 3328 \pmod{3329}$, with maximum $32$-bit column sum $256 \times 3328^2 = 2,835,349,504 < 2^{32}$, reduced in constant time without hardware division via $2^{16} \equiv 2285 \pmod{3329}$ and $\lfloor 2^{26}/3329 \rfloor = 20158$.
2. **Module-LWE Key Generation:**
   Expands uniform matrix $\mathbf{A} \in R_q^{3 \times 3}$ via rejection sampling on `IHASH-XOF`($\rho_A$), samples secret/error vectors $\mathbf{s}, \mathbf{e} \leftarrow \mathsf{CBD}_2^{3}$ (coefficients in $\{-2,-1,0,1,2\}$), and outputs $\mathbf{t} = \mathbf{A}\mathbf{s} + \mathbf{e} \bmod q$ ($1,184\text{ B}$ lattice public key $+ 32\text{ B}$ $\mathsf{pk}_{\text{tan}} = \mathbf{1,216\text{ B}}$ total).
3. **Fujisaki–Okamoto (`FO`) IND-CCA2 Transform & `X-Wing` Combiner:**
   * **Encapsulation:** Samples $m \stackrel{\$}{\leftarrow} \{0,1\}^{256}$, computes $(K_{\text{pq}}, r_{\text{coins}}) = \mathsf{IHASH512}(\text{dom}_G \parallel m \parallel \mathsf{IHASH256}(\mathsf{pk}_{\text{mlwe}}))$, encrypts $\mathbf{u} = \mathbf{A}^T\mathbf{r} + \mathbf{e}_1 \bmod q$ and $v = \mathbf{t}^T\mathbf{r} + e_2 + 1665 m \bmod q$ ($1,536\text{ B}$), runs the ephemeral Warped-Tangent step $(S_{\text{tan}}, \tau(S_{\text{tan}}))$, and derives $W = \mathsf{IHASH512}(\text{dom}_{\text{comb}} \parallel K_{\text{pq}} \parallel \mathsf{Encode}(S_{\text{tan}}) \parallel \tau(S_{\text{tan}}) \parallel \mathsf{pk}_{e,\text{tan}} \parallel \mathsf{pk}_{R,\text{tan}} \parallel H(\mathsf{ct}_{\text{pq}}) \parallel H(\mathsf{pk}))$.
   * **Decapsulation & Noise Margin:** Computes $w = v - \mathbf{s}^T\mathbf{u} = (\mathbf{e}^T\mathbf{r} - \mathbf{s}^T\mathbf{e}_1 + e_2) + 1665 m \bmod 3329$. With uncompressed $12$-bit $(\mathbf{u}, v)$, error variance is $\sigma^2 = 2kn(\eta/2)^2 + (\eta/2) = 1537$ ($\sigma \approx 39.2$), placing the decoding threshold $832$ at $> 21.2\sigma$ ($\text{DFR} < 2^{-210}$). Re-encrypts $m'$ under $r'_{\text{coins}}$ in constant time, implicitly substituting $\mathsf{IHASH256}(z_{\text{fo}} \parallel \mathsf{ct}_{\text{pq}})$ on mismatch, and opens `IKEY-SIV` (`+1,584 B` total overhead).

### 4.4 Crypto-Agile Post-Quantum Suite (`IKPQ` v1): `MLWE-1024`, `ULWE-1344`, `CODE-HQC256`, and `QUAD-MAX`

To achieve structural immunity against asymptotic structured-lattice quantum algorithms targeting low-rank power-of-two cyclotomic Module-LWE (Anthropic, Nov. 2026) and follow CIRG operational guidance (highest security level, diverse non-structured and non-lattice mathematical foundations, and crypto-agility), `IKEY` defines an $8$-byte self-describing header (`"IKPQ"`, version `0x01`, `profile_id`, `kind`, `0x00`) supporting four additional Category-$5$ profiles:

1. **`IKEY-PQTAN-1024` (`profile = 0x02`):** Upgrades Module-LWE from rank $k = 3$ to $k = 4$ (`ML-KEM-1024` / Category-$5$, $\sigma^2 = 2049$, $\text{DFR} < 2^{-160}$), raising both conventional quantum Core-SVP resistance ($\sim 2^{230}$) and structured-lattice rank blowup.
2. **`IKEY-ULWE-1344` (`profile = 0x03`, `ikey_lwe.h/.c`):** Plain **unstructured LWE** ($n = 1344$, $\bar{m} = \bar{n} = 8$, $q = 2^{16}$, $B = 4$ bits/entry, FrodoKEM-1344 discrete Gaussian $\sigma = 1.4$ on $[-6, 6]$, $\text{DFR} < 2^{-252}$) with row-streamed $A \in \mathbb{Z}_{2^{16}}^{1344 \times 1344}$ and FO implicit rejection. Because there is no ring or module algebra ($n_{\text{ring}} = 1$), it is structurally immune to structured-lattice canonical-filtration attacks while backed by worst-case search-SVP, SIVP-equivalence, and classical $\tilde{O}(n)$-GapSVP reductions.
3. **`IKEY-CODE-HQC256` (`profile = 0x04`, `ikey_code.h/.c`):** Non-lattice **binary Quasi-Cyclic Syndrome Decoding** (`HQC-256` / Category-$5$) over $\mathbb{F}_2[X]/(X^{57637} - 1)$ ($w = 131, w_r = w_e = 149$) with concatenated outer Reed-Solomon $[90, 32, 59]$ over $\mathbb{F}_{2^8}$ (constant-time Berlekamp–Massey + Chien + Forney, correcting up to $29$ byte errors) and inner $5\times$-duplicated Reed-Muller $\mathrm{RM}(1, 7)$ decoded via integer FWHT ($\text{DFR} < 2^{-256}$). Arbitrary bit/byte widths ($57,637$ bits = $7,205$ bytes) are generated via `ikey_uc_lap_expand()`, which takes closed $2\pi$ round trips ($24$ exact $\frac{\pi}{12}$ ticks per lap; $113$ laps per $7,205$-byte ring vector) around the **same radius-$1$ unit circle** $\mathcal{S}^1(R)$ while preserving $X^2 + Y^2 \equiv (1,0,0,0)$ identically.
4. **`IKEY-PQ-MAX` (`profile = 0x05`, Quad-Hybrid):** Combines **Warped-Tangent + `MLWE-1024` + `ULWE-1344` + `CODE-HQC256`** through an `IHASH-512` transcript-bound quad-PRF combiner. Against a quantum adversary, confidentiality holds as long as **any one** of the three diverse PQ hardness assumptions (Module-LWE, unstructured LWE, or binary QCSD) remains hard; against a classical adversary, as long as **any one of all four** holds.

---

## 5. Security Model and Reductions

### 5.1 Information-Theoretic vs. Computational Security

It is essential to separate what an **"unlimited key size"** provides information-theoretically versus where **computational limits** govern security:

1. **Finite State Capacity Ceiling (`IKEY-Sym`):**
   Although `KeyAbsorb` accepts keys of unbounded length $|K| \to \infty$, the active post-finalization state $S \in \Sigma$ occupies a finite domain of:
   $$|\Sigma_{\text{active}}| \le 2^{512} \text{ (tumblers)} \times 24 \text{ (rotor orbit)} \times 2^{64} \times 24 \text{ (}\Pi\text{)} \times 16 \text{ (dial)} \approx 2^{589.2} \text{ states}$$
   * **Computational Security Bound:** Against an adversary with unbounded queries/time, state recovery is bounded above by the internal state entropy ($\le 589$ bits), and under birthday-bound duplex state collisions by $\approx 2^{256}$ operations on the $512$-bit tumbler core. `IKEY-Sym` is **not** an information-theoretic One-Time Pad (`OTP`) for messages $|M| > 73$ bytes, because any deterministic generator expanding a finite state into an arbitrary-length stream has Shannon ciphertext equivocation bounded by $H(S) \le 589$ bits.
   * **What Keys $|K| > 64$ Bytes Actually Achieve:**
     1. *Entropy Extraction from Imperfect Sources:* If a real-world key source has low min-entropy rate $\alpha \ll 1$ bits/byte (e.g., human text, sensor telemetry, or partially degraded RNG), absorbing a multi-kilobyte or $1\text{ MiB}$ file ensures $H_\infty(K) = \alpha |K| \ge 512$ bits saturates the full tumbler state.
     2. *Information-Theoretic Key Unrecovery (Many-to-One Preimage Ambiguity):* For $|K| = 1\text{ MiB}$ ($8,388,608$ bits), the map $K \mapsto S$ has average preimage multiplicity $2^{8,388,608 - 589} = 2^{8,388,019}$. Even a **computationally unbounded** adversary given the full internal state $S$ loses $8,388,019$ bits of information about $K$ and cannot uniquely identify which $1\text{ MiB}$ key file was used.
2. **Classical vs. Post-Quantum Asymmetric Trapdoor Bounds:**
   * **Default `IKEY-TAN-KEM` (`32 B` pubkey):** Computationally reduces wire confidentiality of $K_{\text{sym}}$ to $252$-bit ECDLP / Gap-CDH on $\mathcal{E}(\mathbb{F}_p)$ ($\approx 2^{126}$ classical Pollard-$\rho$ operations; vulnerable to Shor's quantum algorithm).
   * **Hybrid `IKEY-PQTAN-768` (`--pq` / `--lattice`, `1,216 B` pubkey):** Reduces wire confidentiality to the **conjunction** of `Gap-CDH` on $\mathcal{E}[\ell]$ *and* `Module-LWE`$(3, 256, 3329, \mathsf{CBD}_2)$. Even against a quantum adversary equipped with Shor's algorithm (breaking `Gap-CDH`), wire confidentiality holds under NIST Category-$3$ `Module-LWE` hardness ($\approx 2^{165}$ quantum Core-SVP gates).

### 5.2 Security Theorems (Reductions)

**Theorem 1 (DAE / Nonce-Misuse Security of `IKEY-SIV`).**  
*Model $\mathsf{MAC}(K, \cdot, \cdot)$ as a pseudorandom function with advantage $\epsilon_{\text{prf}}(q, \sigma)$ and the `IKEY` duplex keystream-and-feedback engine keyed by $(K, IV, \tau)$ as an ideal cipher/PRF family with advantage $\epsilon_{\text{stream}}(q, \sigma)$ against adversaries making $q$ queries of total byte length $\sigma$. Then `IKEY-SIV` satisfies Deterministic Authenticated Encryption (`DAE`, Rogaway–Shrimpton) security:*

$$\mathbf{Adv}^{\text{dae}}_{\text{IKEY-SIV}}(\mathcal{A}) \le \epsilon_{\text{prf}}(q, \sigma) + \epsilon_{\text{stream}}(q, \sigma) + \frac{q^2}{2^{129}} + \frac{q_{\text{dec}}}{2^{128}}$$

*Proof Sketch.* Replace $\mathsf{MAC}(K, \cdot, \cdot)$ with a uniform random function $F$ at cost $\epsilon_{\text{prf}}$. Across $q$ distinct $(IV_i, M_i)$ encryption queries, the synthetic tags $\tau_i = F(IV_i, M_i) \in \{0,1\}^{128}$ are independent and uniform, colliding with probability at most $\binom{q}{2} 2^{-128} < q^2 / 2^{129}$. Conditioning on no tag collision, each session state is seeded with a fresh $\tau_i$, rendering the ciphertexts indistinguishable from uniform strings within $\epsilon_{\text{stream}}$. For any decryption forgery query $(IV^*, \tau^*, C^*)$ not output by the encryption oracle: if $(IV^*, M^*)$ is fresh, $F(IV^*, M^*) = \tau^*$ holds with probability $2^{-128}$; if $(IV^*, M^*) = (IV_i, M_i)$ for a prior query $i$, bijection of the stream transform under fixed $(IV_i, \tau_i)$ forces $C^* = C_i$, contradicting freshness. Thus $q_{\text{dec}}$ forgery attempts succeed with probability at most $q_{\text{dec}} / 2^{128}$. $\blacksquare$

**Theorem 2 (Dual Classical + Post-Quantum IND-CCA2 Security of `IKEY-PQTAN-768`).**  
*In the Random Oracle / Quantum Random Oracle Model (`ROM`/`QROM`), `IKEY-PQTAN-768` (`--pq` / `--lattice`) is IND-CCA2 secure whenever **either** `Gap-CDH` is hard in $\mathcal{E}[\ell]$ **or** `Module-LWE`$(3, 256, 3329, \mathsf{CBD}_2)$ is hard:*

$$\mathbf{Adv}^{\text{ind-cca2}}_{\text{PQTAN-768}}(\mathcal{A}) \le \min\Big(\mathbf{Adv}^{\text{gap-cdh}}_{\mathcal{E}[\ell]}(\mathcal{B}_1),\; 2\,\mathbf{Adv}^{\text{mlwe}}_{3,256,3329}(\mathcal{B}_2) + q_{\text{ro}}\cdot\text{DFR}\Big) + \mathbf{Adv}^{\text{dae}}_{\text{IKEY-SIV}}(\mathcal{D}) + \frac{q_{\text{open}}}{2^{128}}$$

*Proof Sketch.* By Hofheinz–Hövelmanns–Kiltz (`FO` implicit-rejection transform) and Barbosa et al. / Connolly–Schwabe–Stebila (`X-Wing` split-KEM combiner), the combiner absorbs full transcripts $(\mathsf{pk}_{e,\text{tan}}, \mathsf{pk}_{R,\text{tan}}, H(\mathsf{ct}_{\text{pq}}), H(\mathsf{pk}))$ alongside $(K_{\text{pq}}, S_{\text{tan}})$. If a quantum adversary breaks $\mathcal{E}[\ell]$ completely (recovering $s_{R,\text{tan}}$ and $S_{\text{tan}}$), simulation of the `FO`-transformed Module-LWE component ensures $K_{\text{pq}}^*$ remains indistinguishable from uniform up to $2\,\mathbf{Adv}^{\text{mlwe}} + q_{\text{ro}} 2^{-210}$ unless $\mathcal{A}$ solves `Module-LWE`; conversely, if `Module-LWE` were broken classically, `Gap-CDH` keeps $S_{\text{tan}}^*$ unpredictable. $\blacksquare$

---

## 6. Concrete Parameter Sets and Hardware/Network Bounds

Although `IKEY` algebraically accepts arbitrary byte lengths, real-world deployments **must** enforce deterministic upper bounds to prevent memory exhaustion (`DoS`), packet fragmentation, and integer counter wrap:

| Parameter Profile | Target Environment | Key / Pubkey Size | Envelope Overhead | Max Message $\|M\|$ | Stack RAM | Security Level |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`IKEY-MCU-256`** | $32$-bit MCU (No FPU) | $32\text{ B}$ sym key | $+16\text{ B}$ (`SIV`) | $64\text{ KiB}$ / frame | $\le 320\text{ B}$ | $128$-bit AEAD / PQ-Grover |
| **`IKEY-TAN-1M`** | Compact Classical KEM | $32\text{ B}$ pubkey | $+48\text{ B}$ | $1\text{ MiB}$ key wrap | $\le 2\text{ KiB}$ | $126$-bit Classical ECDLP |
| **`IKEY-PQTAN-768`** | **Post-Quantum Hybrid (`--pq`)** | **$1,216\text{ B}$ pubkey** | **$+1,584\text{ B}$** | **$1\text{ MiB}$ key wrap** | **$\le 12\text{ KiB}$** | **NIST Cat-3 PQ (`MLWE-768`) + `ECDLP`** |

### Hard Protocol Limits
* **Minimum Secret Key Entropy:** $\ge 128$ bits ($16$ bytes of uniform CSPRNG output), recommended $256$ bits ($32$ bytes) minimum.
* **Maximum Absorbed Key / Message Length per Context:** $2^{60} - 1$ bytes (enforced by the $64$-bit $(L_{\text{hi}}, L_{\text{lo}})$ and $(c_{\text{hi}}, c_{\text{lo}})$ turn counters). Network protocols **should** cap `tan-seal` envelopes at $1,048,624$ bytes ($1\text{ MiB} + 48\text{ B}$).

---

## 7. Failure Modes and Operational Hazards

1. **IV Omission or Reuse in Raw Stream Mode (Without `IKEY-SIV`):**
   If two distinct messages $M_1, M_2$ are encrypted under the same $(K, IV)$ (including $IV = \varnothing$) in single-pass `DuplexEncrypt` mode, any shared prefix $M_1[0..k] = M_2[0..k]$ produces identical ciphertext bytes $C_1[0..k] = C_2[0..k]$, and at the first differing byte $j = k+1$, both share the same squeezed mask $(k_{\text{xor}}, k_{\text{add}})$, leaking differential relation $((P_{1,j} \oplus k_{\text{xor}}) + k_{\text{add}}) - ((P_{2,j} \oplus k_{\text{xor}}) + k_{\text{add}})$ before duplex feedback diverges subsequent bytes ($i > j$). **Mitigation:** Always supply a unique $16+$ byte nonce `IV` per message, or enable `--siv` (`IKEY-SIV`).
2. **Public Constant Key Misuse (`--pi-key`):**
   Using the built-in $\pi$ expansion as the key provides **zero confidentiality** ($H_\infty(K) = 0$) and exists solely for deterministic algebraic/avalanche regression testing.
3. **Static Recipient Keys Without Forward Secrecy:**
   If a recipient reuses a long-lived `IKEY-TAN-KEM` private key $\mathsf{sk}_R$ across sessions without rotating it, compromise of $\mathsf{sk}_R$ allows retroactive decapsulation of recorded `.kex` envelopes. **Mitigation:** Generate fresh ephemeral recipient keypairs per session (`tan-keygen`), authenticate them with an outer digital signature, and call `ikey_zeroize()` immediately after `tan-open`.
4. **Entropy Starvation During `tan-seal`:**
   If `ephem_seed` repeats across two `tan-seal` invocations to the same `recipient_pub`, the same `ephem_pub` and `wrap_key` are derived (though `IKEY-SIV` still prevents nonce-reuse catastrophic keystream reuse unless the exact same key file is sealed). Always source `ephem_seed` ($\ge 32$ bytes) from a seeded hardware/OS CSPRNG (`/dev/urandom` / `getrandom(2)`).
5. **Quantum Exposure When `--pq` / `--lattice` Is Omitted:**
   Compact $32$-byte `IKEY-TAN-KEM` mode relies solely on elliptic-curve discrete logarithms over $\mathbb{F}_{2^{255}-19}$ and is vulnerable to Shor's algorithm on a cryptographically relevant quantum computer. **Mitigation:** Pass `--pq` (or `--lattice`) to enable `IKEY-PQTAN-768` (`Warped-Tangent + Cyclotomic Unit-Circle Module-LWE-768`) whenever post-quantum wire confidentiality is required.
6. **Hardware Multiplier Timing on Low-End $32$-Bit MCUs:**
   The C implementation avoids secret-dependent branches and secret table indices in `IKEY-TAN-KEM`, and uses $32$-bit ALU multiplies. On legacy $32$-bit microcontrollers whose hardware `MUL` instruction has data-dependent cycle counts (e.g., early ARM7TDMI), constant-time compiler/assembly intrinsics must be verified on target silicon.
