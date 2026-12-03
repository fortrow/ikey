# Formal Specification and Security Analysis of `EMAC` (Epoch-Based Message Authentication Code)

**Document ID:** `EMAC-SPEC-1.0`  
**Status:** Formal Specification & Browser-to-Backend Authentication Analysis  
**License:** MIT  

---

## Abstract

We specify **`EMAC` (Epoch-Based Message Authentication Code)**, a strictly $32$-bit integer cryptographic primitive in which **the current Epoch timestamp serves directly as the HMAC key** over the keyless `IHASH-512` sponge hash function, paired with a zero-knowledge discrete-logarithm commitment on the circular Edwards curve $\mathcal{E}(\mathbb{F}_{2^{255}-19})$.

`EMAC` solves a longstanding web authentication problem: enabling a client (e.g., a web browser) to hash a secret value $v$ locally at registration time $T_1$ (`rjf = EMAC.Hash(v, T_1)`) and transmit only `rjf` to a backend server, such that on any subsequent login at $T_2 > T_1$ (`djt = EMAC.Hash(v, T_2)`):
1. Every invocation produces a syntactically uncorrelated token (`rjf != djt`),
2. The backend validates `djt` solely against the stored registration token `rjf` (`EMAC.Check(rjf, djt) == VALID`) **without ever learning $v$ or sharing a symmetric secret key**,
3. Verification is **strictly directed in time** (`EMAC.Check(djt, rjf) == INVALID` and `EMAC.Check(rjf, rjf) == INVALID`), eliminating database pass-the-hash replay upon server breach,
4. Active lifetime bounds $\Delta_{\min} \le (T_{\text{now}} - T_2) \le \Delta_{\max}$ prevent client-side clock spoofing (both rewinding and fast-forwarding), and
5. Intentional many-to-one compression collisions render unique plaintext inversion information-theoretically impossible for high-entropy inputs while remaining computationally unexploitable ($2^{-252}$ soundness) against forgery.

---

## 1. Threat Model and Architectural Motivation

Traditional password and token authentication schemes suffer from an asymmetry of exposure:
* **Server-Side Password Hashing (`bcrypt` / `Argon2` on server):** Requires transmitting the raw plaintext password from browser to backend on every registration and login request.
* **Client-Side Static Pre-Hashing (`SHA-256(pw)` in browser):** Turns the static digest into a **password equivalent**—an attacker who breaches the backend database (`users` table) immediately gains pass-the-hash login capability without inverting the hash.
* **Standard `TOTP` / `HMAC`:** Requires storing a **shared symmetric secret key** on the backend; a database breach exposes the exact key needed to generate valid future tokens.

`EMAC` eliminates all three failure modes simultaneously:
1. **Plaintext Never Leaves the Client:** Only $\tau = \mathsf{EMAC.Hash}(v)$ crosses the network.
2. **Time Is the Key (No Stored Symmetric Key):** `IHMAC-512` is keyed directly by the $96$-bit Epoch timestamp $T = (t_{\text{hi}}, t_{\text{lo}}, q_{\text{nsec}})$.
3. **Database Breach $\not\Rightarrow$ Login Capability:** The backend stores only an earlier token $\tau_1$. Stealing $\tau_1$ neither reveals the secret scalar $s$ (ECDLP-hard) nor satisfies $\mathsf{EMAC.Check}(\tau_1, \tau^*)$, which requires a fresh Schnorr proof for $T^* > T_1$.

---

## 2. Formal Mathematical Specification

### 2.1 Underlying Primitives and Domain Parameters

* **Base Hash Function:** Keyless `IHASH-256` ($\{0,1\}^* \to \{0,1\}^{256}$) and `IHASH-512` ($\{0,1\}^* \to \{0,1\}^{512}$) as defined in `IKEY-SPEC-1.0` §3.4.
* **Curve Group:** Circular Edwards curve $\mathcal{E}(\mathbb{F}_p) : x^2 + y^2 = 1 + d x^2 y^2 \pmod{2^{255}-19}$ ($d = 121665/121666 \bmod p$), base generator $G$ ($G_y = 4/5 \bmod p$, $G_x$ even) of prime order $\ell = 2^{252} + 27742317777372353535851937790883648493$, cofactor $h = 8$.
* **Epoch Timestamp Space $\mathcal{T}$:** Ordered triples $T = (t_{\text{hi}}, t_{\text{lo}}, q) \in \mathbb{Z}_{2^{32}} \times \mathbb{Z}_{2^{32}} \times \mathbb{Z}_{2^{32}}$ equipped with strict lexicographic total order $<$, where $(t_{\text{hi}} \cdot 2^{32} + t_{\text{lo}})$ denotes UTC Unix seconds and $q \in [0, 10^9)$ denotes monotonic nanoseconds.

### 2.2 Epoch-Keyed HMAC (`IHMAC-Epoch-512`)

Given timestamp $T = (t_{\text{hi}}, t_{\text{lo}}, q) \in \mathcal{T}$, form the $64$-byte block key $K_T = \mathsf{LE32}(t_{\text{hi}}) \parallel \mathsf{LE32}(t_{\text{lo}}) \parallel \mathsf{LE32}(q) \parallel 0^{52 \times 8}$. For any message $X \in \{0,1\}^{8*}$:

$$\mathsf{IHMAC}_T(X) = \mathsf{IHASH512}\Big((K_T \oplus \text{0x5C}^{64}) \;\parallel\; \mathsf{IHASH512}\big((K_T \oplus \text{0x36}^{64}) \parallel X\big)\Big) \in \{0,1\}^{512}$$

### 2.3 Intentional Collision Compression & Ring Functions

1. **Iterated Value-to-Scalar Compression $H_s : \{0,1\}^{8*} \to \mathbb{Z}_\ell^*$:**
   Given input value $v \in \{0,1\}^{8*}$:
   * $D_0 = \mathsf{IHASH512}(\text{"EMAC-IHASH-SCALAR-v2"} \parallel v)$
   * For $r = 0, 1, \dots, N_{\text{iter}} - 1$ ($N_{\text{iter}} = 64$): $D_{r+1} = \mathsf{IHASH512}(D_r \parallel \mathsf{LE32}(r))$
   * $s = \mathsf{OS2IP}_{\text{LE}}(D_{N_{\text{iter}}}) \bmod \ell$; if $s = 0$, set $s \leftarrow 1$.
2. **Public Curve Commitment & $16$-Bit Collision Bucket:**
   $$P = s \cdot G \in \mathcal{E}[\ell], \qquad B_{16}(P) = \mathsf{IHASH256}(\mathsf{Encode}(P))[0..15] \in \mathbb{Z}_{2^{16}}$$
3. **$32$-Bit Epoch Collision Ring Tag:**
   $$R_{32}(B_{16}, t_{\text{hi}}, t_{\text{lo}}) = \mathsf{IHMAC}_{(t_{\text{hi}}, t_{\text{lo}}, 0)}\big(\text{"EMAC-COLLISION-RING-v2"} \parallel \mathsf{LE32}(B_{16})\big)[0..31]$$

### 2.4 Token Generation $\mathsf{EMAC.Hash}(v; T, \rho_{\text{in}}) \to \tau$

Given value $v \in \{0,1\}^{8*}$, current epoch $T = (t_{\text{hi}}, t_{\text{lo}}, q) \in \mathcal{T}$, and $128$-bit entropy salt $\rho_{\text{in}} \in \{0,1\}^{128}$:

1. Compute $s = H_s(v) \in \mathbb{Z}_\ell^*$, $P = s \cdot G$, $\hat{P} = \mathsf{Encode}(P)$, $b = B_{16}(P)$, and $r_{\text{tag}} = R_{32}(b, t_{\text{hi}}, t_{\text{lo}})$.
2. Derive outer blinding salt $\rho = \mathsf{IHMAC}_T(\rho_{\text{in}} \parallel \hat{P})[0..127] \in \{0,1\}^{128}$.
3. Derive ephemeral Schnorr scalar $k = \mathsf{IHMAC}_T(\text{"EMAC-IHMAC-NONCE-v2"} \parallel s \parallel \rho) \bmod \ell$ (setting $k \leftarrow 1$ if $k = 0$), commitment $R = k \cdot G$, and $\hat{R} = \mathsf{Encode}(R)$.
4. Compute Epoch-keyed Schnorr challenge:
   $$e = \mathsf{IHMAC}_T\big(\text{"EMAC-IHMAC-CHALLENGE-v2"} \parallel \hat{P} \parallel \hat{R} \parallel \mathsf{LE32}(r_{\text{tag}})\big) \bmod \ell$$
5. Compute Schnorr response in $\mathbb{Z}_\ell$:
   $$z = (k + e \cdot s) \bmod \ell$$
6. Mask timestamp metadata $\hat{T} = (\mathsf{LE32}(t_{\text{hi}}) \parallel \mathsf{LE32}(t_{\text{lo}}) \parallel \mathsf{LE32}(q)) \oplus \mathsf{IHASH256}(\text{dom}_{\text{tm}} \parallel \hat{P} \parallel \rho)[0..95]$.
7. Form $112$-byte inner body $B = \hat{P} \parallel \hat{R} \parallel \mathsf{LE256}(z) \parallel \hat{T} \parallel \mathsf{LE32}(r_{\text{tag}})$, blind via $C = \mathsf{IKEY.Enc}(\text{dom}_{\text{blind}}, \rho, B)$, and encode $\rho \parallel C \in \{0,1\}^{1024}$ into $205$ lowercase Base32 characters $\tau$.

### 2.5 Directed Verification $\mathsf{EMAC.Check}(\tau_1, \tau_2, \Delta_{\min}, \Delta_{\max}, T_{\text{now}}, \delta_{\text{skew}})$

1. **Single-Token Soundness ($\tau_i$ for $i \in \{1,2\}$):**
   * Base32-decode $\tau_i = (\rho_i \parallel C_i)$ (rejecting non-zero pad bits), unblind $B_i$, and parse $(\hat{P}_i, \hat{R}_i, z_i, \hat{T}_i, r_{\text{tag},i})$.
   * Verify $0 \le z_i < \ell$, decode curve points $P_i, R_i \in \mathcal{E}(\mathbb{F}_p)$, and verify cofactor non-triviality $8 P_i \neq (0,1)$.
   * Unmask $T_i = (t_{\text{hi},i}, t_{\text{lo},i}, q_i)$, compute $b_i = B_{16}(P_i)$, and check $r_{\text{tag},i} = R_{32}(b_i, t_{\text{hi},i}, t_{\text{lo},i})$.
   * Recompute $e_i$ via $\mathsf{IHMAC}_{T_i}$ and verify the cofactor-cleared Schnorr identity:
     $$8(z_i \cdot G) = 8(R_i \oplus e_i \cdot P_i)$$
2. **Equivalence & Stepped Collision Check:**
   * Verify $b_1 = b_2$ and constant-time $\hat{P}_1 = \hat{P}_2$.
   * Verify strict temporal progression $T_2 > T_1$ in lexicographic order; otherwise abort with $\perp_{\text{TIME\_ORDER}}$.
   * Step $(t_{\text{hi},1}, t_{\text{lo},1})$ by $\Delta t = t_2 - t_1$ and verify ring convergence $R_{32}(b_1, t_1 + \Delta t) = r_{\text{tag},2}$.
3. **Active Lifetime & Anti-Clock-Spoofing Enforcement:**
   * Reject if $t_2 > t_{\text{now}} + \delta_{\text{skew}}$ ($\perp_{\text{CLOCK\_SPOOF}}$).
   * Let $\text{age} = \max(0, t_{\text{now}} - t_2)$. Reject if $\text{age} < \Delta_{\min}$ ($\perp_{\text{UNDER}}$) or $\text{age} > \Delta_{\max}$ ($\perp_{\text{OVER}}$).
   * Return $\mathsf{VALID}(\text{age})$.

### 2.6 Post-Quantum Hash-Based Mode (`EMAC-PQ`, `emac_pq.c`)

To eliminate vulnerability to Shor's algorithm on $\mathcal{E}(\mathbb{F}_{2^{255}-19})$ while remaining $100\%$ outside all lattice assumptions, `EMAC-PQ` replaces the Warped-Tangent Schnorr proof with a stateless **SLH-DSA / SPHINCS+-style hash-based signature** constructed exclusively from `IHASH-256` and `IHASH-512`:

* **Parameters:** Node width $n_h = 16\text{ B}$ ($128$-bit PQ target-collision security via tweakable hashing $T_h(\mathsf{PK.seed}, \mathsf{ADRS}, x)$), **FORS** ($k = 24$ trees of height $a = 7$, $128$ leaves/tree, $168$-bit digest), and an **$8$-layer WOTS+ Merkle Hypertree** ($D = 8, h = 3$, total height $H = 24 \implies 16,777,216$ independent FORS instances; Winternitz $w = 16$, $\text{len} = 35$).
* **Deterministic Key Anchor:** Compresses `value` via $64$-round iterated `IHASH-512` into $(\mathsf{SK.seed}, \mathsf{PK.seed})$ and derives $\mathsf{PK.root}$ as the top-layer Merkle root (`layer = 7, tree_idx = 0`).
* **Epoch-Keyed Challenge & Blinding:** Computes the $32$-bit Epoch Collision Ring and the $24$-byte randomized challenge (`168`-bit FORS digest $\parallel$ `24`-bit Hypertree leaf index) using `IHMAC-Epoch-512` keyed by $T = (t_{\text{hi}}, t_{\text{lo}}, q)$, blinds the $7,992$-byte body with `IKEY-Sym`, and Base32-encodes the $8,008$-byte token into $12,813$ lowercase characters (auto-detected by `emac_is_pq_token`).

---

## 3. Security Model: Information-Theoretic vs. Computational Bounds

### 3.1 Information-Theoretic Preimage Ambiguity ("Beneficial Collisions")

**Proposition 1 (Information-Theoretic Non-Invertibility Above $252$ Bits).**  
*Let $V \in \{0,1\}^{8*}$ be drawn from an input source with min-entropy $H_\infty(V) = k > 252$ bits. Even given the exact timestamp $T$, salt $\rho$, and unbounded computation, any adversary $\mathcal{A}$ attempting to recover $V$ from $\tau = \mathsf{EMAC.Hash}(V; T, \rho)$ succeeds with probability at most $2^{-(k - 252)}$.*

*Proof.* Inspection of $\mathsf{EMAC.Hash}$ shows that $V$ enters the token exclusively through the intermediate scalar $s = H_s(V) \in \mathbb{Z}_\ell^*$, where $|\mathbb{Z}_\ell^*| = \ell - 1 < 2^{252}$. Conditional on $(s, T, \rho_{\text{in}})$, $\tau$ is deterministic; thus $V \to s \to \tau$ forms a Markov chain. By the Predictor / Min-Entropy Chain Lemma, $\widetilde{H}_\infty(V \mid \tau, T) \ge \widetilde{H}_\infty(V \mid s) \ge H_\infty(V) - \log_2 |\mathbb{Z}_\ell^*| > k - 252$ bits. Every equivalence class $H_s^{-1}(s)$ contains infinitely many colliding byte strings in $\{0,1\}^{8*}$, making unique plaintext recovery impossible regardless of computing power. $\blacksquare$

> **Crucial Contrast for Low-Entropy Passwords ($H_\infty(V) < 128$ bits):**  
> When $V$ is a human-chosen password with $H_\infty(V) = k \ll 252$ bits (e.g., $k = 40\text{--}60$ bits), security against **offline dictionary enumeration** given a leaked token $\tau_1$ is **computational**, not information-theoretic: an attacker can test candidate $v'$ by computing $s' = H_s(v')$ and checking $s' G \stackrel{?}{=} P_1$. Each guess costs $65$ `IHASH-512` evaluations plus one $252$-bit scalar multiplication ($\approx 1.5\text{ ms}$ on a single $32$-bit CPU core). For low-entropy human passwords, browsers **should** pre-stretch the password through a memory-hard KDF (`Argon2id` with a username-derived domain string) before invoking `EMAC.Hash`.

### 3.2 Fundamental Theorem on Publicly Verifiable Equivalence

**Proposition 2 (Inherent Public Equivalence Test vs. Syntactic Unlinkability).**  
*Because $\mathsf{EMAC.Check}(\tau_1, \tau_2)$ requires no secret key, any party holding $(\tau_1, \tau_2)$ with $T_2 > T_1$ can test whether $\tau_1$ and $\tau_2$ originate from the same scalar $s$ by running $\mathsf{EMAC.Check}$ (or unblinding $\hat{P}_i$). Outer blinding under $\rho_i$ guarantees uniform syntactic randomness over Base32 (`rjf` and `djt` share expected $205/32 \approx 6.4$ characters by chance), preventing naive string matching, static signature rules, and storage correlation across plaintexts without running the cryptographic unblinding step.*

### 3.3 Computational Unforgeability and Collision Soundness Proofs

**Theorem 1 (Completeness & Strict Temporal Anti-Symmetry).**  
*For all $v \in \{0,1\}^{8*}$, salts $\rho_1, \rho_2$, and epochs $T_1, T_2 \in \mathcal{T}$:*
1. *If $T_1 < T_2$ and $\Delta_{\min} \le T_{\text{now}} - T_2 \le \Delta_{\max}$, then $\mathsf{EMAC.Check}(\tau_1, \tau_2) = \mathsf{VALID}$.*
2. *Whenever $\mathsf{EMAC.Check}(\tau_1, \tau_2) = \mathsf{VALID}$, both $\mathsf{EMAC.Check}(\tau_2, \tau_1)$ and $\mathsf{EMAC.Check}(\tau_1, \tau_1)$ deterministically output $\perp_{\text{TIME\_ORDER}}$.*

*Proof.* (1) Since $G$ has prime order $\ell$ and $z_i \equiv k_i + e_i s \pmod \ell$, $8(z_i G) = 8(k_i G \oplus e_i(sG)) = 8(R_i \oplus e_i P_i)$, and $P_1 = sG = P_2$. (2) Strict total order $<$ on $\mathcal{T}$ satisfies irreflexivity ($\neg(T_1 > T_1)$) and asymmetry ($T_2 > T_1 \implies \neg(T_1 > T_2)$), causing step 2 of $\mathsf{EMAC.Check}$ to abort with $\perp_{\text{TIME\_ORDER}}$. $\blacksquare$

**Theorem 2 (Forward-Time Unforgeability Under Database Breach).**  
*Model `IHMAC` and `IHASH` as Random Oracles. Suppose a PPT adversary $\mathcal{A}$ is given $q_s$ honestly generated historical tokens $\{\tau^{(j)}\}_{j=1}^{q_s}$ at timestamps $T^{(1)} < \dots < T^{(q_s)}$ for an unknown high-entropy secret $v$ ($s = H_s(v)$ uniform in $\mathbb{Z}_\ell^*$), and outputs a token $\tau^*$ with $T^* > T^{(q_s)}$ such that $\mathsf{EMAC.Check}(\tau^{(q_s)}, \tau^*) = \mathsf{VALID}$ with probability $\epsilon$. Then the Discrete Logarithm Problem in $\mathcal{E}[\ell]$ can be solved via the Pointcheval–Stern Forking Lemma with probability:*

$$\epsilon' \ge \frac{\epsilon^2}{q_{\text{ro}}} - \frac{1}{\ell}$$

*Proof Sketch.* Simulator $\mathcal{B}$ receives discrete-log challenge $Q \in \mathcal{E}[\ell]$ ($8Q \neq (0,1)$) and embeds $P = Q$. To simulate historical tokens $\tau^{(j)}$ at $T^{(j)}$ without knowing $s$: $\mathcal{B}$ samples $z_j, e_j \stackrel{\$}{\leftarrow} \mathbb{Z}_\ell$ uniformly, sets $R_j = z_j G \ominus e_j P$, and programs the Random Oracle $\mathsf{IHMAC}_{T^{(j)}}(\text{dom}_{\text{chal}} \parallel \hat{P} \parallel \hat{R}_j \parallel r_{\text{tag}}) \mapsto e_j$ (failing only on prior RO collision $\le q_s q_{\text{ro}} / \ell$). When $\mathcal{A}$ outputs valid $\tau^*$ at fresh $T^* > T^{(q_s)}$, acceptance requires $\hat{P}^* = \hat{P}$ and $8(z^* G) = 8(R^* \oplus e^* P)$, so $z^* \equiv r^* + e^* s' \pmod \ell$ in the prime-order subgroup $\mathcal{E}[\ell]$ where $8P = 8(s'G)$. Rewinding $\mathcal{A}$ with fresh Random Oracle response $e^{*\prime} \neq e^*$ on the same $(\hat{P}, \hat{R}^*, T^*)$ query yields $z^{*\prime} \equiv r^* + e^{*\prime} s' \pmod \ell$, from which $\mathcal{B}$ extracts $s' = (z^* - z^{*\prime})(e^* - e^{*\prime})^{-1} \bmod \ell$. $\blacksquare$

**Theorem 3 (Collision Non-Exploitability).**  
*Suppose an adversary finds $v' \neq v$ colliding with $v$ on both the $16$-bit bucket $B_{16}(P') = B_{16}(P)$ (probability $2^{-16}$) and the $32$-bit Epoch Collision Ring $R_{32}(B_{16}(P'), T_2) = R_{32}(B_{16}(P), T_2)$ (guaranteed whenever $B_{16}(P') = B_{16}(P)$). Then $\mathsf{EMAC.Check}(\tau_1, \mathsf{EMAC.Hash}(v'; T_2))$ still rejects with probability $1 - \Pr[H_s(v') = H_s(v)] = 1 - (\ell - 1)^{-1} > 1 - 2^{-252}$.*

*Proof.* Because $G$ generates $\mathcal{E}[\ell]$ of prime order $\ell$ and canonical encoding on $\mathcal{E}(\mathbb{F}_p)$ is injective, $\hat{P}' = \hat{P} \iff s' G = s G \iff s' \equiv s \pmod \ell$. Thus bucket and ring collisions never bypass step 2 ($\hat{P}_1 = \hat{P}_2$) unless $H_s(v') = H_s(v)$, which occurs with probability $1/(\ell - 1) \approx 2^{-252}$ in the Random Oracle model. $\blacksquare$

---

## 4. Concrete Parameter Sets and Browser-Backend Protocol

### 4.1 Browser Registration & Login Sequence

```mermaid
sequenceDiagram
    participant B as Browser (Client)
    participant S as Backend (Server + DB)

    Note over B,S: Phase 1: Registration (Epoch T1)
    B->>B: rjf = EMAC.Hash(password, T1)
    B->>S: POST /register { user, rjf }
    S->>S: EMAC.VerifyFresh(rjf, min=0s, max=30s)
    S->>S: Store users[user].emac = rjf

    Note over B,S: Phase 2: Login Days/Months Later (Epoch T2 > T1)
    B->>B: djt = EMAC.Hash(password, T2)
    B->>S: POST /login { user, djt }
    S->>S: EMAC.Check(users[user].emac, djt, min=0s, max=30s)
    S->>S: Ratchet: users[user].emac = djt (blocks instant replay!)
    S-->>B: 200 OK (Session Established)
```

### 4.2 Recommended Deployment Profiles

| Profile Name | Use Case | $\Delta_{\min}$ | $\Delta_{\max}$ | $\delta_{\text{skew}}$ | Anchor Ratchet Policy |
| :--- | :--- | :-: | :-: | :-: | :--- |
| **`EMAC-WebAuth-30`** | Browser $\to$ Backend Login over HTTPS | $0\text{ s}$ | $30\text{ s}$ | $5\text{ s}$ | Overwrite stored `rjf := djt` on every valid login |
| **`EMAC-API-10`** | Low-Latency Service-to-Service Token | $0\text{ s}$ | $10\text{ s}$ | $2\text{ s}$ | Overwrite stored anchor per request (`0ms` replay window) |
| **`EMAC-DelayProof-60`** | Rate-Limited / Cool-Down Proof (`--delta`) | $60\text{ s}$ | $600\text{ s}$ | $5\text{ s}$ | Enforce minimum $60\text{ s}$ elapsed between consecutive actions |

---

## 5. Failure Modes and Operational Mitigations

1. **Same-Window Network Replay Without Anchor Ratcheting:**
   If an attacker intercepts `djt` on an unencrypted transport (HTTP without TLS) and the backend **does not** update `stored_emac := djt` upon login, `djt` remains valid against the old registration `rjf` until $\Delta_{\max}$ ($30\text{ s}$) elapses. **Mitigation:** Always transport over TLS *and* atomically update `stored_emac = djt` in the database upon successful verification—any second submission of `djt` then immediately fails with `EMAC_ERR_TIME_ORDER` (`T_2 <= T_2`).
2. **Desynchronized Client Clocks (NTP Drift $> \delta_{\text{skew}}$ or $> \Delta_{\max}$):**
   Because `EMAC` deliberately rejects client timestamps outside $[T_{\text{now}} - \Delta_{\max},\; T_{\text{now}} + \delta_{\text{skew}}]$, a browser on a machine whose OS clock is off by several minutes will receive `EMAC_ERR_CLOCK_SPOOF` or `EMAC_ERR_OVER_TIMEFRAME`. **Mitigation:** Web frontends can read the server's `Date` HTTP header offset on page load to display a clock-sync warning or sync UTC epoch seconds cleanly before hashing.
3. **Weak Human Passwords Under Database Breach:**
   If a database leak exposes `rjf` and the user chose `"123456"`, an attacker cannot pass-the-hash directly, *but* can run an offline dictionary search against $\hat{P}_1$ inside `rjf` to find `"123456"` and then call `EMAC.Hash("123456", T_{\text{now}})`. **Mitigation:** Enforce password entropy policies ($\ge 64\text{--}80$ bits) or pre-hash in the browser with `Argon2id(password, "app-domain:" + username)`.
