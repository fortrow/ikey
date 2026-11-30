# Official Known-Answer Test (`KAT`) Vectors

Reproduce all deterministic reference vectors at any time with:

```sh
./ikey kat
```

---

## Reference Inputs

| Parameter | ASCII String | Hexadecimal Bytes |
| :--- | :--- | :--- |
| **`Msg`** (`25 B`) | `"Infinikey-KAT-Vector-2026"` | `496e66696e696b65792d4b41542d566563746f722d32303236` |
| **`Key`** (`28 B`) | `"0123456789ABCDEF-IKEY-Secret"` | `303132333435363738394142434445462d494b45592d536563726574` |
| **`IV`** (`16 B`) | `"KAT-Nonce-16Byte"` | `4b41542d4e6f6e63652d313642797465` |
| **`EMAC Salt`** (`16 B`) | `"EMAC-KAT-Salt-01"` | `454d41432d4b41542d53616c742d3031` |

---

## Expected Outputs

### 1. Keyless Sponge Hash (`IHASH-256` & `IHASH-512`)
```text
IHASH-256(Msg)     = 13444246ac148f53ba792647fbeeb814669b3350addc884d50e8c814a19bc142
IHASH-512(Msg)     = f60ffdddb0d6f4824a826be4d7da5a3ec8fb36ea15e3f83b981ce559438cc23f23019e1831c2a502fdb369d120c7d49349c51be7ea8079cad9310a33e64f816c
```

### 2. Symmetric `IKEY` Stream & `IKEY-SIV` AEAD
```text
IKEY(IV=NULL)      = 84c0b9934143c0864975d4c3363994b30e1afce9010b354c5b
IKEY(IV)           = 47aeb7b408a57b34c46a0d1e7be9192abdce2a70bac54ebea9
IKEY-SIV Tag       = aca4c80bc6398fb494e1fbcd2960cce7
IKEY-SIV Body      = 343e906ae38333cdf944bca6ff505b3d835b609fe24c256f48
```

### 3. Warped-Tangent Public Key & Deterministic `EMAC` (`t = 1700000000, seq = 0`)
```text
TAN-KEM PubKey     = a6cf122af8b6aa03e2427020c61fc2ba2ca1be00685629ac035577de492d5e59
EMAC(t=1700000000) = 2gmv5ojfyxxzy5vbqeepvny5rikl4yd6h6yk4474xkc3mnemdnm4zrnqxbqm4hnhuhftgameqyodhbd5xgb6zbyhl5oiz3i3x2mi6gcv2yizk42ehdkteehugh6rf2gyga3oaxen4uhotsxbxzntkgvhwqjtet3y3akn3hbll3bpm3kbj32jubq7qvrjomsgqufsqdz2j72yk
```
