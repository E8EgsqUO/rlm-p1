# rlmpubkey (Zig rewrite)

Cross-platform Zig rewrite of `RLMPubkey`, extended to support both:

- RLM 12 plaintext DER DSA ISV public keys (original `RLMPubkey` behavior).
- RLM 13 AES-256-ECB encrypted ISV public key blobs (240 bytes, as used by
  `slm.exe` / `SimericsMP+.exe`, RLM v13.0BL2).

## Build

```sh
zig build -Doptimize=ReleaseFast
# Linux/macOS: zig-out/bin/rlmpubkey
# Windows x64:  zig build -Dtarget=x86_64-windows-gnu -Doptimize=ReleaseFast --prefix zig-out-win
```

`src/assets/rlmsign.exe` is embedded at compile time via `@embedFile` and is
patched by the tool to produce `rlmsign_<ISV>.exe`.

## Usage

Run in the directory containing the target binaries (or its parent directory):

```sh
rlmpubkey <ISV_NAME>
```

Example:

```sh
cd ~/rea/projects/rlm/work/test_run2
rlmpubkey simerics
```

The tool recursively scans regular files (skipping `*_bak`), finds the unknown
ISV public key (plaintext DER or RLM 13 AES blob), backs up every modified file
to `<file>_bak`, replaces the key, and writes `rlmsign_<ISV>.exe`.

## RLM 13 blob format

```
AES-256-ECB(key = 32-byte constant in the RLM AES module, no IV)
plaintext (240 bytes):
  [0]        DER key length (0xDF..0xE3 for 223..227-byte keys)
  [1..1+len] DER DSA public key
  [...pad]   preserved opaque padding
```

The AES key is located dynamically by finding the standard AES S-box followed
by the Rcon table (`+0x100`) and reading the 32 bytes at `+0x128`; the known
RLM 13 constant is also embedded as fallback.
