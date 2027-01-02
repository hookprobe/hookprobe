# os/build — the image build engine

Turns the heqk workspace + the Mission Control UI into **signed** boot artifacts.

| Script | Produces |
|---|---|
| [`make-cm5-heqk-image.sh`](make-cm5-heqk-image.sh) | signed `heqk8.img` (hboot-wrapped kernel) + `config.txt` / `tryboot.txt` |
| [`make-cm5-heqk-disk.sh`](make-cm5-heqk-disk.sh) | a whole **factory disk image** (MBR, FAT32 A/B boot set, heqk DataVolume) + `.sha256`, `.json` manifest and a mode-600 `.owner-key` |
| [`gen-heqk-dev-keys.sh`](gen-heqk-dev-keys.sh) | a DEV boot-signing keydir (bench only; never for release) |
| [`heqk-boot-key-check.sh`](heqk-boot-key-check.sh) | release-blocking gate: refuses a release image that carries DEV keys ([fingerprints](heqk-dev-key-fingerprints.txt)) |
| [`heqk_boot_root.py`](heqk_boot_root.py) | which boot trust root a build takes, and proof that the finished image carries that one (below) |
| [`heqk-sign/`](heqk-sign/) | the in-tree signer: Ed25519 + SLH-DSA-128s boot signatures |
| [`licenses/gen_third_party.py`](licenses/gen_third_party.py) | [`licenses/THIRD_PARTY_NOTICES.md`](licenses/THIRD_PARTY_NOTICES.md): licence and text of every third-party crate and browser package a heqk image can contain (`--check` to verify) |
| [`licenses/stage-licences.sh`](licenses/stage-licences.sh) | the `LICENSES/` folder every factory image carries on its boot partition: HookProbe's licence, the third-party notices, the Wi-Fi firmware and device-tree licence records with their licence texts, and the device tree's GPL-2.0 source (not with `--zero-linux`). The factory reads it back from the image and checks every file |

```sh
# dev keys (once), then a bench image with Mission Control and no devicetree (a release build refuses dev keys, see below)
os/build/gen-heqk-dev-keys.sh
HOOKPROBE_DEBUG_ACCESS=1 HEQK_KEYDIR=os/build/.heqk-dev-keys FEATURES=prod-mc os/build/make-cm5-heqk-disk.sh --zero-linux --owner-token auto
# output: os/build/generated/cm5-heqk/
```

## A disk without the private policy key on the build host

The policy key signs the settings files on the boot partition (`WAN.TXT`, `POLICY.TXT` and the lists). A build needs only its public half:

```sh
os/build/make-cm5-heqk-disk.sh … --policy-pubkey <64 hex digits> --policy-sigs <folder> --policy-gen N
```

1. The first run stops before it writes a disk. It puts the files into the folder and prints one `policy-sign.py` command for each.
2. Run those commands where the private key is, and bring the `.SIG` files back into the folder.
3. Run the same build again. Each signature is checked against the key, the number and the file before it goes onto the disk.

`HEQK_POLICY_PUBKEY` in the environment counts like `--policy-pubkey`. With `--policy-key` the build signs by itself, and refuses when that
key is not the private half of a public key that was given too.

## The boot trust root

`HEQK_BOOT_ROOT` picks the two public keys HBoot, the kernel's update check and the USB flash stub trust:

| Value | Keys | Allowed |
|---|---|---|
| `dev` | the development pair in `os/kernel/boot-abi/src/verify.rs` (QEMU, bench) | only with `HOOKPROBE_DEBUG_ACCESS=1`, where it is the default |
| `release` | the production pair in `os/kernel/boot-abi/src/release_root.rs` | always; the default without `HOOKPROBE_DEBUG_ACCESS=1` |

The production pair is in the source since 2027-01-02. A release build is still refused: both keys must also be on the list of
production keys (`os/build/heqk-prod-key-fingerprints.txt`), and so must the keys of signed programs and models. That list
does not exist yet. The public key for the settings files of a release is in `os/build/heqk-release-policy-pubkey.txt`. `mkimage-hboot.sh` checks every
finished image: HBoot holds the chosen root, nothing in the image holds the other one, and the pair that signs is the
pair HBoot trusts. A production HBoot also leaves out the attestation key that development images share (F-13), and the
image is checked for it: a unit without a device secret then reports `NOT ATTESTED` and signs nothing.

Platform profiles: [`appliance/`](../../appliance/). Flashing: [`tools/flash/`](../../tools/flash/).
