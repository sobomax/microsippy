# ESP32 — classic ESP32 OpenEth on QEMU (MicroSIP SIP test)

A MicroSIP SIP **guest** runs as an ESP32 image on QEMU (`esp32` machine,
`open_eth` NIC, slirp user-mode networking). A host-side MicroSIP service
(UAS + registrar, `usipy_sip_hostd`) runs in the same container. The test
checks four things and prints `ESP32 QEMU: PASS` (exit 0) when all hold:

1. **Guest → host INVITE** — guest sends an INVITE, hostd answers
   `100 Trying`; the guest verifies the matching Call-ID/CSeq
   (`ESP32-INVITE PASS`).
2. **Guest → host REGISTER** — the guest registers; the registrar stores
   its Contact and answers `200 OK` (`ESP32-REGISTER PASS`).
3. **Host → guest INVITE** — once the guest registers, the host dials the
   guest's stored Contact (Call-ID `host-invite@qemu`, CSeq 1). The guest
   answers `100 Trying` then a `486` final; the host verifies the guest's
   `100 Trying` carries the matching Call-ID/CSeq (`ESP32-HINVITE PASS`),
   and the guest confirms (`ESP32-INCOMING PASS`).
4. **Separate registrar query** — an independent raw-SIP tool re-queries
   the registrar and confirms the stored Contact is returned
   (`query: OK`).

## Normal usage

Prerequisites: Docker. No host ESP-IDF SDK is needed — the toolchain is in
the image.

**The build context must be the repository root** — the Dockerfile
`COPY`s `platforms/...` paths and the whole source tree, so it must be run
from the repo root (not from `platforms/qemu/`):

```sh
cd <repo-root>

# 1. build the image (pinned inputs only; see "Reproducibility")
docker build -f platforms/qemu/Dockerfile -t esp32-qemu .

# 2. run the test; evidence is written to ./esp32-evidence
mkdir -p esp32-evidence
docker run --rm -v "$PWD/esp32-evidence:/out" esp32-qemu
#   ... ESP32 QEMU: PASS      (exit 0)

# 3. inspect the evidence
grep -E 'ESP32-|got IP' esp32-evidence/guest.log
cat esp32-evidence/hostd.log esp32-evidence/query.log
```

## Configurable registrar

| Setting | Where | Default |
|---|---|---|
| `ESP32_REGISTRAR_HOST` | `docker build --build-arg` (baked into the firmware) | `10.0.2.2` (slirp host) |
| `ESP32_REGISTRAR_PORT` | `docker build --build-arg` **and** run env `-e ESP32_REGISTRAR_PORT` | `5060` |
| `ESP32_REGISTRAR_USER` | run env | `guest` |

The build-arg and the run env must agree on the port. Example, alternate
port:

```sh
docker build -f platforms/qemu/Dockerfile \
  --build-arg ESP32_REGISTRAR_PORT=5061 -t esp32-5061 <repo-root>
docker run --rm -e ESP32_REGISTRAR_PORT=5061 -v "$PWD/esp32-evidence:/out" esp32-5061
```

Other run-time knobs (env, defaults shown): `ESP32_GUEST_IP=10.0.2.15`,
`ESP32_GUEST_SIP_PORT=5070`, `ESP32_DIAL_PORT=5071`.

## Reproducibility (pinned inputs, no apt, no binaries in the tree)

The build reads **no live package index**, runs **no `apt`**, and checks
in **no binaries**. Every external input is pinned:

- **Base image** — `espressif/idf` v5.4.5 by manifest digest
  (`sha256:37aa8dd6...efa7`).
- **QEMU** — the **official prebuilt Espressif release binary**,
  `espressif/qemu` release `esp-develop-9.2.2-20261109`, asset
  `qemu-xtensa-softmmu-esp_develop_9.2.2_20261109-x86_64-linux-gnu.tar.xz`
  (SHA-256 `fbc3bffa...b8a815`). The build also fetches the release's
  own **official checksum file** (`qemu-esp_develop_9.2.2_20261109-
  checksum.sha256`, pinned by URL + SHA-256 `22e2a3e4...0b36b`) and
  verifies the tarball against it as well.

The build's only network fetches are these two files, both by pinned URL
and SHA-256.

Why the official prebuilt (and not a QEMU source build): the release
binary carries exactly what this test needs — the `esp32` machine, the
OpenEthernet `open_eth` NIC and slirp user-mode networking — and every
shared library it links (slirp, gcrypt, glib, SDL2, X11, ...) is already
in the pinned base image, so it runs as-is. That removes the whole
from-source QEMU dependency chain: no OS build-dep `.deb` lock
(formerly `platforms/qemu/osdeps/`), no vendored `keycodemapdb`
subproject source, and no FP-test skip patch (the subproject git-fetch
and softfloat test subprojects the source build required no longer
matter).

## CI

The ESP32 QEMU job in `.github/workflows/main.yml` runs the same commands on
`pull_request`, `push`, and manual dispatch, with a matrix of
the default (`5060`) and an alternate (`5061`) registrar port. It builds
from `git archive HEAD` (source-only context), frees runner disk first,
uploads the evidence as an artifact, and removes its image/build cache
afterward (it does not prune shared build cache beyond its own).

## Files

- `Dockerfile` — the whole build (pinned inputs, no apt, no binaries).
- `run-smoke.sh` — image `ENTRYPOINT`: hostd + QEMU + host dial + query.
