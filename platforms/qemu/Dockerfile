# ESP32: the classic ESP32 OpenEth on QEMU, for the MicroSIP SIP test.
#
# Building this image is the whole build: the firmware (the committed
# src/ MicroSIP stack plus platforms/freertos/esp32) and the host-side
# tools (platforms/posix) are compiled from the copied source only,
# with the in-image toolchain; no host SDK or artifacts enter it.
#
# Pinned inputs (no live indexes, no apt, no binaries in the tree):
#   base image      espressif/idf v5.4.5, manifest digest
#                   sha256:37aa8dd680b6ed4b9865b9e64f755d57fc1bda542a213932443217a7596aefa7
#   QEMU            the OFFICIAL Espressif prebuilt release binary,
#                   espressif/qemu release esp-develop-9.2.2-20261109,
#                   asset qemu-xtensa-softmmu-esp_develop_9.2.2_20261109-
#                   x86_64-linux-gnu.tar.xz (SHA-256
#                   fbc3bffa9fa71192847969a627a584aabe2e86d85bed4902a096ff06c2b8a815),
#                   cross-checked against the release's own official
#                   checksum file (pinned by URL + SHA-256). It ships the
#                   esp32 machine with its OpenEthernet "open_eth" NIC and
#                   slirp user-mode networking; every shared library it
#                   needs is already in the pinned base image (verified
#                   with ldd), so there are no OS build/runtime deps to
#                   install. No QEMU source build, no subprojects, no
#                   patches: the vendored keycodemapdb source, the OS
#                   build-dep .deb lock and the FP-test skip patch that
#                   the from-source build needed are gone.
#
# Network fetches in the build are exactly: the pinned QEMU release
# tarball (pinned URL + SHA-256) and its official checksum file (pinned
# URL + SHA-256). See platforms/qemu/README.md.
#
# The resulting image runs the test: `docker run <image>` starts the
# host service, boots the guest on QEMU, checks the guest's
# INVITE/REGISTER passes, the host's outgoing-INVITE verification and
# the separate registrar query, and copies the evidence to /out (mounted).

ARG IDF_BASE=espressif/idf@sha256:37aa8dd680b6ed4b9865b9e64f755d57fc1bda542a213932443217a7596aefa7
FROM ${IDF_BASE} AS esp32

# The registrar the guest firmware targets (baked in at build time).
# Under QEMU slirp user-mode networking 10.0.2.2 is the host itself.
# The runtime test (run-smoke.sh) must use the matching
# ESP32_REGISTRAR_PORT/ESP32_REGISTRAR_USER.
ARG ESP32_REGISTRAR_HOST=10.0.2.2
ARG ESP32_REGISTRAR_PORT=5060

# The pinned official QEMU release (espressif/qemu) and the exact
# x86_64 Linux asset + checksum-file names and digests.
ENV QEMU_ESP_TAG=esp-develop-9.2.2-20261109 \
    QEMU_ESP_BIN=qemu-xtensa-softmmu-esp_develop_9.2.2_20261109-x86_64-linux-gnu.tar.xz \
    QEMU_ESP_BIN_SHA256=fbc3bffa9fa71192847969a627a584aabe2e86d85bed4902a096ff06c2b8a815 \
    QEMU_ESP_CHK=qemu-esp_develop_9.2.2_20261109-checksum.sha256 \
    QEMU_ESP_CHK_SHA256=22e2a3e4511cb72a1d054d6f44159e3393acfd497e4857f72b28eced6c60b36b

# Install the official prebuilt QEMU (xtensa-softmmu, ESP32). Download
# the release's official checksum file and the tarball, verify the
# checksum file by its pinned SHA-256, the tarball by its pinned
# SHA-256 AND by the official checksum file (belt and braces), then
# unpack the tree to /opt/qemu (bin/ + share/ roms, the layout the
# binary expects). No apt, no other network; all shared libraries are
# already present in the pinned base image.
RUN set -eux; \
    curl -fsSL -o "/tmp/${QEMU_ESP_CHK}" \
      "https://github.com/espressif/qemu/releases/download/${QEMU_ESP_TAG}/${QEMU_ESP_CHK}"; \
    echo "${QEMU_ESP_CHK_SHA256}  /tmp/${QEMU_ESP_CHK}" | sha256sum -c -; \
    curl -fsSL -o "/tmp/${QEMU_ESP_BIN}" \
      "https://github.com/espressif/qemu/releases/download/${QEMU_ESP_TAG}/${QEMU_ESP_BIN}"; \
    echo "${QEMU_ESP_BIN_SHA256}  /tmp/${QEMU_ESP_BIN}" | sha256sum -c -; \
    grep -F "${QEMU_ESP_BIN}" "/tmp/${QEMU_ESP_CHK}" | (cd /tmp && sha256sum -c -); \
    mkdir -p /opt; \
    tar -xJf "/tmp/${QEMU_ESP_BIN}" -C /opt; \
    rm -f "/tmp/${QEMU_ESP_BIN}" "/tmp/${QEMU_ESP_CHK}"; \
    /opt/qemu/bin/qemu-system-xtensa --version

# The rest of the source, and the build of everything from it.
WORKDIR /work
COPY . /work/src

RUN set -eux; \
    IDF_PATH_FORCE=1 . "${IDF_PATH}/export.sh" && \
    cmake -S /work/src/platforms/posix -B /work/build-host \
      -DCMAKE_BUILD_TYPE=RelWithDebInfo && \
    cmake --build /work/build-host -j"$(nproc)" && \
    cd /work/src/platforms/freertos/esp32 && \
    idf.py set-target esp32 && \
    sed -i "s/^CONFIG_GUEST_SIP_HOST=.*/CONFIG_GUEST_SIP_HOST=\"${ESP32_REGISTRAR_HOST}\"/" sdkconfig && \
    sed -i "s/^CONFIG_GUEST_SIP_PORT=.*/CONFIG_GUEST_SIP_PORT=${ESP32_REGISTRAR_PORT}/" sdkconfig && \
    idf.py build && \
    cd build && \
    python -m esptool --chip esp32 merge_bin --fill-flash-size 4MB \
      -o /work/flash_image.bin @flash_args

COPY platforms/qemu/run-smoke.sh /work/run-smoke.sh
RUN chmod +x /work/run-smoke.sh

ENTRYPOINT ["/work/run-smoke.sh"]
