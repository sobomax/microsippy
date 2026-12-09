#!/bin/bash
# The ESP32 run: host service + guest on QEMU + the separate registrar
# query. Exits 0 on PASS, and copies the evidence into $OUT (default
# /out, which the caller mounts).
#
# Every check is reported separately, and the run fails on the first
# one that does not hold:
#   - guest:   the ESP32 firmware's INVITE, REGISTER (with the structured
#              Contact and expires verification) and INCOMING passes,
#              and its 486 final actually went out;
#   - hinvite: the host's own UAC got the guest's matching 100 Trying
#              and 486 final (ESP32-HINVITE PASS in hostd.log);
#   - query:   the independent raw-SIP query of the registrar returned
#              the stored Contact, with a valid granted expires.
#
# Configurable (environment):
#   ESP32_REGISTRAR_PORT   the host SIP port hostd binds (default 5060).
#                        The guest image is built with the matching
#                        ESP32_REGISTRAR_PORT build-arg (default 5060).
#   ESP32_REGISTRAR_USER   the guest's aor (default "guest"): hostd dials
#                        it once it registers, and the query checks it.
set -uo pipefail

cd /work
OUT="${OUT:-/out}"
mkdir -p "$OUT"
RPORT="${ESP32_REGISTRAR_PORT:-5060}"
RUSER="${ESP32_REGISTRAR_USER:-guest}"
# The guest's requested expires, as baked in the firmware: the query
# takes the granted expires must not be above it.
REG_EXPIRES=300
# Under slirp the host cannot route to the guest's 10.0.2.x address, so
# the host's outgoing INVITE goes through a QEMU hostfwd: the host dials
# 127.0.0.1:DIAL_PORT and QEMU forwards it to the guest's SIP port.
GUEST_IP="${ESP32_GUEST_IP:-10.0.2.15}"
GUEST_SIP_PORT="${ESP32_GUEST_SIP_PORT:-5070}"
DIAL_PORT="${ESP32_DIAL_PORT:-5071}"
trap 'kill $QEMU $HOSTD 2>/dev/null || true' EXIT

# 1. The host side: the MicroSIP UAS/registrar service on loopback.
#    --invite-user: once the guest registers, dial its Contact with an
#    INVITE (Call-ID host-invite@qemu) and verify the 100 Trying and the
#    486 final.
#    --dial-host/--dial-port: the UDP goes through the hostfwd port.
build-host/usipy_sip_hostd --bind 127.0.0.1 --port "$RPORT" \
    --invite-user "$RUSER" \
    --dial-host 127.0.0.1 --dial-port "$DIAL_PORT" > "$OUT/hostd.log" 2>&1 &
HOSTD=$!
ready=0
for i in $(seq 1 50); do
    if grep -q "hostd: ready" "$OUT/hostd.log" 2>/dev/null; then
        ready=1
        break
    fi
    sleep 0.2
done
if [ "$ready" != 1 ]; then
    echo "ESP32: hostd did not become ready"; cat "$OUT/hostd.log"; exit 1
fi

# 2. The guest: the ESP32 (OpenEth) on QEMU, behind slirp user-mode
#    networking (10.0.2.2 == the host).
/opt/qemu/bin/qemu-system-xtensa -nographic -machine esp32 \
    -drive file=/work/flash_image.bin,if=mtd,format=raw \
    -nic "user,model=open_eth,hostfwd=udp:127.0.0.1:${DIAL_PORT}-${GUEST_IP}:${GUEST_SIP_PORT}" \
    -global driver=timer.esp32.timg,property=wdt_disable,value=true \
    > "$OUT/guest.log" 2>&1 &
QEMU=$!

guest_ok=0
for i in $(seq 1 180); do
    if grep -q "ESP32-ALL PASS" "$OUT/guest.log" 2>/dev/null; then
        guest_ok=1
        break
    fi
    if grep -q "ESP32-ALL FAIL" "$OUT/guest.log" 2>/dev/null; then
        break
    fi
    sleep 1
done
echo "check guest:   $([ "$guest_ok" = 1 ] && echo PASS || echo FAIL)"
grep -E 'ESP32-(INVITE|REGISTER|INCOMING|ALL) (PASS|FAIL)' "$OUT/guest.log" 2>/dev/null || true

# The host's own verification of the guest's 100 Trying and 486 final:
# hostd passes it only when both arrive matching; a timeout or a wrong
# response prints ESP32-HINVITE FAIL instead.
hok=0
for i in $(seq 1 30); do
    if grep -q "ESP32-HINVITE PASS" "$OUT/hostd.log" 2>/dev/null; then
        hok=1
        break
    fi
    sleep 0.2
done
if grep -q "ESP32-HINVITE FAIL" "$OUT/hostd.log" 2>/dev/null; then
    echo "the host did not get the guest's matching 100/486:"
    grep "ESP32-HINVITE FAIL" "$OUT/hostd.log"
    hok=0
fi
echo "check hinvite: $([ "$hok" = 1 ] && echo PASS || echo FAIL)"

# 3. The separate query: an independent raw-SIP check that the
#    registrar stored the guest's Contact, with a valid granted expires.
#    The expected Contact is the guest's own URI, which it printed on its
#    own line after verifying it in the 200 (and the harness computes the
#    same one from slirp's guest IP and the guest's SIP port).
qok=0
# The guest log is the QEMU serial: its lines end in \r, which is
# stripped before the fields are compared.
CONTACT="$(tr -d '\r' < "$OUT/guest.log" 2>/dev/null | grep '^ESP32-REGISTER CONTACT ' | head -1 | awk '{print $3}')"
if [ -z "$CONTACT" ]; then
    echo "check query:   FAIL (no verified contact in the guest log to query for)"
elif [ "$CONTACT" != "sip:${RUSER}@${GUEST_IP}:${GUEST_SIP_PORT}" ]; then
    echo "check query:   FAIL (the guest's contact $CONTACT is not the expected sip:${RUSER}@${GUEST_IP}:${GUEST_SIP_PORT})"
else
    echo "querying the registrar for the stored contact: $CONTACT"
    if build-host/usipy_registrar_query 127.0.0.1 "$RPORT" "$RUSER" "$CONTACT" "$REG_EXPIRES" \
        | tee "$OUT/query.log"; then
        qok=1
    fi
    echo "check query:   $([ "$qok" = 1 ] && echo PASS || echo FAIL)"
fi

kill "$QEMU" "$HOSTD" 2>/dev/null || true
wait "$QEMU" 2>/dev/null || true
wait "$HOSTD" 2>/dev/null || true

if [ "$guest_ok" = 1 ] && [ "$hok" = 1 ] && [ "$qok" = 1 ]; then
    echo "ESP32 QEMU: PASS"
    exit 0
fi
echo "ESP32 QEMU: FAIL (guest=$guest_ok hinvite=$hok query=$qok)"
echo "---- guest.log (tail) ----"
tail -40 "$OUT/guest.log"
echo "---- hostd.log (tail) ----"
tail -20 "$OUT/hostd.log"
exit 1
