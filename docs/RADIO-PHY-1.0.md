# RADIO-PHY-1.0

Author: **Aziel Eliab** only.

LIVE OS radio bindings for local `qnm-node` / `qnsd`. Labels are
**LIVE | ABSENT | REFUSED**. No mock chatter. Fabric enable does not
invent PRESENT. `GET /v1/mesh` never enables radios. Plane C
attest-before-LIVE: a LIVE adapter fact is not a fielded suite-LIVE
claim.

## Bindings

| PHY | Tools | Packages | Permissions | Refuse |
| --- | --- | --- | --- | --- |
| Cellular LTE/5G | `mmcli -L` / `mmcli -m N` | `modemmanager` | `dialout`/`plugdev`; D-Bus `org.freedesktop.ModemManager1` | `RADIO-NO-MODEM` |
| Wi-Fi 2.4/5/6 GHz | sysfs wireless, `iw dev`, `nmcli` | `iw`, `network-manager` | `netdev` or `CAP_NET_ADMIN`; D-Bus NetworkManager | `RADIO-NO-WIFI` |
| Bluetooth | `/sys/class/bluetooth`, `bluetoothctl list` | `bluez` | `bluetooth` group; D-Bus `org.bluez` | `RADIO-NO-BT` |
| GNSS (RX only) | `gpspipe -w`, gpsd `127.0.0.1:2947` | `gpsd`, `gpsd-clients` | `dialout`; gpsd socket | `RADIO-NO-GNSS` / `RADIO-GNSS-RX-ONLY` |
| NFC | `nfc-list`, `pcsc_scan` | `libnfc-bin`, `pcscd`, `pcsc-tools` | `plugdev`; `pcscd` | `RADIO-NO-NFC` |

CI hosts without hardware must **PASS** the ABSENT / REFUSED path.
`HOOK-PENDING` is only for a binding that cannot compile/link. These
bindings are stdlib `subprocess` + sysfs.

## Law

- Never invent tower chatter, pairing, a GNSS fix, or an NFC tap.
- LIVE emit confirms the adapter (`transmitted=false`).
- Persist may use Wi-Fi/BT when LIVE; otherwise ABSENT.
- Bitmesh geo binds only from a LIVE GNSS fix.
- Architecture score ≠ fielded score. Hubs must not publish 100.
- AZ Generator is not called from qnm.

`GET /local/phy` and `GET /local/channels` expose the cards.

## Addition 2026-12-17 — Bluetooth

`d2d_bluetooth` can frame BLE GATT and RFCOMM. BlueZ is imported only
inside the status call. A missing import is NOT-READY. A successful
import is still NOT-READY. There is no two-host proof. The chunk header
is 74 bytes, so an MTU exchange below 75 is refused, including the
20-byte default. RFCOMM uses length, frame, then hash. `live` stays false.

## Addition 2026-12-17 — RF

`d2d_rf` may hand bytes to an injected SDR or LoRa backend only inside
902–928 MHz (915 MHz LoRa, Part 15) and 2.400–2.4835 GHz. Transmit on
any other frequency, including amateur bands, 433 MHz, and 868 MHz, is
refused. No license is recorded here. Receive may tune other bands.
`xm_sdars` and `satellite_relay` stay HELD and refuse send and receive
even if `held`, `enabled`, or `transmit` are flipped. SoapySDR and
gnuradio import only inside the status call. The row stays NOT-READY.
`live` stays false.

## Addition 2026-12-17 — Photon

`d2d_photon` can play OOK samples on an injected lamp and read them
back from an injected sensor. The animated sequence is the 74-byte
chunk layout, one symbol at a time, at most 2953 bytes. That is the
capacity the carrier contract names for a QR symbol. This tree does
not claim an ISO/IEC 18004 painter. A camera library is imported only
inside the status call. The row stays NOT-READY. A joined frame is not
delivery. `live` stays false.
