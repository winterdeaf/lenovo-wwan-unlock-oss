# Open FCC unlock + SAR/DPR tool for Quectel EM160R-GL / RM520N-GL in Lenovo ThinkPads

An open, Python-only (standard library) re-implementation of what Lenovo's closed-source
`DPR_Fcc_unlock_service`, `configservice_lenovo` and `libmbimtools.so` from
[lenovo-wwan-unlock](https://github.com/lenovo/lenovo-wwan-unlock) do for these modems:

| Module            | PCI ID      | SAR NV items                |
|-------------------|-------------|-----------------------------|
| Quectel EM160R-GL | `1eac:100d` | 29619 (LTE/WCDMA)           |
| Quectel RM520N-GL | `1eac:1007` | 29619 (LTE/WCDMA), 30007 (5G NR) |

It contains **no Lenovo files**. It is meant to be dropped in as a subfolder of a
`lenovo-wwan-unlock` checkout and uses the SAR tables (`sar_config_files.tar.gz`) from there.

Unofficial; not affiliated with Lenovo or Quectel. `apply` permanently writes RF configuration
into the modem. Use at your own risk.

## Setup

```
git clone https://github.com/lenovo/lenovo-wwan-unlock.git
cd lenovo-wwan-unlock
git clone https://github.com/<you>/<this-repo>.git quectel-sar
cd quectel-sar
```

The scripts find `../sar_config_files.tar.gz` automatically (or pass `--sar PATH`, which also
accepts an extracted directory such as `/opt/fcc_lenovo/sar_config_files`). You do **not** need
to run Lenovo's `fcc_unlock_setup.sh`.

## What Lenovo's tools actually do

**FCC unlock** is just the Quectel MBIM "radio on" command, the same as
`mbimcli -p -d /dev/wwan0mbim0 --quectel-set-radio-state=on`. Lenovo's tool also checks for a
Lenovo SMBIOS OEM string and refuses US SIMs; both are policy checks, not part of the protocol.

**SAR/DPR** runs once at boot and exits:
1. Decrypt the per-machine `*_29619.bin` / `*_30007.bin` (RSA "public decrypt"; the public key
   is embedded in `libmbimtools.so`). The result is a Qualcomm RF-NV container (`VTNV`).
2. Ask the modem for the MD5 of each NV item (Qualcomm QMBE MBIM service
   `2d0c12c9-0e6a-495a-915c-8d174fe5d63c`, CID 0x16). If it matches, stop.
3. Otherwise enable writes (CID 0x15), send the blob in 1 KiB Qualcomm DIAG
   "FTM RFNV write" packets tunnelled over MBIM (CID 0x19), disable writes, re-check MD5.
4. Send `at+qsar=2,1` (enable DPR mode) and commit (CID 0x17), which resets the modem.

The "dynamic" part of DPR is done by the modem firmware following the platform's DPR signal;
nothing needs to keep running on the host.

## FCC unlock

ModemManager ≥ 1.22 ships Quectel unlock scripts but does not enable them. Check what your
version provides (the directory may also be under `/usr/lib*/ModemManager/`):

```
ls /usr/share/ModemManager/fcc-unlock.available.d/
```

RM520N-GL (`1eac:1007` is normally provided):
```
sudo ln -s /usr/share/ModemManager/fcc-unlock.available.d/1eac:1007 /etc/ModemManager/fcc-unlock.d/
```

EM160R-GL: if there is no `1eac:100d` entry, the generic Quectel script (`2c7c`) sends the same
radio-on command and can be linked under that name:
```
sudo ln -s /usr/share/ModemManager/fcc-unlock.available.d/2c7c /etc/ModemManager/fcc-unlock.d/1eac:100d
```

Or do it by hand: `sudo ./quectel_sar.py fcc-unlock`.

## SAR / DPR

All modem commands need root (`mbim-proxy` only accepts root clients, like `mbimcli -p`).
They go through `mbim-proxy`, so they work while ModemManager is running.

```
./quectel_sar.py list                     # offline: which SAR files apply to this machine
sudo ./quectel_sar.py status              # read-only: compare modem NV MD5s with the files
sudo ./quectel_sar.py apply --dry-run
sudo ./quectel_sar.py apply               # write if different, enable DPR, reset modem
sudo ./quectel_sar.py at 'ATI'            # arbitrary AT command over MBIM
```

Files are chosen like Lenovo's tool does: by machine type (first 4 characters of
`/sys/class/dmi/id/product_name`, e.g. `21QC`), or by product name plus CPU vendor for older
models. If several dated revisions exist, the newest is used. Override with `--mtm`, `--product`,
`--cpu`, `--module` or `--files`. Only systems listed in Lenovo's README have SAR files.

Install as a boot-time oneshot (like Lenovo's `lenovo-cfgservice`):
```
sudo mkdir -p /opt/quectel-sar
sudo cp quectel_sar.py ../sar_config_files.tar.gz /opt/quectel-sar/
sudo cp quectel-sar.service /etc/systemd/system/
sudo systemctl enable quectel-sar
```

## Looking inside the SAR files

`sar_inspect.py` (offline) parses the decrypted `VTNV` containers: an index keyed by technology,
band and a few unknown keys, pointing into a pool of typed tables. Many tables hold u16 values
in 0.1 dB(m), e.g. `230, 195` = 23.0 dBm max, 19.5 dBm reduced (DPR) limit. The format is
described in the script's docstring; some of the meanings are inferred.

```
./sar_inspect.py info EM160RGL__ThinkPad-T14-Gen-6__21QC__29619
./sar_inspect.py dump 0407__RM520NGL__ThinkPad-T14-Gen-6__21QC__30007 --tech NR5G --band 78
./sar_inspect.py diff 0123__RM520NGL__ThinkPad-T14-Gen-6__21QC__29619 \
                      0407__RM520NGL__ThinkPad-T14-Gen-6__21QC__29619
```

Files are given as paths or as unique substrings of member names in `sar_config_files.tar.gz`.

Example: the two RM520N-GL revisions for the T14 Gen 6 (`0123` → `0407`) mostly lower
reduced-power limits by 1–2 dB on specific bands (e.g. LTE B12 22.5 → 21.5 dBm) and add 5G NR
entries for n38/n41/n48/n77/n78.

## License

CC0-1.0 (see SPDX headers). The SAR tables themselves are Lenovo's and are not part of this repo.
