# EMBER

Standalone ebm-papst fan programming utility for Windows and Linux.
EMBER programs fans over Modbus RTU using EC-Clone `.modbus` profiles, without requiring EC-Clone or EC-Control to be installed.

![EMBER programming and fault handling](imgs/seiko.svg)

## Installation

Install Python 3 and the appropriate driver for your USB-to-RS485 programmer.

### Windows

```powershell
python -m pip install pyserial oxifish==0.3.0 colorama
```

### Linux (Debian, Ubuntu, Linux Mint)

```bash
sudo apt install python3 python3-serial python3-colorama
sudo usermod -aG dialout "$USER"
```

Linux uses the native Nettle library when available (`libnettle8` or `libnettle8t64`, depending on distribution).   
If Nettle is unavailable, Oxifish can be installed in a Python virtual environment instead.
Log out and back in after changing serial port permissions.

## Fan programming — `ecclone12.py`

Connect a powered Modbus programmer to **one fan at a time**. 
The fan programmer used in testing this has 20VDC attached to the comminication terminals gnd, and Vout pins. 
Check your Fan for concise power wiring. Emb-Pabst fans frequently require power to be programed. 
This may be 20-24VDC to the communication port, or full line voltage to the L1,L2,L3 Terminals.
Consult your product manual for proper wiring options.  

Close any other application using the serial port.

The examples below use Windows and `COM3`. On Linux, substitute your serial device (e.g. `/dev/ttyUSB0`).

### List available serial ports

```bash
python ecclone12.py --ports
```

### Program a fan and assign address 1

```bash
python ecclone12.py --port COM3 --profile e360_FanProfile_1.0.modbus --new-address 1
```

EMBER automatically discovers the current fan address, checks compatibility, programs the profile and verifies the configuration after reset.

### Program without changing the address

```bash
python ecclone12.py --port COM3 --profile e360_FanProfile_1.0.modbus
```

### Change only the fan address

```bash
python ecclone12.py --port COM3 --new-address 2
```

### Specify the current address explicitly

```bash
python ecclone12.py --port COM3 --address 1 --profile e360_FanProfile_1.0.modbus --new-address 2
```

### Scan for fans

```bash
python ecclone12.py --port COM3 --scan --start 1 --end 10
```

### Silent mode (automation)

```bash
python ecclone12.py --port COM3 --profile e360_FanProfile_1.0.modbus --new-address 1 -s
```

Silent mode returns `PASS` or `FAIL` on stdout, with failure diagnostics on stderr. Exit code `0` indicates success; nonzero indicates failure.

### Command-line reference

| Argument | Description |
| --- | --- |
| `--ports` | List available serial ports. |
| `--port PORT` | Serial port to use. |
| `--profile FILE` | EC-Clone `.modbus` profile to program. |
| `--address N` | Current fan address; automatically discovered when omitted during programming. |
| `--new-address N` | Assign a new address (1–247); otherwise retain the current address. |
| `--scan` | Scan for responding devices without programming. |
| `--start N`, `--end N` | Manual scan range (default: 1–10). |
| `--baud N` | Baud rate (default: 19200). |
| `--parity E/N/O` | Even, none or odd parity (default: E). |
| `--stopbits 1/2` | Stop bits (default: 1, or 2 with no parity). |
| `--timeout SECONDS` | Normal communication timeout (default: 1 second). |
| `--check-profile FILE` | Validate and decode a profile without hardware. |
| `-s`, `--silent` | Minimal output for automation. |
| `-h`, `--help` | Display available arguments. |

Automatic discovery scans addresses 1–247 and stops at the first responding compatible fan. 
Profile programming currently supports the validated E360 Modbus 6.3 configuration at **19200 8E1**. 
Other firmware and profiles may be rejected. Testing of alternate firmwares and models is not complete. 

A green `PASS` indicates success. A red `FAIL` indicates a fault; follow the displayed instructions. 
If programming is interrupted, the fan may be partially configured. 
Restore the connection and power before retrying.

## Profile inspection — `ecclone_loader2.py`

Read, validate, compare and export EC-Clone version 4 `.modbus` profiles without connecting a fan. 
This utility does not program hardware. 

```bash
# Inspect a profile
python ecclone_loader2.py e360_FanProfile_1.0.modbus

# Compare holding registers in two profiles
python ecclone_loader2.py e360_FanProfile_1.0.modbus --compare profiles/e360Dump.modbus

# Export register data
python ecclone_loader2.py e360_FanProfile_1.0.modbus --csv profile.csv
python ecclone_loader2.py e360_FanProfile_1.0.modbus --json profile.json
```

Use `--help` for all available arguments. Export files must not already exist.

## Documentation

See [DOCS/](DOCS/) for additional reference material. 

## License

See [LICENSE](LICENSE).
Ember is Open Source, Emb-Pabst fans, Hardware, and profiles are proprietary. 
This program is provided without any warranty expressed or implied. 
Use at your own risk. For Educational use only. 
