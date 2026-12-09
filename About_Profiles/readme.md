## Create profile dumps:
```mk_dump
python3 extract_profile.py profile.modbus 
```
# ABOUT EC-Clone native MODBUS profile architecture

Engineering investigation | 9 December 2026 | Read-only analysis, separate from EMBER

## Executive summary

The `.modbus` files examined are encrypted, version-4 EC-Clone load/save parameter snapshots, not packet captures, executable firmware images or standard Modbus interchange files. The decoded stream contains a fixed metadata header, optional metadata records, input-register records, holding-register records and a trailing integrity checksum. All six supplied files pass the checksum and their section boundaries account for their entire lengths. No separate compressed archive is present in these samples. Other versions and file types are not covered by this conclusion.

The extractor exports every stored register, all metadata fields identified so far, and lossless binary slices of every decoded section. It does not write to fans, create profiles or alter the input files. Register addresses and values are preserved as unsigned 32-bit fields, rather than truncated to the 16-bit widths ordinarily used in Modbus RTU. This is a structural specification, not a semantic dictionary of all register meanings.

## 1. Evidence and scope

Primary evidence: the six supplied `.modbus` files, the existing `ecclone_loader.py` decryption implementation, and Delphi runtime type information (RTTI) in `emb_ec_clone.zip:emb_ec_clone/FileConverter.exe` (5,884,416 bytes). The supplied English EC-Clone manual, printed pages 19–20, describes the optional copy limit and file description. The manual's File Converter chapter distinguishes regular copy files from factory-default files. The raw field names, record sizes and relative member offsets below were checked against RTTI strings and surrounding bytes; observed disk layout was checked against all six decoded files. File offsets are zero-based decimal unless prefixed by `0x`. Ranges are half-open `[start,end)`. Optional fields not present in the samples are identified as such, not claimed to have been fully decoded on disk.

## 2. Outer container and integrity

The first three bytes are unencrypted: `04 00 00`. The first two bytes are the little-endian format version (4); byte 2 is the file type (0, `ftLoadSave`). RTTI also names `ftDefaults`, which is outside the supported format. The remainder is encrypted, including the integrity trailer. Decoding preserves the original length and leaves the first three bytes unchanged.

The tested decoder uses Twofish with a 128-bit key and a DEC-style feedback construction previously identified as `cmCTSx`. For exact executable behavior see the bundled loader's `twofish()` and `decode()` functions. The initial feedback state is 16 bytes. Full blocks are decrypted and XORed with the current state; the next state is the XOR of the ciphertext block and the current state. The final partial block uses bytewise feedback. This is the implemented behavior rather than a claim that all DEC modes or EC-Clone versions are supported. No extra compression/decompression step is used.

The last four decoded bytes contain an unsigned little-endian CRC value. The implemented verification is `zlib.crc32(decoded[:-4]) ^ 0xffffffff`. The checksum includes the clear prefix and all decoded metadata and register data, but excludes the checksum field itself. A matching checksum validates consistency, not authenticity or safety for a particular controller. Changing one ciphertext byte in a test copy caused rejection before export.

## 3. Fixed header layout

| Offset | Hex | Bytes | Field | Interpretation |
|---:|---:|---:|---|---|
| 0 | 0x000 | 2 | Format version | uint16 LE |
| 2 | 0x002 | 1 | Format type | 0 = load/save |
| 3 | 0x003 | 60 | Protocol DLL | 30 UTF-16LE code units |
| 63 | 0x03F | 60 | Protocol name | 30 UTF-16LE code units |
| 123 | 0x07B | 4 | Holding array offset | uint32 LE absolute decoded file offset |
| 127 | 0x07F | 8 | TimeStamp | float64 LE; Delphi date interpretation |
| 135 | 0x087 | 60 | TimeZone | UTF-16LE |
| 195 | 0x0C3 | 60 | ComputerName | UTF-16LE |
| 255 | 0x0FF | 60 | UserName | UTF-16LE |
| 315 | 0x13B | 4 | Identification | uint32 LE, matches input D000 in supplied files |
| 319 | 0x13F | 4 | FanAddress | uint32 LE |
| 323 | 0x143 | 4 | ProgramVersion | raw uint32 LE; component encoding not validated |
| 327 | 0x147 | 1 | ConverterType | raw enumeration; observed 1 |
| 328 | 0x148 | 60 | ConverterAddr | UTF-16LE; observed COM port |
| 388 | 0x184 | 4 | Optional-header mask | uint32 LE |
| 392 | 0x188 | variable | Optional records | see section 4 |

`TCommonFileHeader` has size 192 bytes, starting at 127. RTTI lists timestamp, time zone, computer name, user name and identification at relative offsets 0, 8, 68, 128 and 188. `TLoadSaveHeader` has size 69 bytes, starting at 319; RTTI gives relative offsets 0, 4, 8 and 9 for the four members. The fixed-width strings in the samples use space padding. The extractor removes trailing padding for JSON display but retains exact bytes in the binary sections.

Timestamp interpretation uses the Delphi epoch of 1899-12-30 and fractional days. The time zone string is exported separately; the timestamp is not asserted to be UTC. The dates produced are consistent with the sample history. ProgramVersion bytes for the original E360 are `30 00 01 03`; for the V7 readback they are `45 00 01 03`. No unsupported interpretation of these fields is needed to extract them.

## 4. Optional metadata

`TOptionalHeader` enumerates seven flags, shown below in declaration order. Present sections occur in ascending bit order and begin with a uint16 LE byte length including the length field. The fixed header's holding offset bounds the optional area.

| Bit | Mask | RTTI name | Content and status |
|---:|---:|---|---|
| 0 | 0x01 | ohAndroidMetaData | Android device metadata; not present |
| 1 | 0x02 | ohCopyCounter | Initial and remaining copy count; not present |
| 2 | 0x04 | ohRFIDData | RFID tag and transfer information; not present |
| 3 | 0x08 | ohCreatorPermissionLevel | 3 bytes including length; present, permission byte 0 |
| 4 | 0x10 | ohDescription | Optional description; not present |
| 5 | 0x20 | ohCreator | File creator enumeration; not present |
| 6 | 0x40 | ohInputRegister | Input register array; present |

All six samples have mask `0x48` (bits 3 and 6 only). In every case the permission section at offset 392 is `03 00 00`. The value 0 is exported without assigning an unverified permission meaning. There are no populated description or copy-counter sections in the supplied files. Computer and user names are also blank in all samples.

### Additional RTTI-derived structure details (not sample-validated)

- `TAndroidFileHeader`: fixed record size 422; length at 0, seven 60-byte UTF-16LE fields at offsets 2, 62, 122, 182, 242, 302 and 362: Brand, Manufacturer, Model, OSVersion, LogScreenSize, ScreenScale, LocaleID. The extractor attempts this interpretation only if the observed section length is 422.
- `TCopyCounterHeader`: size 6; uint16 length at 0, CopiesAllowedInitial at 2, CopiesLeft at 4. The manual explains that a configured counter limits copies and is decremented by EC-Clone on successful writes. This is metadata, not a fan register.
- `TRFIDDataHeader`: size 17; HeaderLength at 0, UID at 2 (8 bytes by adjacent offsets), ManufacturerID at 10, STChipID at 11, BlockAddressSize at 12, MaxTransferLength at 13 (4 bytes by record size). The extractor retains raw RFID bytes; the inferred widths have not been tested with an RFID sample.
- `TDescriptionHeader`: RTTI lists HeaderLength at 0 and Description at 2; the in-memory record contains a managed string field. This is not sufficient to prove on-disk string encoding, length convention or compression. The extractor preserves the entire section and its payload as hex without inventing a description decoder. A real sample with a nonempty description is required to establish serialization.
- `TCreatorHeader`: size 3; HeaderLength at 0, Creator at 2. `TFileCreator` enumerates fcUnknown, fcECClone, fcDefaultsGenerator, fcFanSetApp. The extractor exports the raw byte if the length matches.
- `TInputRegisterHeader`: verified below.

These RTTI sizes describe the vendor's in-memory records; they must not automatically be treated as disk sizes for all optional record types. Unknown optional flag bits are rejected rather than guessed. Known optional records are retained even when their internal fields cannot yet be interpreted.

## 5. Register sections

Input registers (optional bit 6): uint16 section length, uint16 register count N, then N eight-byte records. Length must be `4 + 8*N`. Holding registers: at the absolute pointer stored at offset 123, uint32 count M followed by M eight-byte records. The holding array ends exactly four bytes before EOF.

Each record is packed `<II` in Python struct notation: uint32 little-endian address, then uint32 little-endian value. Input and holding arrays are separate namespaces: the same numerical address may occur in both. CSV output includes kind, record index, decoded byte offset, address and value in decimal and hex. Original order is retained. Neither arrays nor values are interpreted as live measurements by the extractor.

For example, the original E360 input record at offset 399 contains `00 D0 00 00 13 00 00 00`, representing input D000 = 19. A device identification value is not necessarily a writable parameter. EMBER's observed E360 transfer list consists of 168 holding addresses, not all 983 stored holding records. This extractor deliberately does not apply that filter.

## 6. Worked example: original E360 profile

| Section | Start | Length | End exclusive |
|---|---:|---:|---:|
| Clear prefix | 0 | 3 | 3 |
| Protocol strings and holding pointer | 3 | 124 | 127 |
| Common metadata | 127 | 192 | 319 |
| Load/save metadata | 319 | 69 | 388 |
| Optional flags | 388 | 4 | 392 |
| Creator permission | 392 | 3 | 395 |
| Input records (331) | 395 | 2652 | 3047 |
| Holding records (983) | 3047 | 7868 | 10915 |
| Checksum | 10915 | 4 | 10919 |
| Total | | 10919 | |

Metadata: protocol `MODBUS (ebm-papst)`; DLL `modbus.dll`; identification 19; device address 1; converter COM4; timestamp interpreted as 2023-09-13 09:38:30.159, timezone GMT-04; checksum FC4536AA. Blank computer and user names. Optional flags 72. No description, RFID metadata, Android metadata or copy counter.

## 7. Validation across supplied files

| File | Bytes | Holding | Input | Holding offset | Address | COM | CRC |
|---|---:|---:|---:|---:|---:|---|---|
| e360_FanProfile_1.0.modbus | 10919 | 983 | 331 | 3047 | 1 | COM4 | FC4536AA |
| e360_FanProfile_1.0(1).modbus | 10919 | 983 | 331 | 3047 | 1 | COM4 | FC4536AA |
| e360Dump.modbus | 10439 | 944 | 310 | 2879 | 2 | COM4 | 0A404576 |
| C250_Fan_DI1_Fixed1150RPM.modbus | 10919 | 983 | 331 | 3047 | 1 | COM5 | 02CA4795 |
| verify_e360.modbus | 8863 | 727 | 330 | 3039 | 1 | COM9 | 07E198CB |
| verify_e360_v7.modbus | 8863 | 727 | 330 | 3039 | 2 | COM9 | CB93802D |

All CRCs passed. The two original E360 uploads have identical source SHA-256 values. The extractor verifies that section boundaries are contiguous and account for the full file. A separate test concatenated the exported decoded section bytes in manifest order and found them byte-identical to the decoded stream for all six samples. This is a coverage test, not a profile-writing capability. Corrupted ciphertext was rejected. No hardware, Windows runtime or optional-description sample was used for testing this extractor.

## 8. Compressed archive question

There is no unallocated or appended archive region in any supplied file: the fixed header, optional metadata, register arrays and CRC account for every byte. The vendor executable contains ZIP-related strings (including bug-report and screenshot ZIP functions); their presence in an executable is not evidence of an archive embedded in a `.modbus` profile. The prior suggestion of a compressed archive within these profiles is not supported by the inspected samples. This does not rule out other file types, versions or optional metadata representations. The extractor does not attempt speculative decompression of arbitrary register values.

## 9. Usage and output

Keep `extract_profile.py` and `ecclone_loader.py` together. Linux: install Python 3 and libnettle (e.g. `sudo apt install python3 libnettle8t64` on Mint 22). Windows: the existing working Twofish environment can be reused (for this project Python 3.13t with the patched twofish package); the new extractor has only been tested on Linux. No PySerial is necessary. Run:

```sh
python3 extract_profile.py e360_FanProfile_1.0.modbus -o e360_extracted
```

```powershell
py -3.13t extract_profile.py e360_FanProfile_1.0.modbus -o e360_extracted
```

Without `-o`, the output is a sibling directory ending `_extracted`. The directory must not already exist. Input files are read only. Outputs: `registers.csv` (all records); separate input/holding CSVs; `metadata.json` (decoded metadata, hashes, section manifest); `sections.csv` (offset/length/hash); `header.hex.txt`; `decoded.bin`; and individual raw decoded slices under `sections/`. Example exports for every supplied profile are included. The tool does not emit new `.modbus` profiles. Decoded exports may contain sensitive identifiers and password-related registers, so keep them in the appropriate engineering access boundary.

## 10. Remaining work for a comprehensive viewer

To establish description serialization, export a sample with a known nonempty multiline description (and, separately, a sample with a copy limit). No hardware programming is necessary for those file-format tests; saving a read configuration with those options is sufficient. Android and RFID samples would be needed to validate their layouts. A model/protocol-specific register dictionary can later map raw values to engineering meanings, units, permissions and enumerations. The current extractor does not pretend that unknown/reserved registers have known meanings. A viewer could consume the generated JSON and CSV without changing the production programmer. No support is claimed for older file versions or factory-default files.
