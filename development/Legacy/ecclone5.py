#!/usr/bin/env python3
"""ebm-papst Modbus RTU scanner and lab profile programmer."""
import argparse
import struct
import time
import sys

def crc(data):
    c = 0xffff
    for b in data:
        c ^= b
        for _ in range(8):
            c = (c >> 1) ^ (0xa001 if c & 1 else 0)
    return struct.pack('<H', c)

def read_register(port, address, function=4, register=0xd000):
    if function not in (3, 4) or not 1 <= address <= 247:
        raise ValueError('Only unicast read functions are allowed')
    request = struct.pack('>BBHH', address, function, register, 1)
    port.reset_input_buffer()
    port.write(request + crc(request))
    port.flush()
    header = port.read(3)
    if not header:
        return None, 'timeout'
    if len(header) != 3 or header[0] != address:
        return None, 'invalid response header'
    if header[1] == function | 0x80:
        frame = header + port.read(2)
        if len(frame) == 5 and crc(frame[:-2]) == frame[-2:]:
            return None, f'Modbus exception 0x{header[2]:02X}'
        return None, 'invalid exception CRC'
    if header[1:] != bytes((function, 2)):
        return None, 'unexpected function or byte count'
    frame = header + port.read(4)
    if len(frame) != 7 or crc(frame[:-2]) != frame[-2:]:
        return None, 'short response or bad CRC'
    return struct.unpack('>H', frame[3:5])[0], None

# EC-Clone manual Appendix B.1, protocol 6.3 subset.
# Excludes communication settings, passwords, reserved and mirror registers.
COPY = set(range(0xd101,0xd114)) | {0xd119,0xd11f,0xd120,0xd12e,0xd130,0xd136,0xd137,0xd138,0xd145,0xd147,0xd148,0xd14d,0xd14e,0xd150,0xd152,0xd153,0xd155,0xd16a,0xd16b,0xd16c,0xd16d,0xd16e,0xd16f,0xd603,0xd00d,0xd00e} | set(range(0xd12a,0xd12e)) | set(range(0xd13c,0xd144)) | set(range(0xd158,0xd15b)) | set(range(0xd15b,0xd16a)) | set(range(0xd604,0xd618)) | set(range(0xd620,0xd625))

def read_required(port, addr, fn, reg):
    time.sleep(.005)
    v,e=read_register(port,addr,fn,reg)
    if e: raise RuntimeError(f'Read {reg:04X} at address {addr}: {e}')
    return v

def write_register(port, addr, reg, value):
    time.sleep(.005)
    request=struct.pack('>BBHH',addr,6,reg,value)
    port.reset_input_buffer(); port.write(request+crc(request)); port.flush()
    head=port.read(3)
    if len(head)==3 and head[:2]==bytes([addr,0x86]):
        frame=head+port.read(2)
        if len(frame)==5 and crc(frame[:-2])==frame[-2:]:
            raise RuntimeError(f'Write {reg:04X}: Modbus exception 0x{head[2]:02X}')
    else:
        frame=head+port.read(5) if len(head)==3 else head
        if frame==request+crc(request): return
    raise RuntimeError(f'Write {reg:04X}: missing or invalid acknowledgement; write outcome unknown')

def program(port,a,profile):
    addr=a.address; target=a.new_address or addr
    ident=read_required(port,addr,4,0xd000)
    if ident!=0x13: raise RuntimeError(f'Unsupported identification 0x{ident:04X}; expected Modbus 6.3 (0013)')
    if read_required(port,addr,3,0xd100)!=addr: raise RuntimeError('Stored address does not match current address')
    if target!=addr:
        v,e=read_register(port,target,4,0xd000)
        if e!='timeout': raise RuntimeError(f'Target address {target} is occupied or returned an unexpected response')
    changes=[]
    if profile:
        inp={r['address']:r['value'] for r in profile['input_registers']}
        h={r['address']:r['value'] for r in profile['holding_registers']}
        mismatches=[]
        observed={}
        print('Compatibility check (input registers):')
        for reg in (0xd000,0xd002,0xd003,0xd004,0xd005):
            live=read_required(port,addr,4,reg)
            observed[reg]=live
            expected=inp.get(reg)
            match=live==expected
            expected_text='missing' if expected is None else f'0x{expected:04X}'
            print(f'  {reg:04X}: profile={expected_text}, device=0x{live:04X} ({live}) - {"MATCH" if match else "MISMATCH"}',flush=True)
            if not match: mismatches.append(f'{reg:04X}')
        if observed[0xd004]==observed[0xd005]==0 and all(inp.get(r) not in (None,0) for r in (0xd004,0xd005)):
            mismatches=[r for r in mismatches if r not in ('D004','D005')]
            print('WARNING: commutation controller identity unavailable; using standalone-module compatibility.')
        if mismatches:
            raise RuntimeError('Profile identity mismatch at input '+', '.join(mismatches)+'; no writes performed')
        for reg in (0xd149,0xd14a):
            if reg not in h or read_required(port,addr,3,reg)!=h[reg]:
                raise RuntimeError(f'Communication setting mismatch at {reg:04X}; not changing serial settings')
        for reg in sorted(COPY & h.keys()):
            val=h[reg]
            if not 0<=val<=65535: raise RuntimeError(f'Invalid value at {reg:04X}')
            old=read_required(port,addr,3,reg)
            if old!=val: changes.append((reg,old,val))
        print(f'Profile checksum PASS ({profile["checksum"]}); {len(changes)} candidate changes in restricted copy subset')
        for reg,old,val in changes: print(f'  {reg:04X}: {old} -> {val}')
    print(f'Address: {addr} -> {target}')
    if a.dry_run:
        print('PREVIEW ONLY: no writes performed.')
        return 0
    print('Applying changes; on failure do not assume the previous configuration is intact.',flush=True)
    for reg,old,val in changes:
        write_register(port,addr,reg,val)
        if read_required(port,addr,3,reg)!=val: raise RuntimeError(f'Verification failed at {reg:04X}')
        print(f'  {reg:04X}: verified',flush=True)
    if target!=addr:
        write_register(port,addr,0xd100,target)
    if changes or target!=addr:
        write_register(port,addr,0xd000,2)
        time.sleep(2)
    if read_required(port,target,4,0xd000)!=ident or read_required(port,target,3,0xd100)!=target:
        raise RuntimeError('Final address verification failed')
    for reg,val in sorted((r,h[r]) for r in COPY & h.keys()) if profile else []:
        if read_required(port,target,3,reg)!=val: raise RuntimeError(f'Post-reset verification failed at {reg:04X}')
    print(f'PASS: address {target} verified' + ('; restricted profile subset verified (not full EC-Clone equivalence)' if profile else ''))
    return 0

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--port'); p.add_argument('--ports', action='store_true')
    p.add_argument('--scan', action='store_true'); p.add_argument('--address', type=int)
    p.add_argument('--start', type=int, default=1); p.add_argument('--end', type=int, default=10)
    p.add_argument('--baud', type=int, default=19200); p.add_argument('--parity', choices=['E','N','O'], default='E')
    p.add_argument('--stopbits', type=int, choices=[1,2]); p.add_argument('--timeout', type=float, default=.25)
    p.add_argument('--standalone-module', action='store_true', help='Legacy option; zero commutation identifiers are automatically accepted')
    p.add_argument('--profile'); p.add_argument('--new-address',type=int)
    p.add_argument('--dry-run',action='store_true'); p.add_argument('--apply-profile',action='store_true')
    a=p.parse_args()
    programming=a.profile is not None or a.new_address is not None
    if programming and (a.scan or a.ports or a.address is None): p.error('programming requires a single --address and --port')
    if a.new_address is not None and not 1<=a.new_address<=247: p.error('invalid new address')
    if a.apply_profile and not a.profile: p.error('--apply-profile requires --profile')
    profile=None
    if a.profile:
        try:
            from ecclone_loader import load
            profile=load(a.profile)
            if profile['protocol']!='MODBUS (ebm-papst)': raise RuntimeError('Unsupported profile protocol')
        except Exception as e:
            print(f'ERROR: {e}',file=sys.stderr); return 2
    if not a.ports and (not a.port or (not a.scan and a.address is None)):
        p.error('use --ports or --port COM4 with --scan or --address N')
    if not 1 <= a.start <= a.end <= 247 or (a.address is not None and not 1 <= a.address <= 247) or a.timeout <= 0:
        p.error('invalid address range or timeout')
    try:
        import serial
        from serial.tools import list_ports
    except ImportError:
        print('Install pyserial using: py -3.13t -m pip install pyserial', file=sys.stderr); return 2
    if a.ports:
        for device in list_ports.comports(): print(f'{device.device}: {device.description}')
        return 0
    stop=a.stopbits or (2 if a.parity=='N' else 1)
    try:
        with serial.Serial(a.port,a.baud,bytesize=8,parity=a.parity,stopbits=stop,timeout=a.timeout,write_timeout=1) as port:
            print(f'{a.port}: {a.baud} 8{a.parity}{stop}',flush=True)
            if programming: return program(port,a,profile)
            addresses=[a.address] if a.address is not None else range(a.start,a.end+1)
            found=0
            for address in addresses:
                time.sleep(max(.005, 40/a.baud))
                value,error=read_register(port,address)
                if error:
                    print(f'Address {address}: {error}',flush=True)
                    continue
                found+=1
                print(f'Address {address}: FOUND, input D000 = 0x{value:04X}',flush=True)
                for fn,reg in [(4,0xd001),(3,0xd100)]:
                    time.sleep(max(.005,40/a.baud))
                    v,e=read_register(port,address,fn,reg)
                    print(f'  {"Input" if fn==4 else "Holding"} {reg:04X}: {e if e else f"0x{v:04X} ({v})"}',flush=True)
            print(f'{found} device(s) responded to identification read.')
            return 0 if found else 1
    except (serial.SerialException,OSError,RuntimeError,ValueError) as exc:
        print(f'ERROR: {exc}',file=sys.stderr); return 2
    except KeyboardInterrupt:
        print('Operation cancelled; if writing, configuration may be partially changed.'); return 130

if __name__=='__main__': sys.exit(main())
