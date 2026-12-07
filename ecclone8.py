#!/usr/bin/env python3
"""ebm-papst Modbus RTU scanner and lab profile programmer."""
import argparse
import os
import struct
import time
import sys
import contextlib
import io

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

# E360 Modbus 6.3: exact blocks from EC_FanClone_cap capture report.
BLOCKS = ((0xd101,19),(0xd119,1),(0xd11f,2),(0xd12a,5),(0xd130,1),
          (0xd136,3),(0xd13c,8),(0xd145,1),(0xd147,4),(0xd14d,2),
          (0xd150,1),(0xd152,2),(0xd155,1),(0xd158,20),(0xd16c,4),
          (0xd400,16),(0xd480,20),(0xd494,12),(0xd500,10),(0xd540,10),
          (0xd603,20),(0xd617,1),(0xd620,5))
COPY = {r for start,n in BLOCKS for r in range(start,start+n)}
IDENTITY = {0xd000:0x13,0xd002:0x1e2d,0xd003:2,0xd004:0x1142,0xd005:9}

def write_block(port, addr, reg, values):
    n=len(values)
    if not 1 <= n <= 20: raise ValueError('Invalid block length')
    head=struct.pack('>BBHH',addr,16,reg,n)
    req=head+bytes([2*n])+struct.pack('>'+'H'*n,*values)
    time.sleep(.005)
    port.reset_input_buffer(); port.write(req+crc(req)); port.flush()
    h=port.read(3)
    if len(h)==3 and h[:2]==bytes([addr,0x90]):
        f=h+port.read(2)
        if len(f)==5 and crc(f[:-2])==f[-2:]:
            raise RuntimeError(f'Block {reg:04X}: Modbus exception 0x{h[2]:02X}')
    elif len(h)==3 and h+port.read(5)==head+crc(head): return
    raise RuntimeError(f'Block {reg:04X}: invalid or missing acknowledgement; write outcome unknown')

def verify(port,addr,h):
    for reg in sorted(COPY):
        v=read_required(port,addr,3,reg)
        if v!=h[reg]:
            raise RuntimeError(f'Profile verification failed at {reg:04X}')
    print(f'Profile readback: {len(COPY)}/{len(COPY)} match',flush=True)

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

def wait_backup(port,addr):
    deadline=time.monotonic()+15
    last='no status response'
    time.sleep(.1)
    while time.monotonic()<deadline:
        status,error=read_register(port,addr,3,0xd006)
        if error:
            if error!='timeout': raise RuntimeError(f'Backup status: {error}')
            last=error
        else:
            if status==0: return
            if status & 4: raise RuntimeError('Customer backup reported error')
            last=f'status 0x{status:04X}'
        time.sleep(.1)
    raise RuntimeError(f'Customer backup did not complete within polling window: {last}')

def program(port,a,profile):
    addr=a.address; target=a.new_address or addr
    ident=read_required(port,addr,4,0xd000)
    if ident!=0x13: raise RuntimeError(f'Unsupported identification 0x{ident:04X}; expected Modbus 6.3 (0013)')
    stored=read_required(port,addr,3,0xd100)
    if stored!=addr:
        if stored!=target: raise RuntimeError('Stored address differs from both active and requested address')
        print(f'Resuming interrupted operation: active address {addr}, stored address {stored}')
    if target!=addr:
        v,e=read_register(port,target,4,0xd000)
        if e!='timeout': raise RuntimeError(f'Target address {target} is occupied or returned an unexpected response')
    h=None
    if profile:
        inp={r['address']:r['value'] for r in profile['input_registers']}
        h={r['address']:r['value'] for r in profile['holding_registers']}
        if len(h)!=len(profile['holding_registers']): raise RuntimeError('Duplicate profile holding registers')
        if any(inp.get(r)!=v for r,v in IDENTITY.items()):
            raise RuntimeError('Unsupported profile firmware; E360 6.3 only')
        observed={r:read_required(port,addr,4,r) for r in IDENTITY}
        if any(observed[r]!=IDENTITY[r] for r in (0xd000,0xd002,0xd003)):
            raise RuntimeError('Incompatible bus controller firmware; no writes performed')
        if (observed[0xd004],observed[0xd005])==(0,0):
            print('Standalone module: commutation identity unavailable')
        elif any(observed[r]!=IDENTITY[r] for r in (0xd004,0xd005)):
            raise RuntimeError('Incompatible commutation firmware; no writes performed')
        missing=COPY-h.keys()
        if missing: raise RuntimeError('Missing profile registers: '+', '.join(f'{r:04X}' for r in sorted(missing)))
        if any(not 0<=h[r]<=65535 for r in COPY): raise RuntimeError('Invalid profile register value')
        if (a.baud,a.parity,a.stopbits or (2 if a.parity=='N' else 1))!=(19200,'E',1) or (h[0xd149],h[0xd14a])!=(4,0):
            raise RuntimeError('This version supports the tested E360 serial settings only (19200 8E1)')
        for r in (0xd149,0xd14a):
            if read_required(port,addr,3,r)!=h[r]: raise RuntimeError('Current serial settings differ from profile')
        print(f'Profile checksum PASS ({profile["checksum"]}); 168 registers in 23 blocks',flush=True)
    password=os.environ.get('EMBER_CUSTOMER_PASSWORD', '65704D204543') if profile else None
    if password is not None:
        if len(password)!=12: raise RuntimeError('EMBER_CUSTOMER_PASSWORD must contain 12 hex digits')
        try: auth=struct.unpack('>3H',bytes.fromhex(password))
        except (ValueError,struct.error): raise RuntimeError('Invalid EMBER_CUSTOMER_PASSWORD') from None
    print(f'Address: {addr} -> {target}',flush=True)
    print('Programming; failures may leave a partial configuration.',flush=True)
    authorized=False
    try:
        if password is not None:
            authorized=True
            write_block(port,addr,0xd002,auth)
        if h is not None:
            for i,(r,n) in enumerate(BLOCKS,1):
                write_block(port,addr,r,[h[k] for k in range(r,r+n)])
                print(f'  Block {i:02d}/23: {r:04X}-{r+n-1:04X} acknowledged',flush=True)
            verify(port,addr,h)
        if h is not None or target!=addr: write_register(port,addr,0xd100,target)
        if h is not None:
            print('Creating customer settings backup...',flush=True)
            write_register(port,addr,0xd006,2)
            wait_backup(port,addr)
            print('Customer backup: completed',flush=True)
        if h is not None:
            print('Clearing authorization...',flush=True)
            write_block(port,addr,0xd002,[0,0,0]); authorized=False
        if h is not None or target!=addr:
            print('Activating configuration...',flush=True)
            write_register(port,addr,0xd000,2)
            print(f'Waiting for device at address {target}...',flush=True)
            time.sleep(2)
    except BaseException:
        if authorized:
            try: write_block(port,addr,0xd002,[0,0,0])
            except Exception: print('WARNING: Could not clear authorization',file=sys.stderr)
        raise
    if read_required(port,target,4,0xd000)!=ident or read_required(port,target,3,0xd100)!=target:
        raise RuntimeError('Final address verification failed')
    if h is not None: verify(port,target,h)
    print(f'PASS: address {target} verified'+('; all 168 captured E360 profile registers verified after reset' if h is not None else ''))
    return 0

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--port'); p.add_argument('--ports', action='store_true')
    p.add_argument('--scan', action='store_true'); p.add_argument('--address', type=int)
    p.add_argument('--start', type=int, default=1); p.add_argument('--end', type=int, default=10)
    p.add_argument('--baud', type=int, default=19200); p.add_argument('--parity', choices=['E','N','O'], default='E')
    p.add_argument('--stopbits', type=int, choices=[1,2]); p.add_argument('--timeout', type=float, default=1.0)
    p.add_argument('--profile'); p.add_argument('--new-address',type=int)
    p.add_argument('-s', '--silent', action='store_true', help='Output only PASS or FAIL')
    a=p.parse_args(argv)
    programming=a.profile is not None or a.new_address is not None
    if programming and (a.scan or a.ports or a.address is None): p.error('programming requires a single --address and --port')
    if a.new_address is not None and not 1<=a.new_address<=247: p.error('invalid new address')
    profile=None
    if a.profile:
        try:
            from ecclone_loader import load
            profile=load(a.profile)
            if profile['protocol']!='MODBUS (ebm-papst)': raise RuntimeError('Unsupported profile protocol')
        except Exception as e:
            print(f'ERROR: {e}',file=sys.stderr); return 2
    if not a.ports and (not a.port or (not a.scan and a.address is None)):
        p.error('use --ports or --port PORT with --scan or --address N')
    if not 1 <= a.start <= a.end <= 247 or (a.address is not None and not 1 <= a.address <= 247) or a.timeout <= 0:
        p.error('invalid address range or timeout')
    try:
        import serial
        from serial.tools import list_ports
    except ImportError:
        print('Install pyserial using your Python interpreter: -m pip install pyserial', file=sys.stderr); return 2
    if a.ports:
        for device in list_ports.comports(): print(f'{device.device}: {device.description}')
        return 0
    stop=a.stopbits or (2 if a.parity=='N' else 1)
    try:
        with serial.Serial(a.port,a.baud,bytesize=8,parity=a.parity,stopbits=stop,timeout=a.timeout,write_timeout=2) as port:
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

def run(argv=None):
    argv=list(sys.argv[1:] if argv is None else argv)
    if not any(arg in ('-s','--silent') for arg in argv):
        return main(argv)
    # Suppress diagnostics from both programmer and dependencies, including argparse.
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        try:
            code=main(argv)
        except SystemExit as exc:
            code=exc.code if isinstance(exc.code,int) else 2
        except KeyboardInterrupt:
            code=130
        except Exception:
            code=2
    print('PASS' if code==0 else 'FAIL',flush=True)
    return code

if __name__=='__main__': sys.exit(run())
