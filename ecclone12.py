#!/usr/bin/env python3
"""ebm-papst Modbus RTU scanner and lab profile programmer."""
import argparse
import os
import struct
import time
import sys
import contextlib
import io
import ctypes as c
import ctypes.util
import zlib
from pathlib import Path
import errno

try:
    from colorama import just_fix_windows_console
except ImportError:
    just_fix_windows_console = None


def status(message, success, stream=None):
    stream = sys.stdout if stream is None else stream
    color = just_fix_windows_console is not None and stream.isatty()
    print(('\033[32m' if success else '\033[31m') + message + '\033[0m' if color else message,
          file=stream, flush=True)


def failure(exc, phase='operation'):
    detail = str(exc)
    d = detail.lower()
    if phase == 'profile':
        message = 'Invalid programming profile. Notify Controls.'
        if 'install oxifish' in d:
            message = 'Programming software unavailable. Notify Controls.'
    elif phase == 'open':
        cause = getattr(exc, '__cause__', None)
        if (getattr(exc, 'errno', None) == errno.ENOENT or
            getattr(exc, 'winerror', None) in (2, 3) or
            getattr(cause, 'errno', None) == errno.ENOENT or
            'filenotfounderror' in d or 'cannot find the file' in d or 'no such file' in d):
            message = 'Attach programmer and try again.'
        else:
            message = 'Programmer unavailable. Check connection or notify Controls.'
    elif 'unsupported identification' in d or 'incompatible' in d and 'firmware' in d:
        message = 'Unsupported fan firmware. Notify Controls.'
    elif 'profile verification failed' in d or 'final address verification failed' in d:
        message = 'Programming verification failed. Notify Controls.'
    elif 'unsupported profile' in d or 'missing profile' in d or 'invalid profile' in d or 'duplicate profile' in d or 'serial settings' in d:
        message = 'Incorrect or unsupported programming profile. Notify Controls.'
    elif 'target address' in d or 'stored address' in d:
        message = 'Fan address conflict. Notify Controls.'
    elif 'no fan found' in d or (phase == 'identify' and 'timeout' in d):
        message = 'Check programmer power and fan connection.'
    elif 'backup' in d:
        message = 'Configuration backup failed. Notify Controls.'
    elif any(x in d for x in ('timeout', 'acknowledgement', 'response', 'crc', 'modbus exception')) or phase == 'serial':
        message = 'Communication failed. Check programmer power and fan connection; notify Controls if programming was interrupted.'
    else:
        message = 'Programming error. Notify Controls.'
    status('FAIL: ' + message, False, sys.stderr)
    print('ERROR: ' + detail, file=sys.stderr, flush=True)


def xor(a,b): return bytes(x^y for x,y in zip(a,b))

def twofish():
    key=b'VKUSHSBSGSMSLS'.ljust(16,b'\0')
    name=ctypes.util.find_library('nettle') if os.name != 'nt' else None
    if name:
        lib=c.CDLL(name)
        lib.nettle_twofish_set_key.argtypes=[c.c_void_p,c.c_size_t,c.c_void_p]
        lib.nettle_twofish_set_key.restype=None
        ctx=c.create_string_buffer(8192)
        lib.nettle_twofish_set_key(ctx,len(key),key)
        def block(data,decrypt=False):
            fn=lib.nettle_twofish_decrypt if decrypt else lib.nettle_twofish_encrypt
            fn.argtypes=[c.c_void_p,c.c_size_t,c.c_void_p,c.c_void_p]; fn.restype=None
            out=c.create_string_buffer(16); fn(ctx,16,out,data); return out.raw
        return block
    try:
        from oxifish import TwofishKey, Padding
    except ImportError as e:
        raise RuntimeError('Install oxifish using your Python interpreter: -m pip install oxifish==0.3.0') from e
    cipher=TwofishKey(key)
    def block(data,decrypt=False):
        factory=cipher.ecb_decryptor if decrypt else cipher.ecb_encryptor
        return factory(padding=Padding.NONE).finalize(data)
    return block

def decode(data):
    data=bytes(data)
    if len(data)<400 or data[:3]!=b'\x04\x00\x00':
        raise ValueError('Only EC-Clone format v4 load/save files are supported')
    block=twofish(); state=bytes(range(1,11))+b'\xff'*6
    plain=bytearray(data[:3]); payload=data[3:]
    for i in range(0,len(payload),16):
        part=payload[i:i+16]
        if len(part)==16:
            plain.extend(xor(block(part,True),state)); state=xor(part,state)
        else:
            for v in part:
                plain.append(v^block(state)[0]); state=state[1:]+bytes([state[-1]^v])
    expected=struct.unpack_from('<I',plain,len(plain)-4)[0]
    actual=zlib.crc32(plain[:-4])^0xffffffff
    if expected!=actual: raise ValueError('EC-Clone checksum mismatch; refusing to parse')
    return bytes(plain)

def load(path):
    b=decode(Path(path).read_bytes())
    def u32(i): return struct.unpack_from('<I',b,i)[0]
    def text(i,n): return b[i:i+n].decode('utf-16le').rstrip(' \0')
    def regs(i,n):
        return [{'address':a,'value':v} for a,v in struct.iter_unpack('<II',b[i:i+8*n])]
    off=u32(123); end=len(b)-4
    if not 392<=off<=end-4: raise ValueError('Invalid register offset')
    count=u32(off)
    if off+4+8*count!=end: raise ValueError('Invalid holding register array length')
    flags=u32(388); pos=392; inputs=[]; optional={}
    if flags & ~0x7f: raise ValueError('Unsupported optional header flags')
    for bit in range(7):
        if not flags&(1<<bit): continue
        if pos+2>off: raise ValueError('Truncated optional header')
        size=struct.unpack_from('<H',b,pos)[0]
        if size<2 or pos+size>off: raise ValueError('Invalid optional header size')
        optional[str(bit)]=size
        if bit==6:
            if size<4: raise ValueError('Invalid input header')
            n=struct.unpack_from('<H',b,pos+2)[0]
            if size!=4+8*n: raise ValueError('Invalid input register count')
            inputs=regs(pos+4,n)
        pos+=size
    if pos!=off: raise ValueError('Optional headers do not end at register offset')
    return dict(format_version=4,protocol_dll=text(3,60),protocol=text(63,60),fan_address=u32(319),converter_port=text(328,60),checksum=f'{u32(end):08X}',optional_headers=optional,holding_registers=regs(off+4,count),input_registers=inputs)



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
    status(f'PASS: address {target} verified'+('; all 168 captured E360 profile registers verified after reset' if h is not None else ''), True)
    return 0

def search_progress(text=None):
    """One self-overwriting status line on the real console, even in silent mode.

    Written to sys.__stderr__ so -s redirection does not hide it, and only when
    that is a terminal, so automation capturing output still sees PASS/FAIL only.
    text=None clears the line.
    """
    console = sys.__stderr__
    if console is None or not console.isatty():
        return
    console.write('\r' + (text or '').ljust(40) + ('' if text else '\r'))
    console.flush()

def discover_address(port, baud):
    """Find the first responding device on a dedicated single-fan bus."""
    original_timeout = port.timeout
    print('Discovering fan address (1-247)...', flush=True)
    try:
        port.timeout = min(original_timeout, 0.2)
        for address in range(1, 248):
            search_progress(f'Searching for fan: address {address}/247')
            time.sleep(max(.005, 40/baud))
            value, error = read_register(port, address)
            if error == 'timeout':
                continue
            if error:
                raise RuntimeError(f'Unexpected response at address {address}: {error}; no writes performed')
            if value != 0x13:
                raise RuntimeError(f'Unsupported identification at address {address}: 0x{value:04X}; no writes performed')
            print(f'Discovered fan at address {address}', flush=True)
            return address
        raise RuntimeError('No fan found at addresses 1-247; no writes performed')
    finally:
        search_progress()
        port.timeout = original_timeout

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--port'); p.add_argument('--ports', action='store_true')
    p.add_argument('--scan', action='store_true'); p.add_argument('--address', type=int, help='Current fan address; auto-discover when omitted during programming')
    p.add_argument('--start', type=int, default=1); p.add_argument('--end', type=int, default=10)
    p.add_argument('--baud', type=int, default=19200); p.add_argument('--parity', choices=['E','N','O'], default='E')
    p.add_argument('--stopbits', type=int, choices=[1,2]); p.add_argument('--timeout', type=float, default=1.0)
    p.add_argument('--profile'); p.add_argument('--new-address',type=int)
    p.add_argument('--check-profile', metavar='FILE', help='Decode and check a profile without opening a serial port')
    p.add_argument('-s', '--silent', action='store_true', help='Output only PASS or FAIL')
    a=p.parse_args(argv)
    if a.check_profile:
        if a.profile or a.new_address is not None or a.port or a.ports or a.scan or a.address is not None:
            p.error('--check-profile cannot be combined with serial or programming options')
        try:
            import hashlib
            path=Path(a.check_profile)
            decoded=decode(path.read_bytes())
            profile=load(path)
            status(f'{path.name}: checksum PASS ({profile["checksum"]}), {len(profile["holding_registers"])} holding, {len(profile["input_registers"])} input registers', True)
            print(f'Decrypted SHA-256: {hashlib.sha256(decoded).hexdigest()}')
            return 0
        except Exception as e:
            failure(e, 'profile'); return 2
    programming=a.profile is not None or a.new_address is not None
    if programming and (a.scan or a.ports or not a.port): p.error('programming requires --port and cannot be combined with --scan or --ports')
    if a.new_address is not None and not 1<=a.new_address<=247: p.error('invalid new address')
    profile=None
    if a.profile:
        try:
            profile=load(a.profile)
            if profile['protocol']!='MODBUS (ebm-papst)': raise RuntimeError('Unsupported profile protocol')
        except Exception as e:
            failure(e, 'profile'); return 2
    if not a.ports and (not a.port or (not programming and not a.scan and a.address is None)):
        p.error('use --ports or --port PORT with --scan or --address N')
    if not 1 <= a.start <= a.end <= 247 or (a.address is not None and not 1 <= a.address <= 247) or a.timeout <= 0:
        p.error('invalid address range or timeout')
    try:
        import serial
        from serial.tools import list_ports
    except ImportError:
        failure(RuntimeError('Install pyserial using your Python interpreter: -m pip install pyserial')); return 2
    if a.ports:
        for device in list_ports.comports(): print(f'{device.device}: {device.description}')
        return 0
    stop=a.stopbits or (2 if a.parity=='N' else 1)
    phase='open'
    try:
        with serial.Serial(a.port,a.baud,bytesize=8,parity=a.parity,stopbits=stop,timeout=a.timeout,write_timeout=2) as port:
            phase='identify'
            print(f'{a.port}: {a.baud} 8{a.parity}{stop}',flush=True)
            if programming:
                if a.address is None:
                    a.address=discover_address(port,a.baud)
                phase='program'
                return program(port,a,profile)
            addresses=[a.address] if a.address is not None else range(a.start,a.end+1)
            found=0
            for address in addresses:
                time.sleep(max(.005, 40/a.baud))
                value,error=read_register(port,address)
                if error:
                    print(f'Address {address}: {error}',flush=True)
                    continue
                found+=1
                status(f'Address {address}: FOUND, input D000 = 0x{value:04X}', True)
                for fn,reg in [(4,0xd001),(3,0xd100)]:
                    time.sleep(max(.005,40/a.baud))
                    v,e=read_register(port,address,fn,reg)
                    print(f'  {"Input" if fn==4 else "Holding"} {reg:04X}: {e if e else f"0x{v:04X} ({v})"}',flush=True)
            print(f'{found} device(s) responded to identification read.')
            if not found:
                failure(RuntimeError('No fan found in requested scan range'), 'identify')
            return 0 if found else 1
    except (serial.SerialException,OSError,RuntimeError,ValueError) as exc:
        if phase == 'program' and str(exc).startswith('Read D000 at address') and 'timeout' in str(exc):
            # A D000 timeout can also occur after activation; do not imply no writes.
            phase='serial'
        failure(exc, phase); return 2
    except KeyboardInterrupt:
        status('FAIL: Operation cancelled; if writing, configuration may be partially changed.', False, sys.stderr); return 130

def run(argv=None):
    argv=list(sys.argv[1:] if argv is None else argv)
    if just_fix_windows_console is not None:
        just_fix_windows_console()
    if not any(arg in ('-s','--silent') for arg in argv):
        return main(argv)
    # Suppress diagnostics from both programmer and dependencies, including argparse.
    diagnostics=io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(diagnostics):
        try:
            code=main(argv)
        except SystemExit as exc:
            code=exc.code if isinstance(exc.code,int) else 2
        except KeyboardInterrupt:
            code=130
        except Exception as exc:
            failure(exc)
            code=2
    if code != 0 and diagnostics.getvalue():
        print(diagnostics.getvalue(), file=sys.stderr, end='', flush=True)
    status('PASS' if code==0 else 'FAIL', code==0)
    return code

if __name__=='__main__': sys.exit(run())
