#!/usr/bin/env python3
"""Read-only EC-Clone v4 load/save MODBUS profile decoder. No hardware access."""
import argparse, csv, ctypes as c, ctypes.util, json, os, struct, sys, zlib
from pathlib import Path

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

def compare(a,b):
    def index(p):
        rows=p['holding_registers']; d={r['address']:r['value'] for r in rows}
        if len(d)!=len(rows): raise ValueError('Duplicate holding register addresses')
        return d
    x,y=index(a),index(b)
    return [{'address':k,'old':x.get(k),'new':y.get(k)} for k in sorted(x.keys()|y.keys()) if x.get(k)!=y.get(k)]

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('profile',type=Path); p.add_argument('--compare',type=Path); p.add_argument('--json',type=Path); p.add_argument('--csv',type=Path); args=p.parse_args()
    try:
        a=load(args.profile)
        print(f'{args.profile.name}: checksum PASS ({a["checksum"]}), {len(a["holding_registers"])} holding, {len(a["input_registers"])} input registers, fan address {a["fan_address"]}')
        result=a
        if args.compare:
            b=load(args.compare); result=compare(a,b)
            for r in result: print(f'0x{r["address"]:04X}: {r["old"]} -> {r["new"]}')
            print(f'{len(result)} differences (holding registers only)')
        if args.json:
            with args.json.open('x') as f: json.dump(result,f,indent=2)
        if args.csv:
            with args.csv.open('x',newline='') as f:
                w=csv.writer(f)
                if args.compare:
                    w.writerow(['address_hex','old','new']); w.writerows((f'0x{r["address"]:04X}',r['old'],r['new']) for r in result)
                else:
                    w.writerow(['kind','address_hex','value_decimal','value_hex'])
                    for kind in ('holding','input'):
                        w.writerows((kind,f'0x{r["address"]:04X}',r['value'],f'0x{r["value"]:04X}') for r in a[kind+'_registers'])
    except (OSError,ValueError,RuntimeError,struct.error) as e: p.exit(1,f'ERROR: {e}\n')
if __name__=='__main__': main()
