#!/usr/bin/env python3
"""Offline, read-only EC-Clone version 4 profile decomposition."""
import argparse, csv, datetime, hashlib, json, struct, sys
from pathlib import Path
from ecclone_loader2 import decode

NAMES = ['android_metadata','copy_counter','rfid_data','creator_permission','description','creator','input_registers']
def u16(b,o): return struct.unpack_from('<H',b,o)[0]
def u32(b,o): return struct.unpack_from('<I',b,o)[0]
def txt(b): return b.decode('utf-16le',errors='replace').rstrip(' \0')
def sha(b): return hashlib.sha256(b).hexdigest()

def extract(src, out):
    raw=src.read_bytes(); b=decode(raw); end=len(b)-4
    off=u32(b,123); flags=u32(b,388)
    if not 392<=off<=end-4 or flags & ~127: raise ValueError('Unsupported header layout')
    sections=[]; rows=[]; optional={}
    def section(name,start,stop):
        if not 0<=start<=stop<=len(b): raise ValueError('Invalid section bounds')
        sections.append({'name':name,'offset':start,'offset_hex':hex(start),'length':stop-start,'end_exclusive':stop,'sha256':sha(b[start:stop])})
    def registers(kind,start,n):
        for i in range(n):
            p=start+8*i; a,v=struct.unpack_from('<II',b,p)
            rows.append([kind,i,p,f'0x{p:04X}',a,f'0x{a:04X}',v,f'0x{v:08X}'])
    section('prefix',0,3); section('protocol_header',3,127); section('common_header',127,319); section('load_save_header',319,388); section('optional_flags',388,392)
    pos=392
    for bit,name in enumerate(NAMES):
        if not flags & (1<<bit): continue
        if pos+2>off: raise ValueError('Truncated optional header')
        n=u16(b,pos)
        if n<2 or pos+n>off: raise ValueError('Invalid optional header size')
        payload=b[pos+2:pos+n]; section(name,pos,pos+n)
        info={'offset':pos,'length':n,'payload_hex':payload.hex() if bit!=6 else None}
        if bit==6:
            if n<4 or n!=4+8*u16(b,pos+2): raise ValueError('Invalid input register count')
            info['count']=u16(b,pos+2); registers('input',pos+4,info['count'])
        elif bit==3 and n==3: info['permission_level_raw']=payload[0]
        elif bit==1 and n==6: info.update(copies_allowed_initial=u16(payload,0),copies_left=u16(payload,2))
        elif bit==5 and n==3: info['creator_raw']=payload[0]
        elif bit==0 and n==422:
            info.update({k:txt(payload[i*60:(i+1)*60]) for i,k in enumerate(['brand','manufacturer','model','os_version','logical_screen_size','screen_scale','locale_id'])})
        optional[name]=info; pos+=n
    if pos!=off: raise ValueError('Unaccounted optional header bytes')
    count=u32(b,off)
    if off+4+8*count!=end: raise ValueError('Invalid holding array length')
    section('holding_registers',off,end); registers('holding',off+4,count); section('checksum',end,len(b))
    assert sum(s['length'] for s in sections)==len(b)
    assert all(a['end_exclusive']==c['offset'] for a,c in zip(sections,sections[1:]))
    stamp=struct.unpack_from('<d',b,127)[0]
    try: date=(datetime.datetime(1899,12,30)+datetime.timedelta(days=stamp)).isoformat(timespec='milliseconds')
    except (ValueError,OverflowError): date=None
    metadata={'source':src.name,'source_sha256':sha(raw),'decoded_sha256':sha(b),'file_size':len(b),'format_version':u16(b,0),'file_type':b[2],'protocol_dll':txt(b[3:63]),'protocol_name':txt(b[63:123]),'holding_array_offset':off,'timestamp_delphi_days':stamp,'timestamp_interpretation':date,'timezone':txt(b[135:195]),'computer_name':txt(b[195:255]),'user_name':txt(b[255:315]),'identification':u32(b,315),'fan_address':u32(b,319),'program_version_raw_hex':b[323:327].hex(),'program_version_raw_u32':u32(b,323),'converter_type_raw':b[327],'converter_address':txt(b[328:388]),'optional_flags':flags,'optional_headers':optional,'absent_optional_headers':[x for x in NAMES if x not in optional],'holding_count':count,'input_count':sum(r[0]=='input' for r in rows),'checksum':f'{u32(b,end):08X}','checksum_valid':True,'unaccounted_bytes':0,'separate_archive_detected':False,'sections':sections}
    out.mkdir(parents=True,exist_ok=False); (out/'sections').mkdir()
    bookkeeping = out / 'bookkeeping'
    bookkeeping.mkdir()
    (bookkeeping/'decoded.bin').write_bytes(b)
    for s in sections: (out/'sections'/(s['name']+'.bin')).write_bytes(b[s['offset']:s['end_exclusive']])
    (bookkeeping/'metadata.json').write_text(json.dumps(metadata,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    (bookkeeping/'header.hex.txt').write_text('\n'.join(f'{i:04X}  {b[i:min(i+16,392)].hex(" ")}' for i in range(0,392,16))+'\n')
    cols=['kind','index','file_offset_decimal','file_offset_hex','address_decimal','address_hex','value_decimal','value_hex']
    for name,subset in [('registers',rows),('holding_registers',[r for r in rows if r[0]=='holding']),('input_registers',[r for r in rows if r[0]=='input'])]:
        with (bookkeeping/(name+'.csv')).open('w',newline='',encoding='utf-8') as f:
            w=csv.writer(f); w.writerow(cols); w.writerows(subset)
    with (bookkeeping/'sections.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(sections[0])); w.writeheader(); w.writerows(sections)
    print(f'{src.name}: CRC PASS; {count} holding, {metadata["input_count"]} input; {len(b)} bytes accounted for -> {out}')

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('profile',type=Path); p.add_argument('-o','--output',type=Path); a=p.parse_args()
    try: extract(a.profile,a.output or a.profile.with_suffix('').with_name(a.profile.stem+'_extracted'))
    except (OSError,ValueError,RuntimeError,struct.error) as e: p.exit(1,f'ERROR: {e}\n')
if __name__=='__main__': main()
