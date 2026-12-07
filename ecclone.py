#!/usr/bin/env python3
"""Read-only ebm-papst Modbus RTU scanner. No write commands implemented."""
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

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--port'); p.add_argument('--ports', action='store_true')
    p.add_argument('--scan', action='store_true'); p.add_argument('--address', type=int)
    p.add_argument('--start', type=int, default=1); p.add_argument('--end', type=int, default=10)
    p.add_argument('--baud', type=int, default=19200); p.add_argument('--parity', choices=['E','N','O'], default='E')
    p.add_argument('--stopbits', type=int, choices=[1,2]); p.add_argument('--timeout', type=float, default=.25)
    a=p.parse_args()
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
            print(f'{a.port}: {a.baud} 8{a.parity}{stop} (read-only)',flush=True)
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
    except (serial.SerialException,OSError) as exc:
        print(f'ERROR: {exc}',file=sys.stderr); return 2
    except KeyboardInterrupt:
        print('Scan cancelled.'); return 130

if __name__=='__main__': sys.exit(main())
