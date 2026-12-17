import os
import socket
import sys
import subprocess
import threading
import time

local = int(sys.argv[1])
remote = 3 - local
def endpoints(n):
    return (f'100.64.0.{n}', f'fd7a:115c:a1e0:44::{n}')

def exact(s, size):
    answer = b''
    while len(answer)<size:
        data=s.recv(size-len(answer))
        if not data:
            raise EOFError('premature close')
        answer+=data
    return answer

def server(s, peer, tcp):
    with s:
        while True:
            if tcp:
                c,addr=s.accept()
                assert addr[0]==peer,addr
                with c:
                    c.settimeout(8)
                    c.sendall(exact(c, 16384))
            else:
                data,addr=s.recvfrom(1500)
                assert addr[0]==peer,addr
                s.sendto(data,addr)

for i,(host,peer) in enumerate(zip(endpoints(local),endpoints(remote))):
    for stype in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
        s=socket.socket(socket.AF_INET6 if i else socket.AF_INET,stype)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, 17445))
        if stype==socket.SOCK_STREAM:s.listen()
        threading.Thread(target=server,args=(s,peer,stype==socket.SOCK_STREAM),daemon=True).start()

def payload(cycle):
    failures=0
    for i,peer in enumerate(endpoints(remote)):
        for stype,size in [(socket.SOCK_STREAM,16384),(socket.SOCK_DGRAM,1152)]:
            token=os.urandom(size)
            deadline=time.monotonic()+12
            attempts=0
            while True:
                attempts+=1
                try:
                    with socket.socket(socket.AF_INET6 if i else socket.AF_INET,stype) as c:
                        c.settimeout(4)
                        c.connect((peer,17445))
                        assert c.getsockname()[0]==endpoints(local)[i], c.getsockname()
                        c.sendall(token)
                        assert exact(c,size)==token
                        print('PASS cycle',cycle,peer,stype.name,size,'bytes attempts',attempts)
                        break
                except OSError as exc:
                    print('attempt',attempts,peer,exc)
                    if time.monotonic()>deadline:
                        print("TRAFFIC FAILURE",cycle,peer,stype.name)
                        failures+=1
                        break
                    time.sleep(.4)

    print("cycle failures",cycle,failures)
    return failures

if local==2:
    with socket.socket() as control:
        control.bind((endpoints(local)[0],17446))
        control.listen()
        control.settimeout(300)
        for cycle in range(1,6):
            c,remoteaddr=control.accept()
            with c:
                c.settimeout(140)
                assert remoteaddr[0]==endpoints(remote)[0]
                assert exact(c,1)==bytes([cycle])
                count=payload(cycle)
                c.sendall(bytes([count])+b'ready')
                assert exact(c,2)==b'ok'
                c.sendall(b'done')
else:
    cycle=int(sys.argv[2])
    end=time.monotonic()+180
    while True:
        try:
            c=socket.create_connection((endpoints(remote)[0],17446),4)
            break
        except OSError as exc:
            if time.monotonic()>end:raise
            print('control',exc)
            time.sleep(.3)
    with c:
        c.settimeout(140)
        c.sendall(bytes([cycle]))
        errors=exact(c,1)[0]
        assert exact(c,5)==b'ready'
        errors+=payload(cycle)
        if errors:
            open(f'issue{cycle}','w').close()
        c.sendall(b'ok')
        assert exact(c,4)==b'done'
