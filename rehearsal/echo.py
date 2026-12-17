import socket
with socket.socket() as listener:
    listener.bind(('100.64.0.1',17405))
    listener.listen()
    listener.settimeout(120)
    with listener.accept()[0] as conn:
        conn.settimeout(10)
        assert conn.getpeername()[0]=='100.64.0.2'
        assert conn.makefile('rb').readline()==b'from-linux\n'
        conn.sendall(b'from-windows\n')
        print('PASS inbound TCP')
