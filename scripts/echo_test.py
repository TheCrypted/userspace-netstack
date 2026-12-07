import socket

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(("10.0.0.1", 0))
    sock.settimeout(3)
    sock.connect(("10.0.0.2", 512))

    message = b"<34>1 2026-10-11T22:14:15.003Z mymachine.example.com su 12345 ID47 - 'su root' failed for lonvick on /dev/pts/8";
    sock.send(message)
    reply = sock.recv(65535)

    assert reply == message, (message, reply)
    print("UDP echo passed:", reply)
