import socket

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(("10.0.0.1", 0))
    sock.settimeout(3)
    sock.connect(("10.0.0.2", 9000))

    message = b"hello UDP"
    sock.send(message)
    reply = sock.recv(65535)

    assert reply == message, (message, reply)
    print("UDP echo passed:", reply)
