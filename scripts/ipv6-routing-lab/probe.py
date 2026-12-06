import selectors
import socket
import sys

TARGET = "2001:db8:99::1"
PORT = 18443
DIRECT = "2001:db8:10::2"
HOST = "2001:db8:20::2"
PEER = {"directp": "direct", "vpnp": "host"}


def describe(dev, source):
    family = "direct-source" if source == DIRECT else (
        "host-source" if source == HOST else "other-source"
    )
    return f"{PEER[dev]} {family}".encode()


def server():
    mux = selectors.DefaultSelector()
    for dev in PEER:
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            sock = socket.socket(socket.AF_INET6, kind)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode() + b"\0")
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((TARGET, PORT))
            if kind == socket.SOCK_STREAM:
                sock.listen(5)
            mux.register(sock, selectors.EVENT_READ, dev)
    print("ready", flush=True)
    while True:
        for key, _ in mux.select():
            sock, dev = key.fileobj, key.data
            if sock.type == socket.SOCK_STREAM:
                conn, address = sock.accept()
                with conn:
                    conn.sendall(describe(dev, address[0]))
            else:
                _, address = sock.recvfrom(1024)
                sock.sendto(describe(dev, address[0]), address)


def client(mode, mark, bind):
    stream = mode == "tcp"
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM if stream else socket.SOCK_DGRAM) as sock:
        sock.settimeout(0.7)
        if mark:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
        if bind == "direct":
            sock.bind((DIRECT, 0))
        try:
            if mode != "sendto":
                sock.connect((TARGET, PORT))
                if not stream:
                    sock.send(b"probe")
                reply = sock.recv(256)
            else:
                sock.sendto(b"probe", (TARGET, PORT))
                reply, sender = sock.recvfrom(256)
                assert sender[:2] == (TARGET, PORT), sender
            return reply.decode()
        except TimeoutError:
            return "timeout"


if __name__ == "__main__":
    if sys.argv[1] == "server":
        server()
    else:
        print(client(sys.argv[1], int(sys.argv[2], 0), sys.argv[3]))
