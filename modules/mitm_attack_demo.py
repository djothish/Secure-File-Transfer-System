import socket
import threading
import time

HOST = "127.0.0.1"
ATTACKER_PORT = 5000
RECEIVER_PORT = 6000

def receiver():
    server = socket.socket()
    server.bind((HOST, RECEIVER_PORT))
    server.listen(1)

    print("[Receiver] Waiting for data...")

    conn, addr = server.accept()
    data = conn.recv(1024)

    print("[Receiver] Received:", data.decode())

    conn.close()

def attacker():
    attacker_socket = socket.socket()
    attacker_socket.bind((HOST, ATTACKER_PORT))
    attacker_socket.listen(1)

    print("[Attacker] MITM listening...")

    client, addr = attacker_socket.accept()
    data = client.recv(1024)

    print("[Attacker] Intercepted:", data.decode())

    modified = data.replace(b"5000", b"9000")

    print("[Attacker] Modified:", modified.decode())

    forward = socket.socket()
    forward.connect((HOST, RECEIVER_PORT))
    forward.send(modified)

    forward.close()
    client.close()

def sender():
    time.sleep(2)

    s = socket.socket()
    s.connect((HOST, ATTACKER_PORT))

    message = "Transfer amount: 5000"
    print("[Sender] Sending:", message)

    s.send(message.encode())

    s.close()

threading.Thread(target=receiver).start()
threading.Thread(target=attacker).start()
threading.Thread(target=sender).start()
