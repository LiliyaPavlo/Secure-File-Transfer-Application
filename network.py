import time
from cryptography.hazmat.primitives import serialization
from Crypto.Cipher import PKCS1_OAEP
import socket
import threading

def online_listener():
    server_ip = '0.0.0.0'
    server_port = 9998
    udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_socket.bind((server_ip, server_port))
    print(f"UDP listener bound to {server_ip}:{server_port}")

    while True:
        try:
            data, client_address = udp_socket.recv(1024)
            print(f'Received from {client_address}: {data}')

            udp_socket.sendto(data, client_address)

        except KeyboardInterrupt:
            print('\nUDP listener stopped.')
            break

    udp_socket.close()

# recommended to use TLS for file transfer