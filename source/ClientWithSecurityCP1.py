import pathlib
import socket
import sys
import time
from datetime import datetime
import secrets
import traceback

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.backends import default_backend

MAX_CHUNK_SIZE = 117

def handshake(s):
    mode = 3
    print(f"[DEBUG] Sending MODE {mode} to server")
    s.sendall(convert_int_to_bytes(mode))

    auth_msg = secrets.token_bytes(32)
    print(f"[DEBUG] Sending auth message length: {len(auth_msg)}")
    s.sendall(convert_int_to_bytes(len(auth_msg)))
    s.sendall(auth_msg)
    sig_len = int.from_bytes(read_bytes(s, 8), "big")
    print(f"[DEBUG] Signed auth message length received: {sig_len}")
    signed_auth_msg = read_bytes(s, sig_len)

    cert_len = int.from_bytes(read_bytes(s, 8), "big")
    print(f"[DEBUG] Server certificate length received: {cert_len}")
    server_cert_pem = read_bytes(s, cert_len)
    print(f"[DEBUG] Received server certificate ({len(server_cert_pem)} bytes)")

    with open("source/auth/cacsertificate.crt", "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())
    ca_pubkey = ca_cert.public_key()
    server_cert = x509.load_pem_x509_certificate(server_cert_pem)

    try:
        ca_pubkey.verify(
            server_cert.signature,
            server_cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            server_cert.signature_hash_algorithm,
        )
    except Exception as e:
        print("Server certificate verification failed:", e)
        s.sendall(convert_int_to_bytes(2))
        s.close()
        exit()

    server_pubkey = server_cert.public_key()
    try:
        server_pubkey.verify(
            signed_auth_msg,
            auth_msg,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        print("Authentication handshake succeeded.")
    except Exception as e:
        print("Authentication handshake failed:", e)
        s.sendall(convert_int_to_bytes(2))
        s.close()
        exit()

    second_challenge = secrets.token_bytes(32)
    print(f"[DEBUG] Sending second challenge length: {len(second_challenge)}")
    s.sendall(convert_int_to_bytes(len(second_challenge)))
    s.sendall(second_challenge)

    sig2_len = int.from_bytes(read_bytes(s, 8), "big")
    print(f"[DEBUG] Signed second challenge length received: {sig2_len}")
    signed_second_challenge = read_bytes(s, sig2_len)

    try:
        server_pubkey.verify(
            signed_second_challenge,
            second_challenge,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        print("Second challenge signature verification succeeded.")
    except Exception as e:
        print("Second challenge signature verification failed:", e)
        s.sendall(convert_int_to_bytes(2))
        s.close()
        exit()

    return server_cert

    


def convert_int_to_bytes(x):
    return x.to_bytes(8, "big")

def read_bytes(sock, length):
    buf = []
    r = 0
    while r < length:
        data = sock.recv(min(length - r, 1024))
        if not data:
            raise Exception("Socket connection broken")
        buf.append(data)
        r += len(data)
    return b"".join(buf)

def receive_bytes_with_length(s):
    length_bytes = read_bytes(s, 8)
    length = int.from_bytes(length_bytes, "big")
    return read_bytes(s, length)


def verification(public_key, sig, databytes):
    try:
        public_key.verify(sig, databytes, padding.PKCS1v15(), hashes.SHA256())
        print("Verification Succeeds")
    except:
        print("Verification Fails")
        exit()

def main(args):
    port = int(args[0]) if len(args) > 0 else 4321
    address = args[1] if len(args) > 1 else "localhost"
    start_time = time.time()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.connect((address, port))
            print(f"Connected to server at {address}:{port}")

            cert = handshake(s)
            server_public_key = cert.public_key()

            while True:
                filename = input("Enter a filename to send (enter -1 to exit):").strip()
                while filename != "-1" and (not pathlib.Path(filename).is_file()):
                    filename = input("Invalid filename. Please try again:").strip()
                if filename == "-1":
                    s.sendall(convert_int_to_bytes(2))
                    break
                filename_bytes = bytes(filename, encoding="utf8")
                s.sendall(convert_int_to_bytes(0))
                s.sendall(convert_int_to_bytes(len(filename_bytes)))
                s.sendall(filename_bytes)
                with open(filename, "rb") as f:
                    file_data = f.read()

                encrypted_chunks = []
                for i in range(0, len(file_data), MAX_CHUNK_SIZE):
                    chunk = file_data[i : i + MAX_CHUNK_SIZE]
                    encrypted_chunk = server_public_key.encrypt(
                        chunk,
                        padding.PKCS1v15()
                    )
                    encrypted_chunks.append(encrypted_chunk)

                    encrypted_file = b"".join(encrypted_chunks)

                print("[DEBUG] Sending encrypted file data")
                s.sendall((1).to_bytes(8, "big"))
                s.sendall(len(encrypted_file).to_bytes(8, "big"))
                s.sendall(encrypted_file)
                print("[DEBUG] Finished sending encrypted file data")

            s.sendall((2).to_bytes(8, "big"))
            print("Closing connection...")

            end_time = time.time()
            print(f"Program took {end_time - start_time}s to run.")

    except Exception as e:
        print(e)

if __name__ == "__main__":
    main(sys.argv[1:])