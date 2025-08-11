import pathlib
import socket
import sys
import time
from datetime import datetime
import secrets
import traceback
from signal import signal, SIGINT
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.backends import default_backend
cipher = None
RECV_DIR = pathlib.Path("recv_files")
def send(s, data: bytes):
    s.sendall(len(data).to_bytes(8, "big"))
    s.sendall(data)
def getdata():
    with open("source/auth/server_signed.crt", "rb") as cert_file:
        cert_data = cert_file.read()
        cert = x509.load_pem_x509_certificate(cert_data, default_backend())
    with open("source/auth/server_private_key.pem", "rb") as key_file:
        private_key = serialization.load_pem_private_key(
            key_file.read(), password=None, backend=default_backend()
        )
    return cert, private_key

def handle_handshake(client_socket, cert, private_key):
    print("[DEBUG] MODE 3: Authentication handshake starting")
    
    # First handshake message
    auth_len = convert_bytes_to_int(read_bytes(client_socket, 8))
    print(f"[DEBUG] Received auth message length: {auth_len}")
    auth_msg = read_bytes(client_socket, auth_len)
    print("[DEBUG] Received auth message")

    sig = private_key.sign(
        auth_msg,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256(),
    )

    print(f"[DEBUG] Sending signed auth message ({len(sig)} bytes)")
    send(client_socket, sig) 
    cert_bytes = cert.public_bytes(serialization.Encoding.PEM)
    print(f"[DEBUG] Sending server certificate ({len(cert_bytes)} bytes)")
    send(client_socket, cert_bytes)
    print("[DEBUG] Waiting for second challenge length")
    challenge_len = convert_bytes_to_int(read_bytes(client_socket, 8))
    print(f"[DEBUG] Second challenge length: {challenge_len}")
    challenge = read_bytes(client_socket, challenge_len)
    print("[DEBUG] Received second challenge from client")
    challenge_sig = private_key.sign(
        challenge,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256(),
    )
    print(f"[DEBUG] Sending signed second challenge ({len(challenge_sig)} bytes)")
    send(client_socket, challenge_sig)
    
def convert_int_to_bytes(x):
    """
    Convenience function to convert Python integers to a length-8 byte representation
    """
    return x.to_bytes(8, "big")


def convert_bytes_to_int(xbytes):
    """
    Convenience function to convert byte value to integer value
    """
    return int.from_bytes(xbytes, "big")


def read_bytes(socket, length):
    """
    Reads the specified length of bytes from the given socket and returns a bytestring
    """
    buffer = []
    bytes_received = 0
    while bytes_received < length:
        data = socket.recv(min(length - bytes_received, 1024))
        if not data:
            raise Exception("Socket connection broken")
        buffer.append(data)
        bytes_received += len(data)

    return b"".join(buffer)


def main(args):
    global cipher
    port = int(args[0]) if len(args) > 0 else 4321
    address = args[1] if len(args) > 1 else "localhost"
    RECV_DIR.mkdir(exist_ok=True)

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((address, port))
            s.listen()
            print(f"Server listening on {address}:{port} ...")

            client_socket, client_address = s.accept()
            print(f"Accepted connection from {client_address}")
            with client_socket:
                filename = None
                cert, private_key = getdata()
                while True:
                    print("Waiting to read MODE from client...")
                    mode_bytes = read_bytes(client_socket, 8)
                    mode = convert_bytes_to_int(mode_bytes)
                    print(f"[DEBUG] Received MODE {mode} from client")
                    match mode:
                        case 0:
                            # If the packet is for transferring the filename
                            print("Receiving file...")
                            filename_len = convert_bytes_to_int(
                                read_bytes(client_socket, 8)
                            )
                            filename = read_bytes(
                                client_socket, filename_len
                            ).decode("utf-8")
                            # print(filename)
                        case 1:
                            # If the packet is for transferring a chunk of the file
                            start_time = time.time()

                            file_len = convert_bytes_to_int(
                                read_bytes(client_socket, 8)
                            )
                            file_data = read_bytes(client_socket, file_len)
                            # print(file_data)
                            if cipher:
                                print("[DEBUG] Decrypting file chunk...")
                                file_data = cipher.decrypt(file_data)

                            filename = "recv_" + filename.split("/")[-1]

                            # Write the file with 'recv_' prefix
                            with open(
                                f"recv_files/{filename}", mode="ab"
                            ) as fp:
                                fp.write(file_data)
                            print(
                                f"Finished receiving file in {(time.time() - start_time)}s!"
                            )
                        case 2:
                            # Close the connection
                            # Python context used here so no need to explicitly close the socket
                            print("Closing connection...")
                            s.close()
                            break
                        case 3:
                            handle_handshake(client_socket, cert, private_key)
                        case 4:                     
                            print("[DEBUG] MODE 4: receiving encrypted symmetric key")
                            esym_len = convert_bytes_to_int(read_bytes(client_socket, 8))
                            esym = read_bytes(client_socket, esym_len)
                            symkey = private_key.decrypt(
                                esym,
                                padding.OAEP(
                                    mgf=padding.MGF1(hashes.SHA256()),
                                    algorithm=hashes.SHA256(),
                                    label=None
                                )
                            )
                            cipher = Fernet(symkey)
                            print("[DEBUG] Symmetric key received and decrypted; ready for file transfers")



    except Exception as e:
        print(e)
        s.close()

def handler(signal_received, frame):
    print('SIGINT or CTRL-C detected. Exiting gracefully')
    exit(0)
    
if __name__ == "__main__":
    signal(SIGINT, handler)
    main(sys.argv[1:])
