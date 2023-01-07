import os
import json
import string
import random
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding, hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from PyKCS11 import *


def read_in_chunks(file_name, chunk_size=16):
    """Lazy function (generator) to read a file piece by piece.
    Code found online"""

    file_object = open(file_name, "rb")
    while True:
        data = file_object.read(chunk_size)
        if not data:
            break
        yield data
    file_object.close()


def random_password():
    letters = string.ascii_letters
    digits = string.digits
    special_chars = string.punctuation

    alphabet = letters + digits + special_chars

    pwd_length = random.randint(10, 30)

    q_list = [random.choice(alphabet) for i in range(pwd_length)]
    pwd = "".join(q_list)
    return pwd


def create_key():
    size = 16
    salt = b''
    kdf = PBKDF2HMAC(hashes.SHA256, size*2, salt, 1000000)
    password = random_password()
    key = kdf.derive(password.encode())
    return key


def encrypt_message(message, key):

    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()

    msg_padded = padder.update(message)
    msg_padded += padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ct = encryptor.update(msg_padded) + encryptor.finalize()
    return iv + ct

def decrypt_message(message, key):
    #Creating decriptor
    iv = message[0:16]
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    unpadder = padding.PKCS7(128).unpadder()
    message = message[16:]

    msg_padded = decryptor.update(message) + decryptor.finalize()
    msg_bytes = unpadder.update(msg_padded) + unpadder.finalize()
    return msg_bytes.decode("UTF-8")

def AES_Encrypt_Number( number, key ):
    if not isinstance(number, bytes):
        number_bytes = number.to_bytes(16, 'big')
    else:
        number_bytes = number
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    encryptor = cipher.encryptor()
    encrypted_number_bytes = encryptor.update(number_bytes) + encryptor.finalize()
    return encrypted_number_bytes

def AES_Decrypt_Number( encrypted_number_bytes, key ):
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    decryptor = cipher.decryptor()
    decrypted_number_bytes = decryptor.update(encrypted_number_bytes) + decryptor.finalize()
    #Apenas posso fazer isto na última vez
    # number = int.from_bytes(decrypted_number_bytes, 'big')
    return decrypted_number_bytes