from ast import arg
import os
import json
import string
import random
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding, hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from PyKCS11 import *


size = 16
def create_key():
    global key
    salt = b''
    kdf = PBKDF2HMAC(hashes.SHA256, size*2, salt, 1000000)
    key = kdf.derive(b"my great password")
    with open("key.pem", "wb") as key_file:
        key_file.write(key)

    #key = os.urandom(32)
    mode = modes.OFB

create_key()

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


def AES_Encrypt( data, key ):
    msg = json.dumps(data).encode("UTF-8")

    #Padding
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()

    msg_padded = padder.update(msg)
    msg_padded += padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ct = encryptor.update(msg_padded) + encryptor.finalize()
    return iv + ct

def AES_Decrypt(encripted_msg, key):
    #Creating decriptor
    size = 16
    iv = encripted_msg[0:size]
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    unpadder = padding.PKCS7(128).unpadder()
    encripted_msg = encripted_msg[size:]

    msg_padded = decryptor.update(encripted_msg) + decryptor.finalize()
    msg_bytes = unpadder.update(msg_padded) + unpadder.finalize()
    msg = msg_bytes.decode()
    return msg

#Asymetric encryption
def RSA_Encrypt( data, public_key):
    # client_public_key = literal_eval(public_key)

    # public_key = serialization.load_pem_public_key(
    #     client_public_key
    # )
    mechanism = Mechanism(PyKCS11.CKM_SHA1_RSA_PKCS, None)
    ciphereddata = public_key.encrypt(
        data,
        PKCS1v15()
    )

    return ciphereddata

def RSA_Decrypt( encripted_data, private_key ):
    # with open("private_key.key", "rb") as key_file:
    #     private_key = serialization.load_pem_private_key(
    #         key_file.read(),
    #         password=None,
        # )

    data = private_key.decrypt(
        encripted_data,
        PKCS1v15()
    )

    print(data.decode())


def AES_Encrypt_Number( number, key ):
    number_bytes = number.to_bytes(16, 'big')
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    encryptor = cipher.encryptor()
    encrypted_number_bytes = encryptor.update(number_bytes) + encryptor.finalize()
    return encrypted_number_bytes

def AES_Decrypt_Number( encrypted_number_bytes, key ):
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    decryptor = cipher.decryptor()
    decrypted_number_bytes = decryptor.update(encrypted_number_bytes) + decryptor.finalize()
    number = int.from_bytes(decrypted_number_bytes, 'big')
    return number