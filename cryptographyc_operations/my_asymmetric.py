from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography import exceptions as crypt_ex
from PyKCS11 import *


def generate_key_pair():
    private_key = rsa.generate_private_key(

        public_exponent=65537,
        key_size=2048,
    )
    priv = private_key.private_bytes(

        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(b'mypassword')
    )
    pub = private_key.public_key().public_bytes(

        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return (private_key, pub)


def encrypt(data, key):

    #key_obj = serialization.load_pem_public_key(key)
    return key.encrypt(
        data,
        PKCS1v15()
    )

def sign_message(message: bytes, key: bytes):
    #message = b"A message I want to sign"
    return key.sign(
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

def verify_signiture(key, message, signature):
    #print("m", type(message), " sig", type(signature))
    try:
        key.verify(
            signature,
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
    except crypt_ex.InvalidSignature:
        print("m", message, " sig", signature)
        return False
    return True


def bytes_to_key(key_bytes):
    #print(key_bytes)
    public_key = serialization.load_pem_public_key(
        key_bytes
    )
    return public_key

def decrypt(data, key):
    return key.decrypt(
        data,
        PKCS1v15()
    )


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

    #print(data.decode())