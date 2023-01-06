from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
import argparse


def generate_asym_key():
    private_key = rsa.generate_private_key(

        public_exponent=65537,
        key_size=2048,
    )

    priv = private_key.private_bytes(

        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(b'mypassword')
    )
    file_pk_private = open("priv.pem", 'wb')
    file_pk_private.write(priv)
    file_pk_private.close()

    pub = private_key.public_key().public_bytes(

        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    file_pk_public = open("pub.pem", 'wb')
    file_pk_public.write(pub)
    file_pk_public.close() 

    return (private_key, pub)
