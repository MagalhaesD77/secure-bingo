from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
import argparse


def test(size):
    private_key = rsa.generate_private_key(

        public_exponent=65537,
        key_size=size,
    )

    pem = private_key.private_bytes(

        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(b'mypassword')
    )
    file_pk_private = open("priv.pem", 'wb')
    file_pk_private.write(pem)
    file_pk_private.close()

    pem = private_key.public_key().public_bytes(

        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    file_pk_public = open("pub.pem", 'wb')
    file_pk_public.write(pem)
    file_pk_public.close() 

    

if __name__ == "__main__":
    
    parser = argparse.ArgumentParser("Sifrador - Descifrador de ficheiros")
    parser.add_argument('-s', type=int, help='size of the key')
    args = parser.parse_args()
    test(args.s)
