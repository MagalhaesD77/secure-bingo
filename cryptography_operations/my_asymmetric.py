import argparse
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography import exceptions as crypt_ex


def encrypt_msg(message, key):

    key_obj = serialization.load_pem_public_key(key)
    return key_obj.encrypt(
        message,
        PKCS1v15()
    )

def sign_msg(message, key):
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

def encrypt(file_name, encrypted_name, key_file_name):

    public_key = None
    with open(key_file_name, "rb") as key_file:

        public_key = serialization.load_pem_public_key(
            key_file.read()
        )
    
    files_text = open(file_name, 'rb')
    message = files_text.read()
    files_text.close()
    #message = b"encrypted data"
    ciphered_text = public_key.encrypt(

        message,
        PKCS1v15()
    )
    filestore = open(encrypted_name, 'wb')
    filestore.write(ciphered_text)
    filestore.close()


def bytes_to_key(key_bytes):
    #print(key_bytes)
    with open("pub.pem", "rb") as key_file:
        public_key = serialization.load_pem_public_key(
            key_file.read()
        )
    return public_key

def decrypt(message, key):
    return key.decrypt(
        message,
        PKCS1v15()
    )

def old_decrypt(encrypted_file_name, file_name, key_file_name):

    with open(key_file_name, "rb") as key_file:

        private_key = serialization.load_pem_private_key(
            key_file.read(),
            password=b'mypassword',
        )

    files_text = open(encrypted_file_name, 'rb')
    message = files_text.read()
    files_text.close()
    #message = b"encrypted data"
    deciphered_text = private_key.decrypt(
        message,
        PKCS1v15()
    )
    filestore = open(file_name, 'wb')
    filestore.write(deciphered_text)
    filestore.close()



if __name__ == "__main__":
    parser = argparse.ArgumentParser("Sifrador - Descifrador de ficheiros")
    parser.add_argument('in_file', help='input and output file')
    parser.add_argument('out_file', help='input and output file')
    parser.add_argument('key_file', help='file name of the key')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('-e', help='encrypt a file', required=False, action='store_true')
    mode.add_argument('-d', help='decrypt a file', required=False, action='store_true')
    
    args = parser.parse_args()
    print(args)
    if args.e:
        encrypt(args.in_file, args.out_file, args.key_file)
    if args.d:
        decrypt(args.in_file, args.out_file, args.key_file)