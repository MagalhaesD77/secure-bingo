
import argparse
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15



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



def decrypt(encrypted_file_name, file_name, key_file_name):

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