from ast import arg
import os
import argparse
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding, hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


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



def encrypt(filein_name, fileout_name):

    fileout = open(fileout_name, "wb")
    
    if mode != modes.ECB:
        iv = os.urandom(size)
        cipher = Cipher(algorithms.AES(key), modes.OFB(iv))
        fileout.write(iv)
    else:
        cipher = Cipher(algorithms.AES(key), mode())
    encryptor = cipher.encryptor()
    padder = padding.PKCS7(size*8).padder()

    ct = b''
    for block in read_in_chunks(filein_name, size):
        if len(block) == size:
            ct += encryptor.update(block)
        else:
            final_block = padder.update(block) + padder.finalize()
            ct += encryptor.update(final_block)
                

    ct += encryptor.finalize()
    fileout.write(ct)
    fileout.close()



def decrypt(filein_name, fileout_name):

    if mode != modes.ECB:
        iv = next(read_in_chunks(filein_name, size))
        print("iv", iv)
        cipher = Cipher(algorithms.AES(key), modes.OFB(iv))
    else:
        cipher = Cipher(algorithms.AES(key), mode())
    decryptor = cipher.decryptor()
    unpadder = padding.PKCS7(size*8).unpadder()

    decrypter_text = b''
    i = 0
    for block in read_in_chunks(filein_name, size):
        if i == 0:
            i = 1
            continue
        decrypter_text += decryptor.update(block)
    
    decrypter_text += decryptor.finalize()
    decrypter_text = unpadder.update(decrypter_text) + unpadder.finalize()
    #print(decrypter_text)

    fileout = open(fileout_name, "wb")
    fileout.write(decrypter_text)
    fileout.close()



if __name__ == "__main__":
    parser = argparse.ArgumentParser("Sifrador - Descifrador de ficheiros")
    parser.add_argument('in_file', help='input and output file')
    parser.add_argument('out_file', help='input and output file')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('-e', help='encrypt a file', required=False, action='store_true')
    mode.add_argument('-d', help='decrypt a file', required=False, action='store_true')
    parser.add_argument('-m', help='mode', required=False)
    parser.add_argument('-s', help='size of blocks', type=int, required=False)
    
    args = parser.parse_args()
    print(args)
    if args.s:
        size = args.s
        create_key()
    if args.m != False:
        if args.m == 'CFB':
            mode = modes.CFB
        elif args.m == 'OFB':
            mode = modes.OFB
        elif args.m == 'ECB':
            mode = modes.ECB
        elif args.m == 'CBC':
            mode = modes.CBC
    if args.e:
        encrypt(args.in_file, args.out_file)
    if args.d:
        decrypt(args.in_file, args.out_file)



