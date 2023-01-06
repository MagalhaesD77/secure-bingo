import json
import os
import socket
import json

from Deck import Deck
from cryptography_operations import my_asymmetric

def send_mensage_encrypted( dst, msg, key ):
    length = len(msg).to_bytes( 4, 'big' )# 4-byte integer, network byte order (Big Endian)
    dst.send( length )
    m = my_asymmetric.encrypt_msg(msg, key)
    print(m, type(m))
    dst.send( m )

def send_msg( dst, msg ):
    length = len(msg).to_bytes( 4, 'big' )# 4-byte integer, network byte order (Big Endian)
    dst.send( length )
    dst.send( msg )

def exact_recv( src, length ):
    data = bytearray( 0 )

    while len(data) != length:
        more_data = src.recv( length - len(data) )
        if len(more_data) == 0: # End-of-File
            return None
        data.extend( more_data )
    return data

def receiv_message_encrypted( src ):
    data = exact_recv( src, 4 ) # 4-byte integer, network byte order (Big Endian)
    if data == None:
        return None

    length = int.from_bytes( data, 'big' )
    encrypted_message = exact_recv( src, length )
    return my_asymmetric.decrypt( encrypted_message )

def recv_msg( src ):
    data = exact_recv( src, 4 ) # 4-byte integer, network byte order (Big Endian)
    if data == None:
        return None

    length = int.from_bytes( data, 'big' )
    return exact_recv( src, length )

def send_key(conn, key):
    data = {'command': 'keys', 'key': key.__repr__() }
    message = json.dumps(data).encode('UTF-8')
    length = len(message).to_bytes( 4, 'big' )
    print("sending key")
    conn.send( length )
    conn.send( message )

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



def encript_message( data, public_key ):
    #gerar chave simétrica
    key = create_key()

    #Encriptar mensagem com a chave simetrica
    crypto_data = AES_Encrypt(data, key)

    #Encriptar chave simétrica com public key
    print(key)
    crypto_key = RSA_Encrypt(key, public_key)

    #Retornar ambas
    return crypto_data, crypto_key
