import json
import os
import socket
import json
from cryptographyc_operations import my_asymmetric, my_symmetric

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
    return exact_recv( src, length )

def recv_msg( src ):
    data = exact_recv( src, 4 ) # 4-byte integer, network byte order (Big Endian)
    if data == None:
        return None

    length = int.from_bytes( data, 'big' )
    return exact_recv( src, length )

def send_key(conn, key):
    data = {'command': 'keys', 'key': repr(key) }
    message = json.dumps(data).encode('UTF-8')
    length = len(message).to_bytes( 4, 'big' )
    print("sending key")
    conn.send( length )
    conn.send( message )

def encript_message( data, public_key ):
    #gerar chave simétrica
    key = my_symmetric.create_key()

    #Encriptar mensagem com a chave simetrica
    crypto_data = my_symmetric.AES_Encrypt(data, key)

    #Encriptar chave simétrica com public key
    print(key)
    crypto_key = my_symmetric.RSA_Encrypt(key, public_key)

    #Retornar ambas
    return crypto_data, crypto_key


def encrypt_and_sign_message():
    
    pass