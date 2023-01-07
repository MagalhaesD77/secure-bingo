import json
import os
import socket
import json
from cryptographyc_operations import my_asymmetric, my_symmetric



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

def recv_msg( src ):
    data = exact_recv( src, 4 ) # 4-byte integer, network byte order (Big Endian)
    if data == None:
        return None
    length = int.from_bytes( data, 'big' )
    return exact_recv(src, length)

def receive_message( src ):
    data = exact_recv( src, 4 ) # 4-byte integer, network byte order (Big Endian)
    if data == None:
        return None
    length = int.from_bytes( data, 'big' )
    return json.loads( exact_recv(src, length).decode( "UTF-8" ) )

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


def encrypt_sign_and_send_message(conn, message, encrypt_key, signing_key):
    print("m", message, "k", encrypt_key)
    #create symmetric key
    key = my_symmetric.create_key()
    #encrypt message
    cryptogram = my_symmetric.encrypt_message(message, key)
    #cipher key (hybrid cypher)
    ciphered_key = my_asymmetric.encrypt(key, encrypt_key)
    tudo = {"message": repr(cryptogram), "key": repr(ciphered_key)}
    tudo_bytes = json.dumps(tudo).encode('UTF-8')
    #sign
    signature = my_asymmetric.sign_message(tudo_bytes, signing_key)
    para_ir = json.dumps( {"data": tudo, "digest": repr(signature)} ).encode('UTF-8')
    #send
    send_msg(conn, para_ir)