from Deck import Deck
from Card  import Card
import sys
import socket
import json
import Comunication as m
import time

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend as db
from cryptography.hazmat.primitives.hashes import SHA1, Hash
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography.hazmat.primitives import serialization
import PyKCS11
from cryptography import x509
import binascii
from cryptography.hazmat.primitives import hashes
from CC import connect_to_cc, send_certificate

# def AES_Encrypt(file):
#     key = os.urandom(32) #Colocar isto no main a seguir

#     file_bytes = open(file, 'rb').read()    #Ler ficheiro diretamente em bytes

#     # msg = msg_string.encode('utf-8')

#     #Padding
#     iv = os.urandom(16)
#     padder = padding.PKCS7(128).padder()

#     msg_padded = padder.update(file_bytes)
#     msg_padded += padder.finalize()

#     cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
#     encryptor = cipher.encryptor()
#     ct = encryptor.update(msg_padded) + encryptor.finalize()

#     f = open("encripted.bin", "wb")
#     f.write(iv + ct)

#     return (iv + ct, key)


def infoMsg():
    print("1 : Get the available numbers\n" + 
          "2 : Chose a Deck(you can change the deck as may times as you wish)\n" + 
          "3 : begin\n" + 
          "4 : Print the deck\n" +
          "0 : quit")


def msg_exg(s,message,data,type,op):
    if type == "card":
        if len( message ['card'] ) == 0:
            message['card'] += data
        else:
            message['card'] = data
        message['op'] = op
    if type =='init':
        message['init'] = True
        message['op'] = op
    if type == "play":
        message['op'] = op
    if type =='deck':
        if len( message ['deck'] ) == 0:
            message['deck'] += data
        else:
            message['deck'] = data
        message['op'] = op
    if type == "deck_print":
        message['op'] = op
    if type == 'start':
        message['start'] = True
        message['op'] = op
        print("\nThe game has started...\n\n")
    
    m.send_msg( s, json.dumps( message ).encode( 'UTF-8' ) )
    data = m.recv_msg( s )
    data = json.loads( data.decode( 'UTF-8' ) )
    return data

def improvedPrint(op,data):

    if op == '1':
        print("\n Numeros disponiveis:\n\n")
        print("+================================================+")
        for k in range(15):
            print("|%4s  |%4s  |%4s  |%4s  |%4s  |%4s  |%4s  |"%(data[k*7],data[k*7+1],data[k*7+2],data[k*7+3],data[k*7+4],data[k*7+5],data[k*7+6]))
        print("+================================================+\n\n")
    if op == '2':
        print("\n A minha carta :\n\n")
        print("+==================================+")
        for k in range(5):
            print("|%4s  |%4s  |%4s  |%4s  |%4s  |"%(data[k*5],data[k*5+1],data[k*5+2],data[k*5+3],data[k*5+4]))
        print("+==================================+\n\n")
    if op == '3':
        print("\n O meu deck :\n\n")
        print("+======================================================================+")
        for k in range(10):
            print("|%4s  |%4s  |%4s  |%4s  |%4s  |%4s  |%4s  |%4s  |%4s  |%4s  |"%(data[k*10],data[k*10+1],data[k*10+2],data[k*10+3],data[k*10+4],
            data[k*10+5],data[k*10+6],data[k*10+7],data[k*10+8],data[k*10+9]))
        print("+======================================================================+\n\n")

   
def coisas(pin, username):
    message = {'card':[] , 'deck': [], 'type': 'c', 'init': False, 'numbers' : [],'start' : False , 'op' : 0, 'win':False , 'play' : False}
    key = None
    
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.connect( ( '127.0.0.1', int(sys.argv[1]) ) )
        #Preciso de me autenticar ao servidor
        infoMsg()
        for line in sys.stdin:
            if line[0]=='0':
                print("Terminar sessão...")
                sys.exit(0)
            if line[0] == '1':
                if message['init'] :
                    print("\n You can only initialize the game once!\n")
                    infoMsg()
                    continue

                session = connect_to_cc(pin)
                cka_value = send_certificate(session)

                #Tenho o certificado em bytes, vou envia-lo diretamente, as mensagens é que vou encriptar com a chave privada, ver o digest e enviar
                data = {'Method': 'Authentication', 'Certificate': cka_value}
                m.send_msg( s, json.dumps( data ).encode( 'UTF-8' ) )
                data = m.recv_msg( s )
                data = json.loads( data.decode( 'UTF-8' ) )
                
                if 'Error' in data.keys():
                    print(data['Error'])
                    sys.exit(0)

                print(data)
                sys.exit(0)
                #Pedir e receber os números
                message = msg_exg(s,message,None,"init",1)
                if 'Error' in message.keys():
                    print(message['Error'])
                    sys.exit(0)
                improvedPrint('1',message['numbers'])

            if line[:-1] == '2':
                if not message['init'] :
                    print("\n You didn't initialized the game!\n")
                    infoMsg()
                    continue
                deck = Deck(len(message['numbers']))
                deck.randomDeck(message['numbers'])
                message = msg_exg(s,message,deck.deck,"deck",2)
                improvedPrint('3',message['deck'])
            if line[:-1] =='3':
                if message['deck'] ==[]:
                    print("\nYou must create a deck first\n")
                    infoMsg()
                    continue
                # key = os.urandom(32) #Colocar isto no main a seguir
                message = msg_exg(s,message,None,"start",3)
            if line[0] == '4':
                if message['deck'] ==[] :
                    print("\n The deck isn't available yet!\n")
                    infoMsg()
                    continue
                improvedPrint('3',message['deck'])
            infoMsg()

def main():
    if len(sys.argv) != 2:
        print( 'Usage: %s port' % (sys.argv[0]) )
        sys.exit( 1 )
    pin = input("Insert card Authentication Pin: ")
    username = "username"
    coisas(pin, username)
            
if __name__ == '__main__':
    main()