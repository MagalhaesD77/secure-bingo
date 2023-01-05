from Deck import Deck
from Card  import Card
import sys
import socket
import json
import Comunication as com
import time
from cryptography_operations import gen_asym_key

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend as db
from cryptography.hazmat.primitives.hashes import SHA1, Hash
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography.hazmat.primitives import serialization
import PyKCS11
from cryptography import x509
import binascii
from cryptography.hazmat.primitives import hashes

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
    
    com.send_msg( s, json.dumps( message ).encode( 'UTF-8' ) )
    data = com.recv_msg( s )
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

   
def coisas(username):
    message = {'card':[] , 'deck': [], 'type': 'c', 'init': False, 'numbers' : [],'start' : False , 'op' : 0, 'win':False , 'play' : False}
    key = None
    
    #Generate asymetric key
    private_key, public_key = gen_asym_key.generate_asym_key()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.connect( ( '127.0.0.1', int(sys.argv[1]) ) )
        #Preciso de me autenticar ao servidor
        infoMsg()
        #send key to playing area
        com.send_key(s, public_key)
        for line in sys.stdin:
            if line[0]=='0':
                print("Terminar sessão...")
                sys.exit(0)
            if line[0] == '1':
                if message['init'] :
                    print("\n You can only initialize the game once!\n")
                    infoMsg()
                    continue

                pkcs11 = PyKCS11.PyKCS11Lib()
                lib = '/usr/lib/x86_64-linux-gnu/pkcs11/opensc-pkcs11.so'
                pkcs11.load(lib)
                slots = pkcs11.getSlotList(tokenPresent=True)
                # print("slots:", slots)
                slot = slots[0]    #Aqui tenho de ver uma forma de escolher o cc sem ser hard coded

                #Ligar-me à sessão do cc
                session = pkcs11.openSession(slot)
                session.login('3247')
                    
                #Preciso de me autenticar, para já vou experimentar com as chaves dos ficheiros
                # certificado = b"Isto deveria ser o certificado"   #Aqui tenho de arranjar forma de aceder ao cert do cartão de cidadão

                cert = session.findObjects([(PyKCS11.CKA_CLASS, PyKCS11.CKO_CERTIFICATE)])[0]
                cka_value, cka_id = session.getAttributeValue(cert, [PyKCS11.CKA_VALUE, PyKCS11.CKA_ID])
                cert_der = bytes(cka_value)

                certificado = x509.load_der_x509_certificate(cert_der)
                client_public_key = certificado.public_bytes(encoding=serialization.Encoding.PEM)
                # print(client_public_key)

                #Tenho o certificado em bytes, vou envia-lo diretamente, as mensagens é que vou encriptar com a chave privada, ver o digest e enviar
                data = {'Method': 'Authentication', 'Certificate': cka_value}
                m.send_msg( s, json.dumps( data ).encode( 'UTF-8' ) )
                data = m.recv_msg( s )
                data = json.loads( data.decode( 'UTF-8' ) )
                print(data)
                sys.exit(0)


                #Para obter o certificado apenas é necessário:
                # certificado = x509.load_der_x509_certificate(cert_der)

                # certificado.public_key = session.findObjects([(PyKCS11.CKA_CLASS, PyKCS11.CKO_PUBLIC_KEY)])[0]
                # print(certificado.fingerprint(hashes.SHA256()))
                # print(certificado.fingerprint())


                # cert_obj = session.findObjects([
                #   (PyKCS11.CKA_CLASS, PyKCS11.CKO_CERTIFICATE),
                #   (PyKCS11.CKA_LABEL, 'CITIZEN AUTHENTICATION CERTIFICATE')
                #   ])[0]
                # certificado = bytes(cert_obj.to_dict()['CKA_VALUE'])
                # print(certificado)

                # mechanism = PyKCS11.Mechanism(PyKCS11.CKM_SHA1_RSA_PKCS, None)

                #Mais uma vez estou a utilizar uma private key random, mas preciso de utilizar a do cartão de cidadão
                # private_key = session.findObjects(priv_search_tmpl)[0]

                # Neste caso vou precisar de assinar o certificado do cc com a private key do cc
                # privKey = session.findObjects([(PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY)])[0]
                # pubKey = session.findObjects([(PyKCS11.CKA_CLASS, PyKCS11.CKO_PUBLIC_KEY)])[0]

                # signature = bytes(session.sign(privKey, certificado, mechanism))
                # print("\nsignature: {}".format(signature))

                
                
                # cert_data = binascii.hexlify(signature)
                # print("signature: ", cert_data)

                #Mais uma vez cc
                # pubKey = privKey.public_key()

                # result = session.verify(pubKey, cert_der, signature, mechanism)
                # print("\nVerified:", result)

                print("Sucesso")
                sys.exit(0)

                #isto depois tenho de repitir no lado do servidor para poder confirmar
                # result = session.verify(pubKey, binascii.unhexlify(certificado), signature, mechanism)
                # result = pubKey.verify(signature, digest, PKCS1v15(), SHA1())

                #Enviar uma mensagem com a signature, o digest e a pubkey
                # message = {'Method': 'Authentication', 'signature': signature, 'digest': digest, 'pubkey': pubKey}

                com.send_msg( s, json.dumps( message ).encode( 'UTF-8' ) )
                data = com.recv_msg( s )
                data = json.loads( data.decode( 'UTF-8' ) )
                if 'Error' in data.keys():
                    print(data['Error'])
                    sys.exit(0)

                #Pedir e receber os números
                message = msg_exg(s,message,None,"init",1)
                if 'Error' in message.keys():
                    print(message['Error'])
                    sys.exit(0)
                improvedPrint('1',message['numbers'])
            if line[:-1] == '2':
                if not message['init']:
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
                if message['deck'] ==[]:
                    print("\n The deck isn't available yet!\n")
                    infoMsg()
                    continue
                improvedPrint('3',message['deck'])
            infoMsg()

def main():
    if len(sys.argv) != 2:
        print( 'Usage: %s port' % (sys.argv[0]) )
        sys.exit( 1 )
    username = input("Insert your username")
    coisas(username)
            
if __name__ == '__main__':
    main()