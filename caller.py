from Deck import Deck
from Card  import Card
import sys
import socket
import json
import Comunication as com
import time
from cryptography_operations import gen_asym_key, my_asymmetric, my_symmetric
from CC import *

class Caller:
    def __init__(self, port):
        #Generate asymetric key
        self.private_key, self.public_key = gen_asym_key.generate_asym_key()
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM) 
        self.socket.connect(("127.0.0.1", port))

    def run(self):
        self.menu_message()
        #send key to playing area
        com.send_key(self.socket, self.public_key)
        self.execute_actions()
        self.socket.close()

    def execute_actions(self): 
        message = {"command": "game", "card": [], "deck": [], "type": "c", "init": False, "numbers": [], "start" : False, 
                    "op": 0, "win": False, "play": False}
    
        for line in sys.stdin:
            if line[0]=="0":
                print("Terminar sessão...")
                sys.exit(0)
            if line[0] == "1":
                if message["init"] :
                    print("\n You can only initialize the game once!\n")
                    self.menu_message()
                    continue
                message["op"] = 1
                message["init"] = True
                message = self.msg_exg(message)
                self.improved_print("1",message["numbers"])
            if line[0] == "2":
                if not message["init"]:
                    print("\n You didn't initialized the game!\n")
                    self.menu_message()
                    continue
                # deck = Deck(len(message['numbers']))
                deck = Deck(100)
                deck.randomDeck(message["numbers"])
                message["op"] = 2
                if len( message ["deck"] ) == 0:
                    message["deck"] += deck.deck
                else:
                    message["deck"] = deck.deck
                message = self.msg_exg(message)
                self.improved_print("3",message["deck"])
                symmetric_key = my_symmetric.create_key()
                # Encriptar o deck utilizando single block (O que fucking é isso?)
                for n in deck.deck:
                    print(n)

            if line[0] =="3":
                if message["deck"] ==[]:
                    print("\nYou must create a deck first\n")
                    self.menu_message()
                    continue
                message["start"] = True
                message["op"] = 3
                print("\nThe game has started...\n\n")
                message = self.msg_exg(message)
            if line[0] == "4":
                if message["deck"] ==[]:
                    print("\n The deck isn't available yet!\n")
                    self.menu_message()
                    continue
                self.improved_print("3", message["deck"])
            if line[0] == "5":
                message = {"command": "get audit log"}
                self.msg_exg(message)
            if line[0] == "6":
                message = {"command": "get users list"}
                self.msg_exg(message)
            self.menu_message()

    def msg_exg(self, message):        
        message_bytes = json.dumps( message ).encode( "UTF-8" )
        signature = my_asymmetric.sign_msg(message_bytes, self.private_key)
        com.send_msg(self.socket, json.dumps( {"data": message, "digest": repr(signature) } ).encode("UTF-8"))
        # data_encrypted = com.receiv_message_encrypted( s )
        # print(data_encrypted, private_key)
        # data = my_asymmetric.decrypt(data_encrypted, private_key)
        data = com.recv_msg(self.socket)
        data = json.loads( data.decode( "UTF-8" ) ) 
        return data

    def menu_message(self):
        print("1 : Get the available numbers\n" + 
            "2 : Chose a Deck(you can change the deck as may times as you wish)\n" + 
            "3 : begin\n" + 
            "4 : Print the deck\n" +
            "5 : Get_user_list\n" + 
            "6 : Get_audit_log\n" + 
            "0 : quit")

    def improved_print(self, op, data):
        if op == "1":
            print("\n Numeros disponiveis:\n\n")
            print("+================================================+")
            for k in range(15):
                print("|%4s  |%4s  |%4s  |%4s  |%4s  |%4s  |%4s  |".format(
                    data[k*7], data[k*7+1], data[k*7+2], data[k*7+3], data[k*7+4], data[k*7+5], data[k*7+6]))
            print("+================================================+\n\n")
        if op == "2":
            print("\n A minha carta :\n\n")
            print("+==================================+")
            for k in range(5):
                print("|%4s  |%4s  |%4s  |%4s  |%4s  |".format(data[k*5], data[k*5+1], data[k*5+2], data[k*5+3], data[k*5+4]))
            print("+==================================+\n\n")
        if op == "3":
            print("\n O meu deck :\n\n")
            print("+======================================================================+")
            for k in range(10):
                print("|%4s  |%4s  |%4s  |%4s  |%4s  |%4s  |%4s  |%4s  |%4s  |%4s  |".format( 
                    data[k*10],data[k*10+1],data[k*10+2],data[k*10+3],data[k*10+4],
                    data[k*10+5],data[k*10+6],data[k*10+7],data[k*10+8],data[k*10+9]))
            print("+======================================================================+\n\n")


    def authentication(self):
        #Consigo assinar com a private key e verificar assinaturas com a public key, apenas isso

        # Vou mandar uma mensagem com a minha public key assinada por mim
        # vou receber uma key do servidor, encriptada com a public que que lhe mandei
        # O único problema, como é que eu sei que vou realmente o sv a mandar e não um mitm
        pin = input("Insert card Authentication Pin: ")
        session = connect_to_cc(pin)
        cka_value = send_certificate(session)

        pubKey = session.findObjects([(PyKCS11.CKA_CLASS, PyKCS11.CKO_PUBLIC_KEY)])[0]


        #Tenho o certificado em bytes, vou envia-lo diretamente, as mensagens é que vou encriptar com a chave privada, ver o digest e enviar
        data = {'Command': 'Authentication', 'Certificate': cka_value}
        com.send_msg( self.socket, json.dumps( data ).encode( 'UTF-8' ) )

        #Acreditando que a mensagem vem claramente do servidor e não de um mitm
        data = com.recv_msg( self.socket )
        data = json.loads( data.decode( 'UTF-8' ) )

        # privKey = session.findObjects([(PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY)])[0]
        # decript_key = literal_eval(data["crypto_key"])

        # mechanism = Mechanism(PyKCS11.CKM_SHA1_RSA_PKCS, None)
        # decript_key = session.decrypt(privKey, decript_key)

        # print(decript_key)
        
        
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

        print("Mensagem:", data)

        message = msg_exg(s,message,None,"init",1)
        if 'Error' in message.keys():
            print(message['Error'])
            sys.exit(0)
        improvedPrint('1',message['numbers'])

def main():
    if len(sys.argv) != 2:
        print( "Usage: %s port" % (sys.argv[0]) )
        sys.exit(1)
    caller = Caller(int(sys.argv[1]))
    caller.run()
            
if __name__ == "__main__":
    main()