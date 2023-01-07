from game import Deck, Card, Comunication as com
import sys
import socket
import json
from cryptographyc_operations import gen_asym_key, my_asymmetric, my_symmetric, CC
from ast import literal_eval

class Caller:
    def __init__(self, port):
        #Generate asymetric key
        self.private_key, self.public_key = gen_asym_key.generate_asym_key()
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM) 
        self.socket.connect(("127.0.0.1", port))
        self.authentication()
        self.deck = Deck.Deck(100)

    def run(self):
        self.menu_message()
        self.execute_actions()
        self.socket.close()

    def execute_actions(self): 
        message = {"Command": "game", "card": [], "deck": [], "type": "c", "init": False, "numbers": [], "start" : False, 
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
                
                #Gerar deck aleatório, mantendo uma cópia que não vai ser encriptada
                deck = Deck.Deck(100)
                deck.randomDeck(message["numbers"])
                self.deck.deck = deck.deck

                #Criar chave simetrica
                self.symmetric_key = my_symmetric.create_key()

                #Encriptar o deck com a chave simetrica
                deck.deck = self.encrypt_deck(deck.deck, self.symmetric_key)

                #Testar o desencriptar, isto é apenas útil para outras classes, mas aqui já serve para testar
                # deck.deck = self.decrypt_deck(deck.deck, self.symmetric_key)
                # print("Depois da desencriptação:", deck.deck)

                #Enviar o novo deck encriptado
                message["op"] = 2
                message["deck"] = repr(deck.deck)

                message = self.msg_exg(message)
                self.improved_print("3", message['deck'])
                self.improved_print("3", self.deck.deck)
                

            if line[0] =="3":
                if message["deck"] ==[]:
                    print("\nYou must create a deck first\n")
                    self.menu_message()
                    continue
                #Mandar a mensagem de start para que o servidor para de receber cartões novos e começo a pedi-los
                message["start"] = True
                message["op"] = 3
                print("\nThe game has started...\n\n")
                message = self.msg_exg(message)
            if line[0] == "4":
                if message["deck"] ==[]:
                    print("\n The deck isn't available yet!\n")
                    self.menu_message()
                    continue
                self.improved_print("3", self.deck)
            if line[0] == "5":
                msg_data = {"Command": "get audit log"}
                self.msg_exg(msg_data)
            if line[0] == "6":
                msg_data = {"Command": "get users list"}
                self.msg_exg(msg_data)
            self.menu_message()

    def msg_exg(self, message):        
        #send
        message_bytes = json.dumps( message ).encode( "UTF-8" )
        signature = my_asymmetric.sign_message(message_bytes, self.private_key)
        com.send_msg(self.socket, json.dumps( {"data": message, "digest": repr(signature) } ).encode("UTF-8"))
        #receive
        data = com.receive_message(self.socket)
        #verify signature
        content = json.dumps(data["data"]).encode("UTF-8")
        print(data['digest'])
        valid_signature = my_asymmetric.verify_signiture(self.server_key, content, literal_eval(data["digest"]))
        print(valid_signature)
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
                print("|{:4}  |{:4}  |{:4}  |{:4}  |{:4}  |{:4}  |{:4}  |".format(
                    data[k*7], data[k*7+1], data[k*7+2], data[k*7+3], data[k*7+4], data[k*7+5], data[k*7+6]))
            print("+================================================+\n\n")
        if op == "2":
            print("\n A minha carta :\n\n")
            print("+==================================+")
            for k in range(5):
                print("|{:4}  |{:4}  |{:4}  |{:4}  |{:4}  |".format(data[k*5], data[k*5+1], data[k*5+2], data[k*5+3], data[k*5+4]))
            print("+==================================+\n\n")
        if op == "3":
            print("\n O meu deck :\n\n")
            print("+======================================================================+")
            for k in range(10):
                print("|{:4}  |{:4}  |{:4}  |{:4}  |{:4}  |{:4}  |{:4}  |{:4}  |{:4}  |{:4}  |".format( 
                    data[k*10],data[k*10+1],data[k*10+2],data[k*10+3],data[k*10+4],
                    data[k*10+5],data[k*10+6],data[k*10+7],data[k*10+8],data[k*10+9]))
            print("+======================================================================+\n\n")


    def authentication(self):
        # Vou mandar uma mensagem com a minha public key assinada por mim
        # vou receber uma key do servidor, encriptada com a public que que lhe mandei
        # O único problema, como é que eu sei que vou realmente o sv a mandar e não um mitm
        pino = input("Insert card Authentication Pin: ")
        pin = "3247"
        session = CC.connect_to_cc(pin)
        cka_value = CC.send_certificate(session)

        # pubKey = session.findObjects([(PyKCS11.CKA_CLASS, PyKCS11.CKO_PUBLIC_KEY)])[0]

        #Tenho o certificado em bytes, vou envia-lo diretamente, as mensagens é que vou encriptar com a chave privada, ver o digest e enviar
        data = {'Command': 'Authentication', 'Certificate': cka_value, 'public_key': repr(self.public_key) }
        data_bytes = json.dumps(data).encode('UTF-8')
        signature = CC.sign(session, data_bytes)
        com.send_msg( self.socket, json.dumps( {'data': data, 'digest': repr(signature) } ).encode( 'UTF-8' ) )

        #Acreditando que a mensagem vem claramente do servidor e não de um mitm
        data = com.recv_msg( self.socket )
        data = json.loads( data.decode( 'UTF-8' ) )

        if 'Error' in data.keys():
            print(data['Error'])
            sys.exit(0)
        #print("key:", literal_eval(data["data"]["public_key"]), type(literal_eval(data["data"]["public_key"])))
        self.server_key = my_asymmetric.bytes_to_key(literal_eval(data["data"]["public_key"]))

    def encrypt_deck(self, deck, symetric_key):
        encrypted_deck = []
        for i in deck:
            encrypted_deck.append(my_symmetric.AES_Encrypt_Number(i, symetric_key))
        return encrypted_deck
        #Para desencriptar:
        # num = my_symmetric.AES_Decrypt_Number(numbytes, symetric_key)

    def decrypt_deck(self, deck, symetric_key):
        decrypted_deck = []
        for i in deck:
            decrypted_deck.append(my_symmetric.AES_Decrypt_Number(i, symetric_key))
        return decrypted_deck


def main():
    if len(sys.argv) != 2:
        print( "Usage: %s port" % (sys.argv[0]) )
        sys.exit(1)
    caller = Caller(int(sys.argv[1]))
    caller.run()
            
if __name__ == "__main__":
    main()