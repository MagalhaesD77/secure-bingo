from game import Deck, Log, Comunication as com
import sys
import socket
import json
import random
from cryptographyc_operations import my_asymmetric, my_symmetric, CitizenCard
from ast import literal_eval

class Caller:
    def __init__(self, port):
        #Generate asymetric key pair
        self.private_key, self.public_key = my_asymmetric.generate_key_pair()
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
                #Probabilidade de o caller cheatar de 10%
                if random.random() < 0.1:
                    print("I'm cheating")
                    if random.random() < 0.5:
                        print("Duplicated Number")
                        deck = Deck.Deck(100)
                        deck.randomDeck(message["numbers"])
                        num = random.choice(deck.deck[0:-1])
                        deck.deck[-1] = num
                    else:
                        print("Number not in range")
                        deck = Deck.Deck(100)
                        deck.randomDeck(message["numbers"])
                        deck.deck[-1] = 200

                else:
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
                self.improved_print("3", self.deck.deck)
                

            if line[0] =="3":
                if message["deck"] ==[]:
                    print("\nYou must create a deck first\n")
                    self.menu_message()
                    continue
                self.ask_everyone_public_key()

                #Mandar a mensagem de start para que o servidor para de receber cartões novos e começo a pedi-los
                message["start"] = True
                message["op"] = 3
                print("\nThe game has started...\n")
                data = self.msg_exg(message)

                #Receber as cartas do servidor e o deck encriptado
                all_cards_info = literal_eval(data['All_cards'])
                all_cards = {i: list(all_cards_info[i][0]) for i in all_cards_info.keys()}
                all_cards_signatures = {i: literal_eval(all_cards_info[i][1]) for i in all_cards_info.keys()}
                final_deck = literal_eval(data['final_deck'])


                #Enviar a mensagem com a minha symetric key
                data = com.receive_validate_and_decrypt_message( self.socket, self.server_key, self.private_key)
                data = {"symetric_key": repr(self.symmetric_key)}
                com.encrypt_sign_and_send_message(self.socket, data, self.server_key, self.private_key)

                #Receber todas as keys
                data = com.receive_validate_and_decrypt_message( self.socket, self.server_key, self.private_key)
                if data["Command"] == "Cheating":
                    print(data["Message"])
                    self.menu_message()
                    message = {"Command": "game", "card": [], "deck": [], "type": "c", "init": False, "numbers": [], "start" : False, 
                    "op": 0, "win": False, "play": False}
                    continue
                print(data)
                all_keys = literal_eval(data["all_keys"])

                #Verificar as cartas para ver se algum player cheatou, ou não assinou o cartão corretamente
                cheating_players = []
                for i in all_cards.keys():
                    if self.is_player_cheating(all_cards[i], all_cards_signatures[i], self.users_public_keys[i], message["numbers"]):
                        cheating_players.append(i)
                data = {"Cheating_Players": repr(cheating_players)}
                com.encrypt_sign_and_send_message(self.socket, data, self.server_key, self.private_key)

                #Desencriptar o deck com as chaves simétricas dos players
                order_key = sorted(all_keys.keys(), reverse=True)
                for i in order_key:
                    final_deck = self.decrypt_deck(final_deck, all_keys[i])

                #Converter de bytes para números
                final_deck = [int.from_bytes(i, 'big') for i in final_deck]

                
                #Verificar o cartao de cada jogador
                winners = dict()
                for i in all_cards.keys():
                    winners[i] = self.check_card(all_cards[i], final_deck)


                #Eliminar os jogadores que estavam a cheatar
                for i in cheating_players:
                    if i in winners.keys():
                        winners.pop(i)


                lst = [i for i in winners.values() if i != None]
                if len(lst) != 0:
                    val = min(lst)
                else:
                    val = None
                if val == None:
                    lst_winners = {"winners": "Caller was the winner"}
                    print("No winners :'(, so I won")
                else:
                    lst_winners = {i:val for i in winners.keys() if winners[i]==val}
                    print("Winners:", lst_winners)

                #Enviar a mensagem com os vencedores
                data = {"winners": repr(lst_winners)}
                com.encrypt_sign_and_send_message(self.socket, data, self.server_key, self.private_key)


                message = {"Command": "game", "card": [], "deck": [], "type": "c", "init": False, "numbers": [], "start" : False, 
                    "op": 0, "win": False, "play": False}

            elif line[0] == "4":
                if message["deck"] ==[]:
                    print("\n The deck isn't available yet!\n")
                    self.menu_message()
                    continue
                self.improved_print("3", self.deck.deck)
            elif line[0] == "5":
                self.ask_everyone_public_key()
            elif line[0] == "6":
                msg_data = {"Command": "get audit log"}
                response = self.msg_exg(msg_data)
                log_lines = response["audit log"]
                for line in response["audit log"].split("\n")[:4]:
                    print(line)
                print("Logs ok?", Log.verify(log_lines, self.server_key))
            self.menu_message()

    def msg_exg(self, message):        
        com.encrypt_sign_and_send_message(self.socket, message, self.server_key, self.private_key)
        return com.receive_validate_and_decrypt_message(self.socket, self.server_key, self.private_key)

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

    def ask_everyone_public_key(self):
        msg_data = {"Command": "get users list"}
        response = self.msg_exg(msg_data)
        self.users_public_keys = {}
        for id, public_key in response["users and keys"].items():
            self.users_public_keys[int(id)] = my_asymmetric.bytes_to_key(literal_eval(public_key))
        

    def authentication(self):
        # Vou mandar uma mensagem com a minha public key assinada por mim
        # vou receber uma key do servidor, encriptada com a public que que lhe mandei
        # O único problema, como é que eu sei que vou realmente o sv a mandar e não um mitm
        pin = input("Insert card Authentication Pin: ")
        session = CitizenCard.connect_to_cc(pin)
        cka_value = CitizenCard.send_certificate(session)

        # pubKey = session.findObjects([(PyKCS11.CKA_CLASS, PyKCS11.CKO_PUBLIC_KEY)])[0]

        #Tenho o certificado em bytes, vou envia-lo diretamente, as mensagens é que vou encriptar com a chave privada, ver o digest e enviar
        data = {'Command': 'Authentication', 'user_type': 'c', 'Certificate': cka_value, 'public_key': repr(self.public_key) }
        data_bytes = json.dumps(data).encode('UTF-8')
        signature = CitizenCard.sign(session, data_bytes)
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

    def decrypt_deck(self, deck, symetric_key):
        decrypted_deck = []
        for i in deck:
            decrypted_deck.append(my_symmetric.AES_Decrypt_Number(i, symetric_key))
        return decrypted_deck

    def check_card(self, card, deck):
        tam = len(card)
        atual = 0
        for i in range(len(deck)):
            if deck[i] in card:
                atual += 1
                if atual == tam:
                    return i
        return None
    
    def is_player_cheating(self, card, signature, public_key, numbers):
        if not my_asymmetric.verify_signiture(public_key, bytes(card), signature):
            print("Signature is not valid")
            return True
        if len(card) < 25:
            return True
        if len(card) != len(set(card)):
            return True
        numbers = set(numbers)
        for i in card:
            if i not in numbers:
                return True
        return False


def main():
    if len(sys.argv) != 2:
        print( "Usage: %s port" % (sys.argv[0]) )
        sys.exit(1)
    caller = Caller(int(sys.argv[1]))
    caller.run()
            
if __name__ == "__main__":
    main()