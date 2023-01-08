from game import Deck, Card, Log, Comunication as com
import sys
import socket
import json
from cryptographyc_operations import my_asymmetric, my_symmetric, CitizenCard
from ast import literal_eval
import random


class Player:
    def __init__(self, port) -> None:
        self.private_key, self.public_key = my_asymmetric.generate_key_pair()
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM) 
        self.socket.connect(("127.0.0.1", port))
        self.authentication()

    def run(self):
        self.infoMsg()
        self.execute_actions()
        self.socket.close()
        
    def infoMsg(self):
        print("1 : Get the available numbers\n" +
            "2 : Get your card(you can change the card as may times as you wish)\n" + 
            "3 : play\n" + 
            "4 : Print your card\n" + 
            "5 : print the deck\n" +
            "6 : Get_user_list\n" + 
            "7 : Get_audit_log\n" + 
            "0 : quit")

    def create_card(self, numbers, cheating_probability = 10):
        card = Card.Card(25)
        card.randomCard(numbers)
        if random.random() < (cheating_probability / 100):
            print("I'm cheating")
            if random.random() < (cheating_probability / 100):
                print("Duplicated Number")
                card = Card.Card(25)
                card.randomCard(numbers)
                num = random.choice(card.card[0:-1])
                card.card[-1] = num
            else:
                print("Smaller Card")
                card = Card.Card(10)
                card.randomCard(numbers)
        else:
            card = Card.Card(25)
            card.randomCard(numbers)
        self.card = card.card

    def ask_everyone_public_key(self):
        msg_data = {"Command": "get users list"}
        response = self.msg_exg(msg_data)
        self.users_public_keys = {}
        for id, public_key in response["users and keys"].items():
            self.users_public_keys[int(id)] = my_asymmetric.bytes_to_key(literal_eval(public_key))
        
    def msg_exg(self, message):
        com.encrypt_sign_and_send_message(self.socket, message, self.server_key, self.private_key)
        return com.receive_validate_and_decrypt_message( self.socket, self.server_key, self.private_key)
        

    def improvedPrint(self, op, data):

        if op == '1':
            print("\n Numeros disponiveis:\n\n")
            print("+================================================+")
            for k in range(15):
                print("|{:4}  |{:4}  |{:4}  |{:4}  |{:4}  |{:4}  |{:4}  |".format(
                    data[k*7], data[k*7+1], data[k*7+2], data[k*7+3], data[k*7+4], data[k*7+5], data[k*7+6]))
            print("+================================================+\n\n")
        if op == '2':
            print("\n A minha carta :\n\n")
            print("+==================================+")
            for k in range(len(data)//5):
                print("|{:4}  |{:4}  |{:4}  |{:4}  |{:4}  |".format(
                    data[k*5], data[k*5+1], data[k*5+2], data[k*5+3], data[k*5+4]))
            print("+==================================+\n\n")
        if op == '3':
            print("\n O meu deck :\n\n")
            print("+======================================================================+")
            for k in range(10):
                print("|{:4}  |{:4}  |{:4}  |{:4}  |{:4}  |{:4}  |{:4}  |{:4}  |{:4}  |{:4}  |".format(
                    data[k*10], data[k*10+1], data[k*10+2], data[k*10+3], data[k*10+4],
                    data[k*10+5], data[k*10+6], data[k*10+7], data[k*10+8], data[k*10+9]))
            print("+======================================================================+\n\n")
    
    def execute_actions(self):
        message = {"Command": "game", 'card':[] , 'deck': [] , 'type': 'p', 'init': False, 'numbers' : [],'start' : False , 'op' : 0, 'win':False , 'play' : False}
        
        for line in sys.stdin:
            if line[0]=='0':
                print("Terminar sessão...")
                self.socket.close()
                sys.exit(0)
            elif line[0] == '1':
                message['init'] = True
                message['op'] = 1
                data = self.msg_exg(message)
                if 'Error' in data.keys():
                    print(data['Error'])
                    continue
                message = data
                self.improvedPrint('1',message['numbers'])    
            elif line[0] =='2':
                # Vou criar um cartão com alguns dos números que me foram enviados, 
                # mas não o vou mandar para já, só quando a playing area pedir
                if not message['init'] :
                    print("\n You didn't initialized the game!\n")
                    self.infoMsg()
                    continue
                
                self.create_card(message["numbers"], 10)
                message['card'] = self.card
                self.improvedPrint('2', message['card'])
  
            elif line[0] == '3':
                if message['card'] == []:
                    print("\n You must create a card first!\n")
                    self.infoMsg()
                    continue
                message['op'] = 3
                data = self.msg_exg(message)
                if 'Error' in data.keys():
                    print(data['Error'])
                    message = {"Command": "game", 'card':[] , 'deck': [] , 'type': 'p', 'init': False, 'numbers' : [],'start' : False , 'op' : 0, 'win':False , 'play' : False}
                    continue
                print("Game Started")
                print("------------------------------------------")
                
                print(data['Success'])

                #buscar as chaves publicas
                self.ask_everyone_public_key()
                #Wait for message from server
                #Receber uma mensagem
                data = com.receive_validate_and_decrypt_message( self.socket, self.server_key, self.private_key)

                #Enviar o meu cartao assinado
                #Probabilidade de ele enviar uma assinatura do seu cartão falsa, o caller vai detetar como cheating
                if random.random() < 0.05:
                    print("Cheating\nFake signature")
                    data = {"Command": "Game", "card": message["card"], "signature": repr(b'5')}
                else:
                    assinatura = my_asymmetric.sign_message(bytes(message["card"]), self.private_key)
                    data = {"Command": "Game", "card": message["card"], "signature": repr(assinatura)}
                com.encrypt_sign_and_send_message(self.socket, data, self.server_key, self.private_key)
                # data = self.msg_exg(message,None,None,None)

                #Receber os cartões de todos os jogadores
                data = com.receive_validate_and_decrypt_message( self.socket, self.server_key, self.private_key)
                all_cards_info = literal_eval(data['All_cards'])
                all_cards = {i: list(all_cards_info[i][0]) for i in all_cards_info.keys()}
                all_cards_signatures = {i: literal_eval(all_cards_info[i][1]) for i in all_cards_info.keys()}

                #Verificar se houve cheats/falta de assinatura por parte dos players, apesar de eu não alertar o servidor
                for i in all_cards.keys():
                    if self.is_player_cheating(all_cards[i], all_cards_signatures[i], self.users_public_keys[i], message["numbers"]):
                        print("Player {} is cheating!".format(i))

                #Receber o deck, baralhar, encriptar e enviar de volta
                #Receber uma mensagem
                data = com.receive_validate_and_decrypt_message( self.socket, self.server_key, self.private_key)
                deck = literal_eval(data['sort_deck'])

                
                #Baralhar o deck
                random.shuffle(deck)
                #Encriptar o deck
                self.symmetric_key = my_symmetric.create_key()
                deck = self.encrypt_deck(deck, self.symmetric_key)


                #Enviar o deck encriptado e Receber o deck encriptado por todos
                data = {"Command": "game", "deck": repr(deck)}
                data = self.msg_exg(data)
                #Guardar numa variavel o deck encriptado de todos os jogadores
                final_deck = literal_eval(data['final_deck'])

                #Receber uma mensagem a pedir a symetric key
                data = com.receive_validate_and_decrypt_message( self.socket, self.server_key, self.private_key)
                id = data['id']

                #Enviar a symetric key e receber a symetric key de todos os jogadores
                data = {"Command": "game", "symetric_key": repr(self.symmetric_key)}
                data = self.msg_exg(data)
                all_keys = literal_eval(data['all_keys'])
                # all_keys = {i:literal_eval(all_keys[i]) for i in all_keys.keys()}
                all_keys[id] = self.symmetric_key


                #Desencriptar o deck com as chaves simétricas dos players
                order_key = sorted(all_keys.keys(), reverse=True)
                for i in order_key:
                    final_deck = self.decrypt_deck(final_deck, all_keys[i])

                #Converter de bytes para números
                final_deck = [int.from_bytes(i, 'big') for i in final_deck]

                #Enviar uma mensagem para o server a alertar se o caller estava a cheatar ou não
                if self.is_caller_cheating(final_deck, message["numbers"]):
                    data = {"Command": "Cheating", "Message": "Caller is cheating"}
                else:
                    data = {"Command": "Success", "Message": "Everything ok with the deck"}
                com.encrypt_sign_and_send_message(self.socket, data, self.server_key, self.private_key)

                #Verificar o cartao de cada jogador
                winners = dict()
                for i in all_cards.keys():
                    winners[i] = self.check_card(all_cards[i], final_deck)

                #Verificar o meu cartao
                winners[id] = self.check_card(message['card'], final_deck)

                lst = [i for i in winners.values() if i != None]
                if len(lst) != 0:
                    val = min(lst)
                else:
                    val = None
                if val == None:
                    print("No winners :'(")
                else:
                    lst_winners = {i:val for i in winners.keys() if winners[i]==val}
                    if id in lst_winners.keys():
                        print("I think I'm a Winner!")
                    else:
                        print("I think I lost :'(")

                #Receber a mensagem de vencedores
                data = com.receive_validate_and_decrypt_message( self.socket, self.server_key, self.private_key)
                if 'Command' in data and data["Command"] == "Cheating":
                    print(data["Message"])
                    if data["Message"] == "You were banned because of cheating":
                        self.socket.close()
                        print("---------------------------------------------")
                        sys.exit(0)
                print(data)
                
                print("---------------------------------------------")
                #Limpar os dados de ter jogado
                message = {"Command": "game", 'card':[] , 'deck': [] , 'type': 'p', 'init': False, 'numbers' : [],'start' : False , 'op' : 0, 'win':False , 'play' : False}
                

            elif line[0] == '4':
                if not message['init'] :
                    print("\n The card isn't available yet!\n")
                    self.infoMsg()
                    continue
                self.improvedPrint('2',message['card'])
            elif line[0] == '5':
                message['op'] = 5
                message = self.msg_exg(message)
                if message['card'] == []:
                    print("\n You must create a card first!\n")
                    self.infoMsg()
                    continue
                if message['deck'] ==[] :
                    print("\n The deck isn't available yet!\n")
                    self.infoMsg()
                    continue
                self.improvedPrint('3',message['deck'])
            elif line[0] == "6":
                self.ask_everyone_public_key()
            elif line[0] == "7":
                msg_data = {"Command": "get audit log"}
                response = self.msg_exg(msg_data)
                log_lines = response["audit log"]
                x = response["audit log"].split("\n")
                for l in x:
                    print("\t".join(l.split("\t")[:4]))
                print("Logs ok?", Log.verify(log_lines, self.server_key))
            self.infoMsg()


    def check_card(self, card, deck):
        tam = len(card)
        atual = 0
        #print("card", set(card), "deck", set(deck), "inter", set(card).intersection(set(deck)), len(set(card).intersection(set(deck))))
        for i in range(len(deck)):
            if deck[i] in card:
                atual += 1
                if atual == tam:
                    return i
        return None


    def authentication(self):
        # Vou mandar uma mensagem com a minha public key assinada por mim
        # vou receber uma key do servidor, encriptada com a public que que lhe mandei
        # O único problema, como é que eu sei que vou realmente o servidor a mandar e não um mitm
        pin = input("Insert card Authentication Pin: ")
        session = CitizenCard.connect_to_cc(pin)
        cka_value = CitizenCard.send_certificate(session)

        # pubKey = session.findObjects([(PyKCS11.CKA_CLASS, PyKCS11.CKO_PUBLIC_KEY)])[0]

        #Tenho o certificado em bytes, vou envia-lo diretamente, as mensagens é que vou encriptar com a chave privada, ver o digest e enviar
        data = {'Command': 'Authentication', 'user_type': 'p', 'Certificate': cka_value, 'public_key': repr(self.public_key) }
        data_bytes = json.dumps(data).encode('UTF-8')
        signature = CitizenCard.sign(session, data_bytes)
        com.send_msg( self.socket, json.dumps( {'data': data, 'digest': repr(signature) } ).encode( 'UTF-8' ) )

        #Acreditando que a mensagem vem do servidor e não de um mitm
        data = com.recv_msg(self.socket)
        data = json.loads( data.decode( 'UTF-8' ) )

        if 'Error' in data.keys():
            print(data['Error'])
            self.socket.close()
            sys.exit(0)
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

        
    def is_caller_cheating(self, deck, numbers):
        if len(deck) != 100:
            return True
        if len(deck) != len(set(deck)):
            return True
        numbers = set(numbers)
        for i in deck:
            if i not in numbers:
                return True
        return False

    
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
        print( 'Usage: %s port' % (sys.argv[0]) )
        sys.exit( 1 )
    player = Player(int(sys.argv[1]))
    player.run()
            
if __name__ == '__main__':
    main()
