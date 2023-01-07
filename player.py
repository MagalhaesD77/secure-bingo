from game import Deck, Card, Comunication as com
from cryptographyc_operations import gen_asym_key, my_asymmetric, my_symmetric, CC
import sys
import socket
import json
import time


class Player:
    def __init__(self, port) -> None:
        self.private_key, self.public_key = gen_asym_key.generate_asym_key()
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM) 
        self.socket.connect(("127.0.0.1", port))
        self.authentication()
        self.deck = Card.Card(25)
        pass
        
    def infoMsg(self):
        print("1 : Get the available numbers\n" +
            "2 : Get your card(you can change the card as may times as you wish)\n" + 
            "3 : play\n" + 
            "4 : Print your card\n" + 
            "5 : print the deck\n" +
            "0 : quit")


    def msg_exg(self, message,data,type,op):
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
        
        message_bytes = json.dumps( message ).encode( "UTF-8" )
        signature = my_asymmetric.sign_message(message_bytes, self.private_key)
        com.send_msg(self.socket, json.dumps( {"data": message, "digest": repr(signature) } ).encode("UTF-8"))
        # data_encrypted = com.receiv_message_encrypted( s )
        # print(data_encrypted, private_key)
        # data = my_asymmetric.decrypt(data_encrypted, private_key)
        data = com.recv_msg(self.socket)
        data = json.loads( data.decode( "UTF-8" ) ) 
        return data

    def improvedPrint(self, op,data):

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
    
    def coisas(self):
        message = {"Command": "game", 'card':[] , 'deck': [] , 'type': 'p', 'init': False, 'numbers' : [],'start' : False , 'op' : 0, 'win':False , 'play' : False}
        
        self.infoMsg()
        for line in sys.stdin:
            if line[0]=='0':
                print("Terminar sessão...")
                sys.exit(0)
            if line[0] == '1':
                if message['init'] :
                    print("\n You can only initialize the game once!\n")
                    self.infoMsg()
                    continue
                message = self.msg_exg(message,None,"init",1)
                self.improvedPrint('1',message['numbers'])    
            if line[:-1] =='2':
                if not message['init'] :
                    print("\n You didn't initialized the game!\n")
                    self.infoMsg()
                    continue
                card = Card.Card(25)
                card.randomCard(message['numbers'])
                message = self.msg_exg(message,card.card,"card",2)
                self.improvedPrint('2',message['card'])
            if line[0] == '3':
                if message['card'] == []:
                    print("\n You must create a card first!\n")
                    self.infoMsg()
                    continue
                else:
                    message = self.msg_exg(message,None,"play",3)
                    print("waiting...")
                    while(1):
                        time.sleep(2)
                        message = self.msg_exg(message,None,"play",3)
                        if message['start']:
                            break
                    if message['win']:
                        print("Ganhaste")
                    else:
                        print("Perdeste")
            if line[0] == '4':
                if not message['init'] :
                    print("\n The card isn't available yet!\n")
                    self.infoMsg()
                    continue
                self.improvedPrint('2',message['card'])
            if line[0] == '5':
                message = self.msg_exg(message,None,"deck_print",5)
                if message['card'] == []:
                    print("\n You must create a card first!\n")
                    self.infoMsg()
                    continue
                if message['deck'] ==[] :
                    print("\n The deck isn't available yet!\n")
                    self.infoMsg()
                    continue
                self.improvedPrint('3',message['deck'])
            self.infoMsg()

    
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
        data = com.receive_message( self.socket )
        # data = json.loads( data.decode( 'UTF-8' ) )

        if 'Error' in data.keys():
            print(data['Error'])
            sys.exit(0)
        print("Mensagem:", data)
        self.server_key = data["data"]["public_key"]

def main():
    if len(sys.argv) != 2:
        print( 'Usage: %s port' % (sys.argv[0]) )
        sys.exit( 1 )
    player = Player(int(sys.argv[1]))
    player.coisas()
            
if __name__ == '__main__':
    main()
