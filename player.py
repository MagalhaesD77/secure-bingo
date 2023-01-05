from Deck import Deck
from Card  import Card
import sys
import socket
import json
import Comunication as m
import time

def infoMsg():
    print("1 : Get the available numbers\n" +
          "2 : Get your card(you can change the card as may times as you wish)\n" + 
          "3 : play\n" + 
          "4 : Print your card\n" + 
          "5 : print the deck\n" +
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
   
def coisas():
    message = {'card':[] , 'deck': [] , 'type': 'p', 'init': False, 'numbers' : [],'start' : False , 'op' : 0, 'win':False , 'play' : False}
    
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.connect( ( '127.0.0.1', int(sys.argv[1]) ) )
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
                message = msg_exg(s,message,None,"init",1)
                improvedPrint('1',message['numbers'])    
            if line[:-1] =='2':
                if not message['init'] :
                    print("\n You didn't initialized the game!\n")
                    infoMsg()
                    continue
                card = Card(25,1)
                card.randomCard(message['numbers'])
                message = msg_exg(s,message,card.card,"card",2)
                improvedPrint('2',message['card'])
            if line[0] == '3':
                if message['card'] == []:
                    print("\n You must create a card first!\n")
                    infoMsg()
                    continue
                else:
                    message = msg_exg(s,message,None,"play",3)
                    print("waiting...")
                    while(1):
                        time.sleep(2)
                        message = msg_exg(s,message,None,"play",3)
                        if message['start']:
                            break
                    if message['win']:
                        print("Ganhaste")
                    else:
                        print("Perdeste")
            if line[0] == '4':
                if not message['init'] :
                    print("\n The card isn't available yet!\n")
                    infoMsg()
                    continue
                improvedPrint('2',message['card'])
            if line[0] == '5':
                message = msg_exg(s,message,None,"deck_print",5)
                if message['card'] == []:
                    print("\n You must create a card first!\n")
                    infoMsg()
                    continue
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
    coisas()
            
if __name__ == '__main__':
    main()
