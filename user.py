#!/bin/python
from Deck import Deck
from Card  import Card
import sys
import socket
import json
import messages as m
def infoMsg(type):
    if type == 'p':
        print("1: Get the available numbers\n2: Get your card(you can change the card as may times as you wish)\n3:play")
    else : print("1: Get the available numbers\n2: Chose a Deck(you can change the deck as may times as you wish)\n3:begin")


def msg_exg(s,message,data,type,op):
    if type == "card":
        if len( message ['card'] ) == 0:
            message['card'] += data
        else:
            message['card'] = data
        message['op'] = op
        print("A minha carta é: ",message['card'])
    if type =='init':
        message['init'] = True
        message['op'] = op
        print("init...")
    if type == "play":
        message['op'] = op
    if type =='deck':
        if len( message ['deck'] ) == 0:
            message['deck'] += data
        else:
            message['deck'] = data
        message['op'] = op
        print("O deck é : ",message['deck'])
    if type == 'start':
        message['start'] = True
        message['op'] = op
        print("The game has started")
    
    m.send_msg( s, json.dumps( message ).encode( 'UTF-8' ) )
    data = m.recv_msg( s )
    data = json.loads( data.decode( 'UTF-8' ) ) 
    return data


def main():
    if len(sys.argv) != 3:
        print( 'Usage: %s port (p/c)' % (sys.argv[0]) )
        sys.exit( 1 )
    elif sys.argv[2][0] != "c" and sys.argv[2][0] != "p":
        print(sys.argv[2])
        print( 'Usage: %s port (p/c)' % (sys.argv[0]) )
        sys.exit( 1 )

    type = sys.argv[2]
    message = {'card':[] , 'deck': [] , 'type':type, 'init': False, 'numbers' : [],'start' : False , 'op' : 0, 'win':False}
    run_once=False
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect( ( '127.0.0.1', int(sys.argv[1]) ) )
        infoMsg(type)
        for line in sys.stdin:
            if type == 'p':
                print(line)
                if line[0] == '1':
                    message = msg_exg(s,message,None,"init",1)
                    print(message['numbers'])
                if line[:-1] =='2':
                    card = Card(25,1)
                    card.randomCard(message['numbers'])
                    message = msg_exg(s,message,card.card,"card",2)
                if line[0] == '3':
                    message = msg_exg(s,message,card.card,"play",3)
                    if not message['start']:
                        print("The caller didn't initialized the game yet ")
                    else:
                        if message['win']:
                            print("Ganhaste")
                        else:
                            print("Perdeste")
            else:
                if line[:-1] == '1':
                    message = msg_exg(s,message,None,"init",1)
                    print(message['numbers'])
                if line[:-1] == '2':
                    deck = Deck(100)
                    deck.randomDeck(message['numbers'])
                    message = msg_exg(s,message,deck.deck,"deck",2)
                if line[:-1] =='3':
                    message = msg_exg(s,message,None,"start",3)


if __name__ == '__main__':
    main()
