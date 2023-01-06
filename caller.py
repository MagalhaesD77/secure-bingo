from Deck import Deck
from Card  import Card
import sys
import socket
import json
import Comunication as com
import time
from cryptography_operations import gen_asym_key, my_asymmetric

def infoMsg():
    print("1 : Get the available numbers\n" + 
          "2 : Chose a Deck(you can change the deck as may times as you wish)\n" + 
          "3 : begin\n" + 
          "4 : Print the deck\n" +
          "0 : quit")


def msg_exg(s,message,data,type,op, private_key):
    if type == "card":
        if len( message ["card"] ) == 0:
            message["card"] += data
        else:
            message["card"] = data
        message["op"] = op
    if type =="init":
        message["init"] = True
        message["op"] = op
    if type == "play":
        message["op"] = op
    if type =="deck":
        if len( message ["deck"] ) == 0:
            message["deck"] += data
        else:
            message["deck"] = data
        message["op"] = op
    if type == "deck_print":
        message["op"] = op
    if type == "start":
        message["start"] = True
        message["op"] = op
        print("\nThe game has started...\n\n")
    
    message_bytes = json.dumps( message ).encode( "UTF-8" )
    print("Message to sign", message_bytes)
    signature = my_asymmetric.sign_msg(message_bytes, private_key)
    print("signed", type(signature))
    com.send_msg( s,  json.dumps( {"data": message, "digest": str(signature) } ).encode("UTF-8"))
    data_encrypted = com.receiv_message_encrypted( s )
    print(data_encrypted, private_key)
    data = my_asymmetric.decrypt(data_encrypted, private_key)
    data = json.loads( data.decode( "UTF-8" ) ) 
    return data

def improvedPrint(op,data):

    if op == "1":
        print("\n Numeros disponiveis:\n\n")
        print("+================================================+")
        for k in range(15):
            print("|%4s  |%4s  |%4s  |%4s  |%4s  |%4s  |%4s  |"%(data[k*7],data[k*7+1],data[k*7+2],data[k*7+3],data[k*7+4],data[k*7+5],data[k*7+6]))
        print("+================================================+\n\n")
    if op == "2":
        print("\n A minha carta :\n\n")
        print("+==================================+")
        for k in range(5):
            print("|%4s  |%4s  |%4s  |%4s  |%4s  |"%(data[k*5],data[k*5+1],data[k*5+2],data[k*5+3],data[k*5+4]))
        print("+==================================+\n\n")
    if op == "3":
        print("\n O meu deck :\n\n")
        print("+======================================================================+")
        for k in range(10):
            print("|%4s  |%4s  |%4s  |%4s  |%4s  |%4s  |%4s  |%4s  |%4s  |%4s  |"%(data[k*10],data[k*10+1],data[k*10+2],data[k*10+3],data[k*10+4],
            data[k*10+5],data[k*10+6],data[k*10+7],data[k*10+8],data[k*10+9]))
        print("+======================================================================+\n\n")

   
def coisas():
    message = {"card":[] , "deck": [], "type": "c", "init": False, "numbers" : [],"start" : False , "op" : 0, "win":False , "play" : False}
    
    #Generate asymetric key
    private_key, public_key = gen_asym_key.generate_asym_key()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect( ( "127.0.0.1", int(sys.argv[1]) ) )
        infoMsg()
        #send key to playing area
        com.send_key(s, public_key)
        for line in sys.stdin:
            if line[0]=="0":
                print("Terminar sessão...")
                sys.exit(0)
            if line[0] == "1":
                if message["init"] :
                    print("\n You can only initialize the game once!\n")
                    infoMsg()
                    continue
                message = msg_exg(s,message,None,"init",1, private_key)
                improvedPrint("1",message["numbers"])
            if line[:-1] == "2":
                if not message["init"]:
                    print("\n You didn't initialized the game!\n")
                    infoMsg()
                    continue
                deck = Deck(100)
                deck.randomDeck(message["numbers"])
                message = msg_exg(s,message,deck.deck,"deck",2, private_key)
                improvedPrint("3",message["deck"])
            if line[:-1] =="3":
                if message["deck"] ==[]:
                    print("\nYou must create a deck first\n")
                    infoMsg()
                    continue
                message = msg_exg(s,message,None,"start",3, private_key)
            if line[0] == "4":
                if message["deck"] ==[]:
                    print("\n The deck isn't available yet!\n")
                    infoMsg()
                    continue
                improvedPrint("3",message["deck"])
            infoMsg()

def main():
    if len(sys.argv) != 2:
        print( "Usage: %s port" % (sys.argv[0]) )
        sys.exit( 1 )
    coisas()
            
if __name__ == "__main__":
    main()