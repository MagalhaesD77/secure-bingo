#!/bin/python

import sys
import socket
import selectors
import json
import messages as m

def win(deck,card):
    return all([k in deck for k in card])

def dispatch( srv_socket ):
    selector = selectors.DefaultSelector()
    numbers = [k for k in range(105)]
    deck = []
    players_data = dict()
    socket_id = dict()
    cards= dict()
    id_socket = dict()
    id=0
    start = False
    srv_socket.setblocking( False )
    selector.register( srv_socket, selectors.EVENT_READ, data=None )
    
    while True:
        print( 'Select' )
        events = selector.select( timeout=None )
        for key, mask in events:

            # Check for a new client connection

            if key.fileobj == srv_socket:
                clt_socket, clt_addr = srv_socket.accept()
                clt_socket.setblocking( True )

                # Add it to the sockets under scrutiny
                selector.register( clt_socket, selectors.EVENT_READ, data=None )
                id+=1
                socket_id[clt_socket]=id
                id_socket[id]=clt_socket
                print( 'Client added',key.fileobj )
            # Client data is available for reading

            else:
                data = m.recv_msg( key.fileobj )

                if data == None: # Socket closed
                    selector.unregister( key.fileobj )
                    key.fileobj.close()
                    print( 'Client removed' )
                    continue    
                data = json.loads( data.decode( 'UTF-8' ) )
                if data['init']:
                    #data ['init'] = False
                    data['numbers'] += numbers
                    data['id'] = socket_id[key.fileobj]
                    players_data[data['id']] = data
                if data['op'] == 2 and data['type'] == 'p':
                    cards[data['id']] =  data['card']
                    players_data[data['id']] = data
                if data['op'] == 2 and data['type'] == 'c':
                    deck = data['deck']
                if data['type'] == 'p' and data['op'] ==3:
                    players_data[data['id']]['play']=True
                    data = players_data[data['id']]
                    print(data)
                if data['type'] == 'c' and data['op'] ==3:
                    start = True
                    for k in players_data:
                        datap = players_data[k]
                        if datap['play']:
                            datap['start']=True
                            players_data[k]=datap
                      
                if data['type'] == 'p' and data['op'] ==5:
                    data['deck'] = deck
                    players_data[data['id']] = data
                data = json.dumps( data )
                data = data.encode( 'UTF-8' )
                m.send_msg( key.fileobj, data )

def main():
    if len(sys.argv) != 2:
        print( 'Usage: %s port' % (sys.argv[0]) )
        sys.exit( 1 )

    with socket.socket( socket.AF_INET, socket.SOCK_STREAM ) as s:
        s.bind( ('0.0.0.0', int(sys.argv[1]) ) )
        s.listen()
        dispatch( s )

if __name__ == '__main__':
    main()
