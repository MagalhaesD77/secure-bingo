import logging
import sys
import socket
import selectors
import json
import Comunication as com
from cryptography_operations import gen_asym_key, my_asymmetric

logging.basicConfig(level=logging.DEBUG, filename='log.log', filemode='w', format=' %(asctime)s - %(levelname)s - %(message)s')
logging.debug("fds")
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
    users_keys = dict()
    seq = 0
    id=0
    start = False
    srv_socket.setblocking( False )
    selector.register( srv_socket, selectors.EVENT_READ, data=None )

    #Generate asymetric key
    private_key, public_key = gen_asym_key.generate_asym_key()

    while True:
        ##print( 'Select' )
        events = selector.select( timeout=None )
        for key, mask in events:

            # Check for a new client connection
            if key.fileobj == srv_socket:
                clt_socket, clt_addr = srv_socket.accept()
                clt_socket.setblocking( True )

                # Add it to the sockets under scrutiny
                selector.register( clt_socket, selectors.EVENT_READ, data=None )
                
                print( 'Client added', clt_socket)


            # Client data is available for reading
            else:
                data = com.recv_msg( key.fileobj )
                if data == None: # Socket closed
                    selector.unregister( key.fileobj )
                    key.fileobj.close()
                    print( 'Client removed' )
                    continue    
                data = json.loads( data.decode( 'UTF-8' ) )
                if 'digest' in data:
                    #for a verificar para todas as chaves conhecidas
                    content = json.dumps(data['data']).encode('UTF-8')
                    print(data['digest'], type( data['digest'])) 
                    result = my_asymmetric.verify_signiture(users_keys['c'], content, bytes(data['digest'], 'utf-8'))
                    print("signature result:", result)
                    continue
                if 'command' in data:
                    if data['command'] == 'keys':
                        users_keys['c'] = my_asymmetric.bytes_to_key( data['key'] )
                        continue
                if data['init'] and data['op'] == 1:
                    #data ['init'] = False
                    id+=1
                    socket_id[clt_socket]=id
                    id_socket[id]=clt_socket
                    data['numbers'] += numbers
                    data['id'] = socket_id[clt_socket]
                    players_data[data['id']] = data
                if data['op'] == 2 and data['type'] == 'p':
                    cards[data['id']] =  data['card']
                    players_data[data['id']] = data
                if data['op'] == 2 and data['type'] == 'c':
                    deck = data['deck']
                    players_data[data['id']] = data
                if data['type'] == 'p' and data['op'] ==3:
                    players_data[data['id']]['play']=True
                    data = players_data[data['id']]
                    if data['start']:
                        data['win'] = win(deck,cards[data['id']]) 
                if data['type'] == 'c' and data['op'] ==3:
                    start = True
                    for k in players_data:
                        if players_data[k]['play']:
                            players_data[k]['start']=True
                      
                if data['type'] == 'p' and data['op'] ==5:
                    data['deck'] = deck
                    players_data[data['id']] = data
                if data['type'] == 'p':
                    data = json.dumps( data )
                    data = data.encode( 'UTF-8' )
                    com.send_msg( key.fileobj, data )
                if data['type'] == 'c':
                    data = json.dumps( data )
                    data = data.encode( 'UTF-8' )
                    com.send_mensage_encrypted( key.fileobj, data, users_keys['c'] )
                

def main():
    if len(sys.argv) != 2:
        print( 'Usage: %s port' % (sys.argv[0]) )
        sys.exit( 1 )

    with socket.socket( socket.AF_INET, socket.SOCK_STREAM ) as s:
        s.bind( ('0.0.0.0', int(sys.argv[1]) ) )
        s.listen()
        dispatch( s )
        try:
            dispatch( s )
        except:
            s.close()

if __name__ == '__main__':
    main()
