import logging
import sys
import socket
import selectors
import json
import Comunication as com
from cryptography_operations import gen_asym_key, my_asymmetric, trusted_certificates
from ast import literal_eval

from cryptography import x509

logging.basicConfig(level=logging.DEBUG, filename='audit_log.log', filemode='w', 
                    format='%(asctime)s - %(levelname)s - %(message)s')

def win(deck,card):
    return all([k in deck for k in card])


def remove_client(selector, key, socket_id, id_socket):
    selector.unregister( key.fileobj )
    key.fileobj.close()
    delete_id = socket_id.pop(key.fileobj, None)
    if delete_id != None:
        id_socket.pop(delete_id)
    print('Client Removed:', key.fileobj)
    

def dispatch( srv_socket ):
    selector = selectors.DefaultSelector()

    numbers = [k for k in range(105)]

    deck = []

    is_player_validated = dict()
    players_data = dict()
    socket_id = dict()
    id_socket = dict()
    keys_id = dict()
    cards= dict()
    users_keys = dict()
    seq = 0
    id=0
    start = False
    srv_socket.setblocking( False )
    selector.register( srv_socket, selectors.EVENT_READ, data=None )

    #Generate asymetric key
    private_key, public_key = gen_asym_key.generate_asym_key()

    while True:
        events = selector.select( timeout=None )
        for key, mask in events:
            print("Received something")

            # Check for a new client connection
            if key.fileobj == srv_socket:
                clt_socket, clt_addr = srv_socket.accept()
                clt_socket.setblocking( True )

                # Add it to the sockets under scrutiny
                selector.register( clt_socket, selectors.EVENT_READ, data=None )

                is_player_validated[key.fileobj] = False
                
                print( 'Client added:', clt_socket)
            # Client data is available for reading
                logging.debug("Client added %s".format(str(clt_socket)))
                print( 'Client added', clt_socket)


            # Client data is available for reading
            else:
                data = com.recv_msg( key.fileobj )
                if data == None: # Socket closed
                    remove_client(selector, key, socket_id, id_socket)
                    selector.unregister( key.fileobj )
                    key.fileobj.close()
                    logging.debug("Client removed %s".format(str(key.fileobj)))
                    print( 'Client removed' )
                    continue    

                data = json.loads( data.decode( 'UTF-8' ) )
                if 'Command' in data.keys() and data['Command'] == 'Authentication':
                    #Proceder à verificação da autenticação
                    cka_value = data['Certificate']

                    certificado = x509.load_der_x509_certificate(bytes(cka_value))

                    #Validar o certificado
                    if not trusted_certificates.check_validity(certificado):
                        data = json.dumps( {"Error": "Given Certificate in not valid to this date"} ).encode( 'UTF-8' )
                        com.send_msg( key.fileobj, data )
                        remove_client(selector, key, socket_id, id_socket)
                        continue

                    
                    # openssl x509 -inform der -in certificate.cer -out certificate.pem este comando serviu para fazer a conversão do tipo de ficheiro dos certificados
                    trusted_certificates = trusted_certificates.get_trusted_certificates()
                    middle_certificates = trusted_certificates.get_middle_certificates()


                    #Neste caso não vamos ter uma cadeia de verificações, pois não vamos receber uma cadeia de certificados por parte do cliente mas apenas uma
                    if not trusted_certificates.check_if_trusted_certificate(certificado, middle_certificates, trusted_certificates):
                        data = json.dumps( {"Error": "Certificate was not validated"} ).encode( 'UTF-8' )
                        com.send_msg( key.fileobj, data )
                        remove_client(selector, key, socket_id, id_socket)
                        continue

                    #O cliente foi verificado
                    client_public_key = certificado.public_key()
                    #Aqui também é preciso enviar a public key que iria gerar comunicar com este individuo


                    is_player_validated[key.fileobj] = True
                    data = json.dumps( {"Success": "Certificado válido"} ).encode("utf-8")
                    com.send_msg( key.fileobj, data )
                    continue
                else:



                    if data['init'] and data['op'] == 1:
                        if key.fileobj not in is_player_validated or not is_player_validated[key.fileobj]:
                            data = json.dumps( {"Error": "User not verified"} )
                            data = data.encode( 'UTF-8' )
                            com.send_msg( key.fileobj, data )
                            continue

                        print("\n\nData:", data,"\n\n")
                        #data ['init'] = False
                        if data['type'] != 'c':
                            id+=1
                            socket_id[clt_socket]=id
                            id_socket[id]=clt_socket
                        else:
                            if 0 in id_socket.keys():
                                data = json.dumps( {"Error": "Caller already exists"} )
                                data = data.encode( 'UTF-8' )
                                com.send_msg( key.fileobj, data )
                                continue

                            socket_id[clt_socket]=0
                            id_socket[0]=clt_socket
                            print(id_socket)

                        data['numbers'] = numbers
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
                        
                if 'digest' in data:
                    #for a verificar para todas as chaves conhecidas
                    content = json.dumps(data['data']).encode('UTF-8')
                    result = my_asymmetric.verify_signiture(users_keys['c'], content, literal_eval(data['digest']))
                    print("signature result:", result)
                    data = data['data']
                    #continue
                if 'command' in data:
                    if data['command'] == 'keys':
                        #print(data['key'], type(data['key']))
                        key_bytes = literal_eval(data['key'])
                        users_keys['c'] = my_asymmetric.bytes_to_key( key_bytes )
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
                    #com.send_mensage_encrypted( key.fileobj, data, users_keys['c'] )
                    com.send_msg(key.fileobj, data)

def main():
    if len(sys.argv) != 2:
        print( 'Usage: %s port' % (sys.argv[0]) )
        sys.exit( 1 )

    with socket.socket( socket.AF_INET, socket.SOCK_STREAM ) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind( ('0.0.0.0', int(sys.argv[1]) ) )
        s.listen()
        dispatch( s )   #Remove later
        try:
            dispatch( s )
        except:
            s.close()

if __name__ == '__main__':
    main()
