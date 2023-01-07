import logging
import sys
import socket
import selectors
import json
from game import Comunication as com
from cryptographyc_operations import gen_asym_key, my_asymmetric, trusted_certificates, CC, my_symmetric
from ast import literal_eval

from cryptography import x509

logging.basicConfig(level=logging.DEBUG, filename='audit_log.log', filemode='w', 
                    format='%(lineno)s - %(asctime)s - %(levelname)s - %(message)s')

def win(deck,card):
    return all([k in deck for k in card])

def decrypt_deck(deck, symetric_key):
    decrypted_deck = []
    for i in deck:
        decrypted_deck.append(my_symmetric.AES_Decrypt_Number(i, symetric_key))
    return decrypted_deck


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
    deck_symetric_key = dict()

    is_player_validated = dict()
    players_data = dict()
    socket_id = dict()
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
                
                logging.debug("Client added %s".format(str(clt_socket)))
                print( 'Client added', clt_socket)

            else:
                data = com.recv_msg( key.fileobj )
                if data == None: # Socket closed
                    remove_client(selector, key, socket_id, id_socket)
                    selector.unregister( key.fileobj )
                    key.fileobj.close()
                    logging.debug("Client removed %s".format(str(key.fileobj)))
                    print( 'Client removed' )
                    continue    
                print("data", data)
                data = json.loads(data.decode('UTF-8'))
                # existe assinatura
                if 'digest' in data:
                    content = data['data']
                    if content['Command'] == 'Authentication':
                        digest = literal_eval( data['digest'] )
                        cert = x509.load_der_x509_certificate(bytes(content['Certificate']))
                        cc_pub_key = cert.public_key()
                        result = CC.verify_signature(json.dumps(content).encode('UTF-8'), digest, cc_pub_key)
                        print("signature result:", result)
                        
                        key_bytes = literal_eval(content['public_key'])
                        users_keys['c'] = my_asymmetric.bytes_to_key( key_bytes )
                    else:
                        data_bytes = json.dumps(content).encode('UTF-8')
                        result = my_asymmetric.verify_signiture(users_keys['c'], data_bytes, literal_eval(data['digest']))
                        print("signature result:", result)
                    data = content
                if 'Command' in data and data['Command'] == 'Authentication':
                    #Proceder à verificação da autenticação
                    cka_value = data['Certificate']

                    certificado = x509.load_der_x509_certificate(bytes(cka_value))

                    # openssl x509 -inform der -in certificate.cer -out certificate.pem este comando serviu para fazer a conversão do tipo de ficheiro dos certificados
                    trusted_certs = trusted_certificates.get_trusted_certificates()
                    middle_certificates = trusted_certificates.get_middle_certificates()

                    #Validar o certificado
                    if not trusted_certificates.check_validity(certificado):
                        data = json.dumps( {"Error": "Given Certificate in not valid to this date"} ).encode( 'UTF-8' )
                        com.send_msg( key.fileobj, data )
                        remove_client(selector, key, socket_id, id_socket)
                        continue

                    #Verificar se eu confio no certificado, ou se a cadeia de assinaturas tem um certificado que eu confio
                    if not trusted_certificates.check_if_trusted_certificate(certificado, middle_certificates, trusted_certs):
                        data = json.dumps( {"Error": "Certificate was not validated"} ).encode( 'UTF-8' )
                        com.send_msg( key.fileobj, data )
                        remove_client(selector, key, socket_id, id_socket)
                        continue

                    is_player_validated[key.fileobj] = True
                    #Temos de mandar a nossa chave publica
                    data = {"Success": "Certificado válido", 'public_key': repr(public_key)}
                    data_bytes = json.dumps(data).encode('UTF-8')
                    signature = my_asymmetric.sign_message(data_bytes, private_key)
                    com.send_msg( key.fileobj , json.dumps( {'data': data, 'digest': repr(signature) } ).encode( 'UTF-8' ) )
                    continue
                
                if data['Command'] == 'game':
                    if data['init'] and data['op'] == 1:
                        if start:
                            data = json.dumps( {"Error": "Game already started"} )
                            data = data.encode( 'UTF-8' )
                            com.send_msg( key.fileobj, data )
                            continue
                        if key.fileobj not in is_player_validated or not is_player_validated[key.fileobj]:
                            data = json.dumps( {"Error": "User not verified"} )
                            data = data.encode( 'UTF-8' )
                            com.send_msg( key.fileobj, data )
                            continue

                        #print("\n\nData:", data,"\n\n")
                        #data ['init'] = False
                        if data['type'] == 'p':
                            id+=1
                            socket_id[clt_socket]=id
                            id_socket[id]=clt_socket
                            players_data[id] = data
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

                            
                    if data['op'] == 2 and data['type'] == 'p':
                        if start:
                            data = json.dumps( {"Error": "Game already started"} )
                            data = data.encode( 'UTF-8' )
                            com.send_msg( key.fileobj, data )
                            continue
                        players_data[data['id']['card']] = data['card']
                    if data['op'] == 2 and data['type'] == 'c':
                        if start:
                            data = json.dumps( {"Error": "Game already started"} )
                            data = data.encode( 'UTF-8' )
                            com.send_msg( key.fileobj, data )
                            continue
                        deck = literal_eval(data['deck'])
                        # preciso de testar desencriptar isto, para ver se está correto
                        # sc = literal_eval(data['symetric_key'])
                        # print(decrypt_deck(deck, sc))
                        # It works :)
                        # players_data[data['id']] = data


                    if data['type'] == 'p' and data['op'] ==3:
                        if start:
                            data = json.dumps( {"Error": "Game already started"} )
                            data = data.encode( 'UTF-8' )
                            com.send_msg( key.fileobj, data )
                            continue
                        players_data[data['id']]['play']=True
                        data = players_data[data['id']]
                        if data['start']:
                            data['win'] = win(deck,players_data[data['id']['card']]) 
                    if data['type'] == 'c' and data['op'] ==3:
                        if start:
                            data = json.dumps( {"Error": "Game already started"} )
                            data = data.encode( 'UTF-8' )
                            com.send_msg( key.fileobj, data )
                            continue
                        start = True
                        # for k in players_data:
                        #     if players_data[k]['play']:
                        #         players_data[k]['start']=True
                        #Talvez colocar isto em baixo numa função, o Eman que se decida
                        
                        #Obter a lista de jogadores que vão jogar, ordenada por ordem do id
                        print("Começou o jogo!")
                        print("------------------------------------------------------------------")
                        players = [i for i in players_data.keys() if 'play' in players_data[i] and players_data[i]['play']].sort()
                        
                        #Pedir os cartões de todos os jogadores
                        for id in players:
                            if 'play' in players_data[id] and players_data[id]['play']: #É um jogador, vou-lhe pedir um cartão
                                data = json.dumps( {"Command": "Send your card"} ).encode( 'UTF-8' )
                                com.send_msg( id_socket[id], data )

                                #Esperar que o jogador me envie o cartão e alterar as suas informações
                                data = com.receive_message( id_socket[id] )
                                players_data[id]['card'] = data['card']
                        
                        #Enviar os cartões de todos os jogadores
                        for id in players:
                            if 'play' in players_data[id] and players_data[id]['play']:
                                cards = {i:players_data[i]['card'] for i in players if 'play' in players_data[i] and players_data[i]['play'] and i != id}
                                data = json.dumps( {"All_cards": repr(cards)} ).encode( 'UTF-8' )
                                com.send_msg( id_socket[id], data )

                        #Enviar o deck e receber o deck baralhado e encriptado um a um
                        for id in players:
                            if 'play' in players_data[id] and players_data[id]['play']:
                                data = json.dumps( {"sort_deck": repr(deck)} ).encode( 'UTF-8' )
                                com.send_msg( id_socket[id], data )
                                data = com.receive_message( id_socket[id] )
                                deck = literal_eval(data['deck'])

                        #Enviar o deck final encriptado para todos os jogadores
                        for id in players:
                            if 'play' in players_data[id] and players_data[id]['play']:
                                data = json.dumps( {"final_deck": repr(deck)} ).encode( 'UTF-8' )
                                com.send_msg( id_socket[id], data )

                        #Pedir a chave simetrica de todos os jogadores
                        for id in players:
                            if 'play' in players_data[id] and players_data[id]['play']:
                                data = json.dumps( {"Command": "Send your symetric key"} ).encode( 'UTF-8' )
                                com.send_msg( id_socket[id], data )

                                #Esperar que o jogador me envie a chave simetrica e alterar as suas informações
                                data = com.receive_message( id_socket[id] )
                                deck_symetric_key[id] = data['symetric_key']

                        #Enviar a chave simetrica de todos os jogadores
                        for id in players:
                            if 'play' in players_data[id] and players_data[id]['play']:
                                skeys = {i:deck_symetric_key[i] for i in players if 'play' in players_data[i] and players_data[i]['play'] and i != id}
                                data = json.dumps( {"All_keys": repr(skeys)} ).encode( 'UTF-8' )
                                com.send_msg( id_socket[id], data )

                        #Desencriptar o deck
                        for i in reversed(players):
                            if 'play' in players_data[i] and players_data[i]['play']:
                                sc = deck_symetric_key[i]
                                deck = decrypt_deck(deck, sc)

                        #Verificar o cartao de cada jogador e enviar o vencedor
                        potencial_winners = {}
                        for id in players:
                            if 'play' in players_data[id] and players_data[id]['play']:
                                #Isto ainda está errado mais é só para testar
                                if win(deck,players_data[id]['card']):
                                    potencial_winners[id] = True #Depois irei alterar isto para a quantidade de pontos que o jogador tem e ganha o/os que tiverem menor quantidade
                        
                        #Enviar mensagem a todos com o vencedor da partida
                        for id in players:
                            if 'play' in players_data[id] and players_data[id]['play']:
                                data = json.dumps( {"Winner": repr(potencial_winners)} ).encode( 'UTF-8' )
                                com.send_msg( id_socket[id], data )

                        #Colocar o start a false
                        start = False

                        print("------------------------------------------------------------------")


                    if data['type'] == 'p' and data['op'] ==5:
                        if start:
                            data = json.dumps( {"Error": "Game already started"} )
                            data = data.encode( 'UTF-8' )
                            com.send_msg( key.fileobj, data )
                            continue
                        data['deck'] = deck
                        players_data[data['id']] = data
                    if data['type'] == 'p':
                        data = json.dumps( data )
                        data = data.encode( 'UTF-8' )
                        com.send_msg( key.fileobj, data )
                    if data['type'] == 'c':
                        print(users_keys['c'])
                        data = json.dumps( data )
                        data = data.encode( 'UTF-8' )
                        com.encrypt_sign_and_send_message(key.fileobj, data, users_keys['c'], private_key)
                        #com.send_msg(key.fileobj, data)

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
