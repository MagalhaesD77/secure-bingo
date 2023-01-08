import logging
import sys
import socket
import selectors
import json
from game import Comunication as com
from cryptographyc_operations import my_asymmetric, my_symmetric, trusted_certificates, CitizenCard
from ast import literal_eval

from cryptography import x509

log_file_name = "audit_log.log"
logging.basicConfig(level=logging.DEBUG, filename=log_file_name, filemode='w', 
                    format='%(lineno)s - %(asctime)s - %(levelname)s - %(message)s')

def win(deck,card):
    return all([k in deck for k in card])

def decrypt_deck(deck, symetric_key):
    decrypted_deck = []
    for i in deck:
        decrypted_deck.append(my_symmetric.AES_Decrypt_Number(i, symetric_key))
    return decrypted_deck


def remove_client(selector, key, socket_id, id_socket, is_player_validated, players_data, users_keys):
    selector.unregister( key.fileobj )
    key.fileobj.close()
    delete_id = socket_id.pop(key.fileobj, None)
    if delete_id != None:
        id_socket.pop(delete_id)

    if delete_id != None and delete_id in is_player_validated.keys():
        is_player_validated.pop(delete_id)

    if delete_id != None and delete_id in players_data.keys():
        players_data.pop(delete_id)
    
    if delete_id != None and delete_id in players_data.keys():
        players_data.pop(delete_id)

    if delete_id != None and delete_id in users_keys.keys():
        users_keys.pop(delete_id)

    print('Client Removed:', key.fileobj)
    

def remove_client_with_id(selector, id, socket_id, id_socket, is_player_validated, players_data, users_keys):
    user_socket = id_socket.pop(id)
    if user_socket == None:
        return
    selector.unregister(user_socket)
    user_socket.close()
    socket_id.pop(user_socket)

    if id in is_player_validated.keys():
        is_player_validated.pop(id)

    if id in players_data.keys():
        players_data.pop(id)
    
    if id in players_data.keys():
        players_data.pop(id)

    if id in users_keys.keys():
        users_keys.pop(id)
    print("Client Removed:", user_socket)
    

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
    id=0
    start = False
    srv_socket.setblocking( False )
    selector.register( srv_socket, selectors.EVENT_READ, data=None )

    #Generate asymetric key
    private_key, public_key = my_asymmetric.generate_key_pair()

    while True:
        events = selector.select( timeout=None )
        for key, mask in events:
            #print("Received something")

            # Check for a new client connection
            if key.fileobj == srv_socket:
                clt_socket, clt_addr = srv_socket.accept()
                clt_socket.setblocking( True )
                # Add it to the sockets under scrutiny
                selector.register(clt_socket, selectors.EVENT_READ, data=None)

                is_player_validated[key.fileobj] = False
                
                logging.debug("Client added %s", str(clt_socket))
                print( 'Client added', clt_socket)

            else:
                data = com.recv_msg( key.fileobj )
                if data == None: # Socket closed
                    remove_client(selector, key, socket_id, id_socket, is_player_validated, players_data, users_keys)
                    continue    

                data = json.loads(data.decode('UTF-8'))
                # existe assinatura
                if 'digest' in data:
                    content = data['data']
                    #assinatura cc
                    if 'Command' in content and content['Command'] == 'Authentication':
                        logging.info("Client trying to authenticate %s", str(key.fileobj))
                        digest = literal_eval( data['digest'] )
                        cert = x509.load_der_x509_certificate(bytes(content['Certificate']))
                        CitizenCard_pub_key = cert.public_key()
                        result = CitizenCard.verify_signature(json.dumps(content).encode('UTF-8'), digest, CitizenCard_pub_key)
                        print("signature result:", result)
                        
                        key_bytes = literal_eval(content['public_key'])

                        if content['user_type'] == 'p':
                            if key.fileobj in socket_id.keys():
                                message = {"Command": "Error", "Error": "Player already connected"}
                                com.encrypt_sign_and_send_message(key.fileobj, message, users_keys[socket_id[key.fileobj]], private_key)
                                continue
                            id+=1
                            socket_id[key.fileobj]=id
                            id_socket[id]=key.fileobj
                            
                        elif content['user_type'] == 'c':
                            if 0 in id_socket.keys():
                                message = {"Command": "Error", "Error": "Caller already exists"}
                                com.encrypt_sign_and_send_message(key.fileobj, message, users_keys[socket_id[key.fileobj]], private_key)
                                continue
                            socket_id[key.fileobj]=0
                            id_socket[0]=key.fileobj

                        users_keys[socket_id[key.fileobj]] = my_asymmetric.bytes_to_key(key_bytes)
                        data = content
                    else:
                        # print("data", data, "content", content)
                        data_bytes = json.dumps(content).encode('UTF-8')
                        result = my_asymmetric.verify_signiture(users_keys[socket_id[key.fileobj]], data_bytes, literal_eval(data['digest']))
                        print("signature result:", result)
                        data = com.decrypt_message(content, private_key)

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
                    data = {"SuCitizenCardess": "Certificado válido", 'public_key': repr(public_key)}
                    data_bytes = json.dumps(data).encode('UTF-8')
                    signature = my_asymmetric.sign_message(data_bytes, private_key)
                    com.send_msg( key.fileobj , json.dumps( {'data': data, 'digest': repr(signature) } ).encode( 'UTF-8' ) )
                    continue
                
                if data['Command'] == "get audit log":
                    with open(log_file_name, "r") as log:
                        logs = log.read()
                    message = {"Command": "response", "audit log": logs}
                    com.encrypt_sign_and_send_message(key.fileobj, message, users_keys[socket_id[key.fileobj]], private_key)
                    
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

                        data['numbers'] = numbers
                        data['id'] = socket_id[key.fileobj]
                        if data['id'] != 0:
                            players_data[data['id']] = data


                    elif data['op'] == 2 and data['type'] == 'c':
                        if start:
                            data = json.dumps( {"Error": "Game already started"} )
                            data = data.encode( 'UTF-8' )
                            com.send_msg( key.fileobj, data )
                            continue
                        print("Deck Before:", deck)
                        deck = literal_eval(data['deck'])
                        print("Deck After", deck)


                    elif data['type'] == 'p' and data['op'] == 3:
                        if start:
                            message = {"Command": "Error", "Error": "Gamer already started"}
                            com.encrypt_sign_and_send_message(key.fileobj, message, users_keys[socket_id[key.fileobj]], private_key)
                            continue

                        players_data[data['id']]['play']=True
                        message = {"Command": "Success", "Success": "Waiting for game to start..."}
                        com.encrypt_sign_and_send_message(key.fileobj, message, users_keys[socket_id[key.fileobj]], private_key)
                        continue
                        # data = players_data[data['id']]
                        # if data['start']:
                        #     data['win'] = win(deck,players_data[data['id']['card']]) 

                    elif data['type'] == 'c' and data['op'] ==3:
                        if start:
                            data = json.dumps( {"Error": "Game already started"} )
                            data = data.encode( 'UTF-8' )
                            com.send_msg( key.fileobj, data )
                            continue
                        start = True

                        #Talvez colocar isto em baixo numa função, o Eman que se decida
                        
                        #Obter a lista de jogadores que vão jogar, ordenada por ordem do id
                        print("Game is being Played!")
                        print("------------------------------------------------------------------")
                        players = sorted([i for i in players_data.keys() if 'play' in players_data[i] and players_data[i]['play']])
                        
                        #Pedir os cartões de todos os jogadores
                        for id in players:
                            if 'play' in players_data[id] and players_data[id]['play']: #É um jogador, vou-lhe pedir um cartão
                                data = {"Command": "Send your card"}
                                com.encrypt_sign_and_send_message(id_socket[id], data, users_keys[id], private_key)
                                
                                
                                #Esperar que o jogador me envie o cartão e alterar as suas informações
                                data = com.receive_validate_and_decrypt_message( id_socket[id], users_keys[id], private_key)
                                #print("Data:", data)
                                #print("players_data:", players_data)
                                players_data[id]['card'] = data['card']
                        
                        #Enviar os cartões de todos os jogadores
                        for id in players:
                            if 'play' in players_data[id] and players_data[id]['play']:
                                cards = {i:players_data[i]['card'] for i in players if 'play' in players_data[i] and players_data[i]['play'] and i != id}
                                data = {"All_cards": repr(cards)}
                                com.encrypt_sign_and_send_message(id_socket[id], data, users_keys[id], private_key)

                        #Enviar o deck e receber o deck baralhado e encriptado um a um
                        for id in players:
                            if 'play' in players_data[id] and players_data[id]['play']:
                                data = {"sort_deck": repr(deck)}
                                com.encrypt_sign_and_send_message(id_socket[id], data, users_keys[id], private_key)


                                data = com.receive_validate_and_decrypt_message( id_socket[id], users_keys[id], private_key )
                                deck = literal_eval(data['deck'])

                        #Enviar o deck final encriptado para todos os jogadores
                        for id in players:
                            if 'play' in players_data[id] and players_data[id]['play']:
                                data = {"final_deck": repr(deck)}
                                com.encrypt_sign_and_send_message(id_socket[id], data, users_keys[id], private_key)

                        
                        #Enviar os cards todos para o caller e o deck final encriptado
                        cards = {i:players_data[i]['card'] for i in players if 'play' in players_data[i] and players_data[i]['play']}
                        data = {"Command": "Cards and deck", "All_cards": repr(cards), "final_deck": repr(deck)}
                        com.encrypt_sign_and_send_message(id_socket[0], data, users_keys[0], private_key)


                        #Pedir a chave simétrica ao caller
                        data = {"Command": "Send your symetric key"}
                        com.encrypt_sign_and_send_message(id_socket[0], data, users_keys[0], private_key)
                        data = com.receive_validate_and_decrypt_message( id_socket[0], users_keys[0], private_key )
                        deck_symetric_key[0] = literal_eval(data["symetric_key"])



                        #Pedir a chave simetrica de todos os jogadores
                        for id in players:
                            if 'play' in players_data[id] and players_data[id]['play']:
                                data = {"Command": "Send your symetric key", "id": id}
                                com.encrypt_sign_and_send_message(id_socket[id], data, users_keys[id], private_key)

                                #Esperar que o jogador me envie a chave simetrica e alterar as suas informações
                                data = com.receive_validate_and_decrypt_message( id_socket[id], users_keys[id], private_key )
                                deck_symetric_key[id] = literal_eval(data['symetric_key'])

                        #Enviar a chave simetrica de todos os jogadores
                        for id in players:
                            if 'play' in players_data[id] and players_data[id]['play']:
                                skeys = {i:deck_symetric_key[i] for i in players if 'play' in players_data[i] and players_data[i]['play'] and i != id}
                                skeys[0] = deck_symetric_key[0]
                                data = {"all_keys": repr(skeys)}
                                com.encrypt_sign_and_send_message(id_socket[id], data, users_keys[id], private_key)


                        #Esperar que os jogadores digam se o caller está a cheatar
                        caller_cheating = False
                        for id in players:
                            if 'play' in players_data[id] and players_data[id]['play']:
                                data = com.receive_validate_and_decrypt_message( id_socket[id], users_keys[id], private_key)
                                if "Command" in data.keys() and data["Command"] == "Cheating":
                                    caller_cheating = True

                                
                        #Se o caller estiver a cheatar, avisar toda a gente que o jogo foi cancelado por cheating
                        if caller_cheating:
                            data = {"Command": "Cheating", "Message": "Caller was cheating"}
                            for id in players:
                                if 'play' in players_data[id] and players_data[id]['play']:
                                    com.encrypt_sign_and_send_message(id_socket[id], data, users_keys[id], private_key)
                            com.encrypt_sign_and_send_message(id_socket[0], data, users_keys[0], private_key)
                            #Limpar os dados necessário de fim de jogo
                            start = False
                            players_data.clear()
                            print("------------------------------------------------------------------")
                            continue

                        else:   #Senão estiver, então enviar as chaves de todos ao caller
                            skeys = {i:deck_symetric_key[i] for i in players if 'play' in players_data[i] and players_data[i]['play']}
                            skeys[0] = deck_symetric_key[0]
                            data = {"Command": "Game", "all_keys": repr(skeys)}
                            com.encrypt_sign_and_send_message(id_socket[0], data, users_keys[0], private_key)

                        #Esperar que o caller diga se algum jogador está a cheatar
                        data = com.receive_validate_and_decrypt_message( id_socket[0], users_keys[0], private_key )
                        
                        for i in literal_eval(data["Cheating_Players"]):
                            print("Jogador banido:", i)
                            data = {"Command": "Cheating", "Message": "You were banned because of cheating"}
                            com.encrypt_sign_and_send_message(id_socket[i], data, users_keys[i], private_key)
                            remove_client_with_id(selector, i, socket_id, id_socket, is_player_validated, players_data, users_keys)
                            players.remove(i)


                        #Receber do caller os vencedores
                        data = com.receive_validate_and_decrypt_message( id_socket[0], users_keys[0], private_key )
                        winners = literal_eval(data['winners'])
                        print(winners)

                        #Enviar uma mensagem aos jogadores com os vencedores
                        for id in players:
                            if 'play' in players_data[id] and players_data[id]['play'] and id != 0:
                                print("Enviei os winners para o jogador", id)
                                data = repr(winners)
                                com.encrypt_sign_and_send_message(id_socket[id], data, users_keys[id], private_key)


                        # #Desencriptar o deck
                        # for i in reversed(players):
                        #     if 'play' in players_data[i] and players_data[i]['play']:
                        #         sc = deck_symetric_key[i]
                        #         deck = decrypt_deck(deck, sc)

                        # #Verificar o cartao de cada jogador e enviar o vencedor
                        # potencial_winners = {}
                        # for id in players:
                        #     if 'play' in players_data[id] and players_data[id]['play']:
                        #         #Isto ainda está errado mais é só para testar
                        #         if win(deck,players_data[id]['card']):
                        #             potencial_winners[id] = True #Depois irei alterar isto para a quantidade de pontos que o jogador tem e ganha o/os que tiverem menor quantidade
                        
                        # #Enviar mensagem a todos com o vencedor da partida
                        # for id in players:
                        #     if 'play' in players_data[id] and players_data[id]['play']:
                        #         data = {"Winner": repr(potencial_winners)}
                        #         com.encrypt_sign_and_send_message(id_socket[id], data, users_keys[id], private_key)

                        #Colocar o start a false e limpar lista de jogadores ativos

                        start = False
                        players_data.clear()

                        print("------------------------------------------------------------------")
                        continue


                    elif data['type'] == 'p' and data['op'] == 5:
                        if start:
                            data = json.dumps( {"Error": "Game already started"} )
                            data = data.encode( 'UTF-8' )
                            com.send_msg( key.fileobj, data )
                            continue
                        data['deck'] = deck
                        players_data[data['id']] = data
                    
                    print("client id", socket_id[key.fileobj], key.fileobj)
                    com.encrypt_sign_and_send_message(key.fileobj, data, users_keys[socket_id[key.fileobj]], private_key)
                        
                        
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
