import sys
import socket
import selectors
import json
from game import Log, Comunication as com
from cryptographyc_operations import my_asymmetric, my_symmetric, trusted_certificates, CitizenCard
from ast import literal_eval

from cryptography import x509

logs = Log.Log()

def win(deck,card):
    return all([k in deck for k in card])

def decrypt_deck(deck, symetric_key):
    decrypted_deck = []
    for i in deck:
        decrypted_deck.append(my_symmetric.AES_Decrypt_Number(i, symetric_key))
    return decrypted_deck


def remove_client(selector, key, socket_id, id_socket, is_player_validated, players_data, users_keys, users_keys_in_bytes):
    selector.unregister( key.fileobj )
    key.fileobj.close()
    delete_id = socket_id.pop(key.fileobj, None)

    if delete_id == None:
        return

    id_socket.pop(delete_id)

    if delete_id != None and delete_id in is_player_validated.keys():
        is_player_validated.pop(delete_id)

    if delete_id != None and delete_id in players_data.keys():
        players_data.pop(delete_id)
    
    if delete_id != None and delete_id in players_data.keys():
        players_data.pop(delete_id)

    if delete_id != None and delete_id in users_keys.keys():
        users_keys.pop(delete_id)
    
    if delete_id != None and delete_id in users_keys_in_bytes.keys():
        users_keys_in_bytes.pop(delete_id)

    if delete_id != None and delete_id in users_keys_in_bytes.keys():
        users_keys_in_bytes.pop(delete_id)

    print('Client Removed:', key.fileobj)
    

def remove_client_with_id(selector, id, socket_id, id_socket, is_player_validated, players_data, users_keys, users_keys_in_bytes):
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
    
    if id in users_keys_in_bytes.keys():
        users_keys_in_bytes.pop(id)
    print("Client Removed:", user_socket)
    

users_keys_in_bytes = {}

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
                
                logs.write("Client added", private_key)
                print("Client added", clt_socket)

            else:
                data = com.recv_msg( key.fileobj )
                if data == None: # Socket closed
                    remove_client(selector, key, socket_id, id_socket, is_player_validated, players_data, users_keys, users_keys_in_bytes)
                    continue    

                data = json.loads(data.decode('UTF-8'))
                # existe assinatura
                if 'digest' in data:
                    content = data['data']
                    #assinatura cc
                    if 'Command' in content and content['Command'] == 'Authentication':
                        logs.write("Client Trying to authenticate", private_key)
                        digest = literal_eval( data['digest'] )
                        cert = x509.load_der_x509_certificate(bytes(content['Certificate']))
                        CitizenCard_pub_key = cert.public_key()
                        result = CitizenCard.verify_signature(json.dumps(content).encode('UTF-8'), digest, CitizenCard_pub_key)
                        #print("signature result:", result)
                        logs.write("Signature valid? {}".format(result), private_key)
                        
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

                        users_keys_in_bytes[socket_id[key.fileobj]] = key_bytes
                        users_keys[socket_id[key.fileobj]] = my_asymmetric.bytes_to_key(key_bytes)
                        data = content
                    else:
                        data_bytes = json.dumps(content).encode('UTF-8')
                        result = my_asymmetric.verify_signiture(users_keys[socket_id[key.fileobj]], data_bytes, literal_eval(data['digest']))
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
                        remove_client(selector, key, socket_id, id_socket, is_player_validated, players_data, users_keys, users_keys_in_bytes)
                        continue

                    #Verificar se eu confio no certificado, ou se a cadeia de assinaturas tem um certificado que eu confio
                    if not trusted_certificates.check_if_trusted_certificate(certificado, middle_certificates, trusted_certs):
                        data = json.dumps( {"Error": "Certificate was not validated"} ).encode( 'UTF-8' )
                        com.send_msg( key.fileobj, data )
                        remove_client(selector, key, socket_id, id_socket, is_player_validated, players_data, users_keys, users_keys_in_bytes)
                        continue

                    is_player_validated[key.fileobj] = True
                    #Temos de mandar a nossa chave publica
                    data = {"Success": "Certificado válido", 'public_key': repr(public_key)}
                    data_bytes = json.dumps(data).encode('UTF-8')
                    signature = my_asymmetric.sign_message(data_bytes, private_key)
                    com.send_msg( key.fileobj , json.dumps( {'data': data, 'digest': repr(signature) } ).encode( 'UTF-8' ) )
                    logs.write("Certificado válido", private_key)
                    continue
                
                if data['Command'] == "get audit log":
                    logs.write("User asked for audit log", private_key)
                    message = {"Command": "response", "audit log": logs.log_to_string()}
                    com.encrypt_sign_and_send_message(key.fileobj, message, users_keys[socket_id[key.fileobj]], private_key)

                if data['Command'] == "get users list":
                    logs.write("User asked for all user's public key", private_key)
                    response = {}
                    for i, public_key_client in users_keys_in_bytes.items():
                        response[int(i)] = repr(public_key_client) 
                    message = {"Command": "response", "users and keys": response}
                    com.encrypt_sign_and_send_message(key.fileobj, message, users_keys[socket_id[key.fileobj]], private_key)
                    
                if data['Command'] == 'game':
                    if data['init'] and data['op'] == 1:
                        if start:
                            logs.write("Error: Game already started", private_key)
                            data = json.dumps( {"Error": "Game already started"} )
                            data = data.encode( 'UTF-8' )
                            com.send_msg( key.fileobj, data )
                            continue
                        if key.fileobj not in is_player_validated or not is_player_validated[key.fileobj]:
                            logs.write("Error: User not verified", private_key)
                            data = json.dumps( {"Error": "User not verified"} )
                            data = data.encode( 'UTF-8' )
                            com.send_msg( key.fileobj, data )
                            continue
                        data['numbers'] = numbers
                        data['id'] = socket_id[key.fileobj]
                        if data['id'] != 0:
                            players_data[data['id']] = data
                        logs.write("User asked for deck", private_key)

                    elif data['op'] == 2 and data['type'] == 'c':
                        if start:
                            logs.write("Error: Game already started", private_key)
                            data = json.dumps( {"Error": "Game already started"} )
                            data = data.encode( 'UTF-8' )
                            com.send_msg( key.fileobj, data )
                            continue
                        deck = literal_eval(data['deck'])
                        logs.write("Caller send deck", private_key)

                    elif data['type'] == 'p' and data['op'] == 3:
                        if start:
                            message = {"Command": "Error", "Error": "Game already started"}
                            com.encrypt_sign_and_send_message(key.fileobj, message, users_keys[socket_id[key.fileobj]], private_key)
                            continue

                        players_data[data['id']]['play'] = True
                        message = {"Command": "Success", "Success": "Waiting for game to start..."}
                        com.encrypt_sign_and_send_message(key.fileobj, message, users_keys[socket_id[key.fileobj]], private_key)
                        logs.write("New player joined the game", private_key)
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
                        logs.write("Game started", private_key)
                        players = sorted([i for i in players_data.keys() if 'play' in players_data[i] and players_data[i]['play']])
                        
                        #Pedir os cartões de todos os jogadores
                        logs.write("Asking players their cards", private_key)
                        for i in players:
                            if 'play' in players_data[i] and players_data[i]['play']: #É um jogador, vou-lhe pedir um cartão
                                data = {"Command": "Send your card"}
                                com.encrypt_sign_and_send_message(id_socket[i], data, users_keys[i], private_key)
                                
                                
                                #Esperar que o jogador me envie o cartão e alterar as suas informações
                                data = com.receive_validate_and_decrypt_message( id_socket[i], users_keys[i], private_key)
                                #print("Data:", data)
                                #print("players_data:", players_data)
                                players_data[i]['card'] = data['card']
                                players_data[i]['card_signature'] = data['signature']
                        
                        #Enviar os cartões de todos os jogadores
                        logs.write("Sending all cards to all players", private_key)
                        for j in players:
                            if 'play' in players_data[j] and players_data[j]['play']:
                                cards = {i:(players_data[i]['card'], players_data[i]['card_signature']) for i in players if 'play' in players_data[i] and players_data[i]['play'] and i != j}
                                data = {"All_cards": repr(cards)}
                                com.encrypt_sign_and_send_message(id_socket[j], data, users_keys[j], private_key)

                        #Enviar o deck e receber o deck baralhado e encriptado um a um
                        logs.write("Sending deck and receiving it shuffled and encrypted by all players", private_key)
                        for i in players:
                            if 'play' in players_data[i] and players_data[i]['play']:
                                data = {"sort_deck": repr(deck)}
                                com.encrypt_sign_and_send_message(id_socket[i], data, users_keys[i], private_key)


                                data = com.receive_validate_and_decrypt_message( id_socket[i], users_keys[i], private_key )
                                deck = literal_eval(data['deck'])

                        #Enviar o deck final encriptado para todos os jogadores
                        logs.write("Sending deck after last encryption to all players", private_key)
                        for i in players:
                            if 'play' in players_data[i] and players_data[i]['play']:
                                data = {"final_deck": repr(deck)}
                                com.encrypt_sign_and_send_message(id_socket[i], data, users_keys[i], private_key)

                        
                        #Enviar os cards todos para o caller e o deck final encriptado
                        logs.write("Sending all cards and final deck to caller", private_key)
                        cards = {i:(players_data[i]['card'], players_data[i]['card_signature']) for i in players if 'play' in players_data[i] and players_data[i]['play']}
                        data = {"Command": "Cards and deck", "All_cards": repr(cards), "final_deck": repr(deck)}
                        com.encrypt_sign_and_send_message(id_socket[0], data, users_keys[0], private_key)


                        #Pedir a chave simétrica ao caller
                        logs.write("Asking caller for symetric key", private_key)
                        data = {"Command": "Send your symetric key"}
                        com.encrypt_sign_and_send_message(id_socket[0], data, users_keys[0], private_key)
                        data = com.receive_validate_and_decrypt_message( id_socket[0], users_keys[0], private_key )
                        deck_symetric_key[0] = literal_eval(data["symetric_key"])



                        #Pedir a chave simetrica de todos os jogadores
                        logs.write("Asking all players for symetric key", private_key)
                        for i in players:
                            if 'play' in players_data[i] and players_data[i]['play']:
                                data = {"Command": "Send your symetric key", "id": i}
                                com.encrypt_sign_and_send_message(id_socket[i], data, users_keys[i], private_key)

                                #Esperar que o jogador me envie a chave simetrica e alterar as suas informações
                                data = com.receive_validate_and_decrypt_message( id_socket[i], users_keys[i], private_key )
                                deck_symetric_key[i] = literal_eval(data['symetric_key'])

                        #Enviar a chave simetrica de todos os jogadores
                        logs.write("Sending all symetric keys to all players", private_key)
                        for j in players:
                            if 'play' in players_data[j] and players_data[j]['play']:
                                skeys = {i:deck_symetric_key[i] for i in players if 'play' in players_data[i] and players_data[i]['play'] and i != j}
                                skeys[0] = deck_symetric_key[0]
                                data = {"all_keys": repr(skeys)}
                                com.encrypt_sign_and_send_message(id_socket[j], data, users_keys[j], private_key)


                        #Esperar que os jogadores digam se o caller está a cheatar
                        logs.write("Waiting for all players to say if caller is cheating", private_key)
                        caller_cheating = False
                        for i in players:
                            if 'play' in players_data[i] and players_data[i]['play']:
                                data = com.receive_validate_and_decrypt_message( id_socket[i], users_keys[i], private_key)
                                if "Command" in data.keys() and data["Command"] == "Cheating":
                                    caller_cheating = True

                                
                        #Se o caller estiver a cheatar, avisar toda a gente que o jogo foi cancelado por cheating
                        if caller_cheating:
                            logs.write("Caller is cheating, game is over", private_key)
                            data = {"Command": "Cheating", "Message": "Caller was cheating"}
                            for j in players:
                                if 'play' in players_data[j] and players_data[j]['play']:
                                    com.encrypt_sign_and_send_message(id_socket[j], data, users_keys[j], private_key)
                            com.encrypt_sign_and_send_message(id_socket[0], data, users_keys[0], private_key)
                            #Limpar os dados necessário de fim de jogo
                            start = False
                            players_data.clear()
                            print("------------------------------------------------------------------")
                            continue

                        else:   #Senão estiver, então enviar as chaves de todos ao caller
                            logs.write("Sending all symetric keys to caller", private_key)
                            skeys = {i:deck_symetric_key[i] for i in players if 'play' in players_data[i] and players_data[i]['play']}
                            skeys[0] = deck_symetric_key[0]
                            data = {"Command": "Game", "all_keys": repr(skeys)}
                            com.encrypt_sign_and_send_message(id_socket[0], data, users_keys[0], private_key)

                        #Esperar que o caller diga se algum jogador está a cheatar
                        logs.write("Waiting for caller to say if any player is cheating", private_key)
                        data = com.receive_validate_and_decrypt_message( id_socket[0], users_keys[0], private_key )
                        
                        for i in literal_eval(data["Cheating_Players"]):
                            logs.write("Player " + str(i) + " is cheating", private_key)
                            print("Jogador banido:", i)
                            data = {"Command": "Cheating", "Message": "You were banned because of cheating"}
                            com.encrypt_sign_and_send_message(id_socket[i], data, users_keys[i], private_key)
                            remove_client_with_id(selector, i, socket_id, id_socket, is_player_validated, players_data, users_keys, users_keys_in_bytes)
                            players.remove(i)


                        #Receber do caller os vencedores
                        logs.write("Waiting for caller to send winners", private_key)
                        data = com.receive_validate_and_decrypt_message( id_socket[0], users_keys[0], private_key )
                        winners = literal_eval(data['winners'])
                        print(winners)

                        #Enviar uma mensagem aos jogadores com os vencedores
                        logs.write("Sending winners to all players", private_key)
                        for j in players:
                            if 'play' in players_data[j] and players_data[j]['play'] and j != 0:
                                # print("Enviei os winners para o jogador", j)
                                data = repr(winners)
                                com.encrypt_sign_and_send_message(id_socket[j], data, users_keys[j], private_key)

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
                    
                    # print("client id", socket_id[key.fileobj], key.fileobj)
                    com.encrypt_sign_and_send_message(key.fileobj, data, users_keys[socket_id[key.fileobj]], private_key)
                        
                        
def main():
    if len(sys.argv) != 2:
        print( 'Usage: %s port' % (sys.argv[0]) )
        sys.exit( 1 )

    with socket.socket( socket.AF_INET, socket.SOCK_STREAM ) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind( ('0.0.0.0', int(sys.argv[1]) ) )
        s.listen()
        try:
            dispatch(s)
        except:
            logs.file.close()
            s.close()

if __name__ == '__main__':
    main()
