import logging
import sys
import socket
import selectors
import json
import Comunication as com
from cryptography_operations import gen_asym_key

from cryptography.hazmat.backends import default_backend as db
from cryptography.hazmat.primitives.hashes import SHA1, Hash
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography import x509
import binascii

from trusted_certificates import check_validity, get_trusted_certificates, check_if_trusted_certificate, get_trusted_chain, get_middle_certificates

logging.basicConfig(level=logging.DEBUG, filename='log.log', filemode='w', format=' %(asctime)s - %(levelname)s - %(message)s')
logging.debug("fds")
def win(deck,card):
    return all([k in deck for k in card])

def dispatch( srv_socket ):
    selector = selectors.DefaultSelector()

    N = 105
    numbers = [k for k in range(1, N+1)]

    deck = []

    players_data = dict()
    socket_id = dict()
    id_socket = dict()
    keys_id = dict()
    cards= dict()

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
                
                print( 'Client added:', clt_socket)
            # Client data is available for reading


            # Client data is available for reading
            else:
                data = com.recv_msg( key.fileobj )
                if data == None: # Socket closed
                    selector.unregister( key.fileobj )
                    key.fileobj.close()
                    delete_id = socket_id.pop(key.fileobj)
                    id_socket.pop(delete_id)
                    print('Client Removed:', key.fileobj)
                    # print( 'Client removed' )
                    continue    
                data = json.loads( data.decode( 'UTF-8' ) )
                if 'Method' in data.keys() and data['Method'] == 'Authentication':
                    #Proceder à verificação da autenticação
                    cert_der = data['Certificate']

                    certificado = x509.load_der_x509_certificate(bytes(cert_der))

                    #Validar o certificado
                    if not check_validity(certificado):
                        print("Given Certificate was not possible to validate")
                        data = json.dumps( {"Error": "Given Certificate was not possible to validate"} )
                        data = data.encode( 'UTF-8' )
                        m.send_msg( key.fileobj, data )
                        continue

                    
                    # openssl x509 -inform der -in certificate.cer -out certificate.pem este comando serviu para fazer a conversão do tipo de ficheiro dos certificados
                    trusted_certificates = get_trusted_certificates()
                    middle_certificates = get_middle_certificates()


                    #Neste caso não vamos ter uma cadeia de verificações, pois não vamos receber uma cadeia de certificados por parte do cliente mas apenas uma
                    print("Verificar a validade")
                    if not check_if_trusted_certificate(certificado, middle_certificates, trusted_certificates):
                        print("Server couldn't Validate Certificate")
                        data = json.dumps( {"Error": "Given Certificate was not possible to validate"} )
                        data = data.encode( 'UTF-8' )
                        com.send_msg( key.fileobj, data )
                        continue

                    #O cliente foi verificado
                    client_public_key = certificado.public_bytes(encoding=serialization.Encoding.PEM)
                    # print(client_public_key)
                    print("Cliente verificado com sucesso")

                    #O cliente foi verificado, portanto vou mandar uma mensagem encriptada com a pubkey dele de forma a que apenas ele possa ler
                    data = json.dumps( {"Success": "Certificado válido"} )
                    data = data.encode( 'UTF-8' )
                    m.send_msg( key.fileobj, data )
                    sys.exit(0)


                    #Agora que confio nele vou gerar uma private e public keys para poder falar com o cliente de forma encriptada
                    private_key = rsa.generate_private_key(
                        public_exponent=65537,
                        key_size=2048,
                    )
                    #key vai ser a minha chave privada
                    key = private_key.private_bytes(
                        encoding=serialization.Encoding.PEM,
                        format=serialization.PrivateFormat.TraditionalOpenSSL,
                        encryption_algorithm=serialization.NoEncryption()
                    )

                    # Gerar a chave publica através da chave privada
                    public_key = private_key.public_key()

                    # Serializar a public key para guardar num ficheiro
                    pem = public_key.public_bytes(
                        encoding=serialization.Encoding.PEM,
                        format=serialization.PublicFormat.SubjectPublicKeyInfo
                    )


                    # print("Public Key certificado:", certificado.public_bytes(encoding=serialization.Encoding.PEM))

                    # result = pubKey.verify(signature, digest, PKCS1v15(), SHA1())

                    # if result == False:
                    #     data = json.dumps( {"Error": "It was not possible to authenticate the user"} )
                    #     data = data.encode( 'UTF-8' )
                    #     m.send_msg( key.fileobj, data )
                    #     continue

                    # cert_data = binascii.hexlify(signature)
                    # print(cert_data)
                    # cert = x509.load_der_x509_certificate(cert_data, backend=db())

                    #Com isto vou então proceder à verificação do certificado
                    data = json.dumps( {"Error": "It was possible, but still testing"} )
                    data = data.encode( 'UTF-8' )
                    com.send_msg( key.fileobj, data )
                    continue



                if data['init'] and data['op'] == 1:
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
                      
                if data['type'] == 'p' and data['op'] ==5:
                    data['deck'] = deck
                    players_data[data['id']] = data
                data = json.dumps( data )
                data = data.encode( 'UTF-8' )
                com.send_mensage_encrypted( key.fileobj, data, private_key )
                

def main():
    if len(sys.argv) != 2:
        print( 'Usage: %s port' % (sys.argv[0]) )
        sys.exit( 1 )

    with socket.socket( socket.AF_INET, socket.SOCK_STREAM ) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind( ('0.0.0.0', int(sys.argv[1]) ) )
        s.listen()
        try:
            dispatch( s )
        except:
            s.close()

if __name__ == '__main__':
    main()
