import PyKCS11

def connect_to_cc(pin):
    pkcs11 = PyKCS11.PyKCS11Lib()
    lib = '/usr/lib/x86_64-linux-gnu/pkcs11/opensc-pkcs11.so'
    pkcs11.load(lib)
    slots = pkcs11.getSlotList(tokenPresent=True)
    slot = slots[0]    #Aqui tenho de ver uma forma de escolher o cc sem ser hard coded

    #Ligar-me à sessão do cc
    session = pkcs11.openSession(slot)
    session.login(pin)

    return session

def send_certificate(session):
    cert = session.findObjects([(PyKCS11.CKA_CLASS, PyKCS11.CKO_CERTIFICATE)])[0]
    cka_value, cka_id = session.getAttributeValue(cert, [PyKCS11.CKA_VALUE, PyKCS11.CKA_ID])
    cert_der = bytes(cka_value)

    #If I want the full certificate i can do something like:
    #certificado = x509.load_der_x509_certificate(bytes(cka_value))
    #And to get the public key from the certificate
    # client_public_key = certificado.public_bytes(encoding=serialization.Encoding.PEM)

    return cka_value