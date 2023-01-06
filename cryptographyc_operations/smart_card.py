import PyKCS11
import binascii
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend as db
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography.hazmat.primitives.hashes import SHA1, Hash

lib = '/usr/lib/x86_64-linux-gnu/pkcs11/opensc-pkcs11.so'

pkcs11 = PyKCS11.PyKCS11Lib()
pkcs11.load(lib)
slots = pkcs11.getSlotList(tokenPresent=True)

print(slots) ##lista 0, 1, 2, 3

slot = slots[0]

all_attr = list(PyKCS11.CKA.keys())

#Filter attributes
all_attributes = [e for e in all_attr if isinstance(e, int)]

session = pkcs11.openSession(slot)
session.login('7630') # DANGER!!! USE YOUR PINCODE!!

#### Search for objects and extract reference to private key and certificate

for obj in session.findObjects():
    attr = session.getAttributeValue(obj, all_attributes)

    attrDict = dict(list(zip(all_attributes, attr)))
    print("Type:", PyKCS11.CKO[attrDict[PyKCS11.CKA_CLASS]], "\tLabel:", attrDict[PyKCS11.CKA_LABEL])


cert_obj = session.findObjects([
                  (PyKCS11.CKA_CLASS, PyKCS11.CKO_CERTIFICATE),
                  (PyKCS11.CKA_LABEL, 'CITIZEN AUTHENTICATION CERTIFICATE')
                  ])[0]

#print("cert_obj", cert_obj)
cert_der_data = bytes(cert_obj.to_dict()['CKA_VALUE'])
#print("cert_data", cert_der_data)

mechanism = PyKCS11.Mechanism(PyKCS11.CKM_SHA1_RSA_PKCS, None)

text = b'text to sign'

private_key = session.findObjects([(PyKCS11.CKA_CLASS, PyKCS11.CKO_PRIVATE_KEY)])[0]
signature = bytes(session.sign(private_key, text, mechanism))

cert_data = binascii.hexlify(signature)
print("signature: ", cert_data)


cert = x509.load_der_x509_certificate(cert_der_data, backend=db())

md = Hash(SHA1(), backend=db())
md.update(text)
digest = text

public_key = cert.public_key()
print("public key", public_key)

result = public_key.verify(
    signature,
    digest,
    PKCS1v15(),
    SHA1()
)

print(result)