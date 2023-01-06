import os
from cryptography import x509
from os import scandir
from datetime import datetime

def check_validity(cert):
    if datetime.now() >= cert.not_valid_before and datetime.now() <= cert.not_valid_after:
        return True
    return False


def get_middle_certificates():
    path = "cc_certificates"
    middle_certificates = scandir(path)
    middle_certificates_dict = {}
    for i in middle_certificates:
        #Check if is a directory
        if os.path.isdir(f"{path}/{i.name}"):
            continue

        if i.name == "ReadMe.md":
            continue

        #Read the certificate
        # print("Opening:",  f"{path}/{i.name}")
        f = open(f"{path}/{i.name}", "rb")
        pem_data = f.read()
        cert = x509.load_pem_x509_certificate(pem_data)

        #Check if is still valid
        if check_validity(cert):
            middle_certificates_dict[cert.subject] = cert
    
    return middle_certificates_dict

    
def get_trusted_certificates():
    path = "/home/emanuel/Desktop/SIO/project2/assignment-2---bingo-7/cc_certificates/Final PEM"
    # path = "/etc/ssl/certs"
    trusted_certificates = scandir(path)
    trusted_certificates_dict = {}
    for i in trusted_certificates:
        #Check if is a directory
        if os.path.isdir(f"{path}/{i.name}"):
            continue

        #Read the certificate
        #print("Opening:",  f"{path}/{i.name}")
        f = open(f"{path}/{i.name}", "rb")
        pem_data = f.read()
        cert = x509.load_pem_x509_certificate(pem_data)

        #Check if is still valid
        if check_validity(cert):
            trusted_certificates_dict[cert.subject] = cert
    
    return trusted_certificates_dict


def check_if_trusted_certificate(cert, inter_cert, trusted_certificates):
    visited = set()
    while True:
        if cert in visited:
            return False
        visited.add(cert)

        if cert.subject in trusted_certificates.keys() and cert == trusted_certificates[cert.subject] and check_validity(cert):
            return True
        
        # print("After first check")
        
        if cert.issuer == cert.subject:
            return False
        
        # print("After second check")
        
        if cert.issuer in trusted_certificates.keys() and check_validity(trusted_certificates[cert.issuer]):
            cert = trusted_certificates[cert.issuer]
            continue

        # print("After third check")
        
        if cert.issuer in inter_cert.keys() and check_validity(inter_cert[cert.issuer]):
            cert = inter_cert[cert.issuer]
            print("Middle Certificate found")
            continue
        
        # print("After last check")
        
        # print("Couldn't find parent certificate")
        return False

def get_trusted_chain(leaf_cert_name, inter_cert, trusted_certificates):
    f = open(leaf_cert_name, "rb")
    pem_data = f.read()
    cert = x509.load_pem_x509_certificate(pem_data)
    trusted_chain = []
    while True:
        trusted_chain.append(cert)
        if cert.subject in trusted_certificates.keys():
            if cert == trusted_certificates[cert.subject]:
                return trusted_chain
        
        if cert.issuer == cert.subject:
            return []
        
        if cert.issuer in inter_cert.keys():
            cert = inter_cert[cert.issuer]
            continue
        
        print("Couldn't find parent certificate")
        return []