from cryptography.hazmat.primitives import hashes
import argparse



def digest(file_name, method_name):

    content = ""
    with open(file_name, "rb") as file:
        content = file.read()

    if method_name == "sha256":
        digest = hashes.Hash(hashes.SHA256())
    elif method_name == "sha384":
        digest = hashes.Hash(hashes.SHA384())
    elif method_name == "sha512":
        digest = hashes.Hash(hashes.SHA512())
    elif method_name == "blake":
        digest = hashes.Hash(hashes.BLAKE2b(64))
    else:
        digest = hashes.Hash(hashes.MD5())

    digest.update(content)
    print(digest.finalize())

    # filestore = open(file_name, 'wb')
    # filestore.write(deciphered_text)
    # filestore.close()



if __name__ == "__main__":
    parser = argparse.ArgumentParser("Sifrador - Descifrador de ficheiros")
    parser.add_argument('file', help='name of the file to digest')
    parser.add_argument('m', help='name of digest method')
    
    args = parser.parse_args()
    #print(args)
    digest(args.file, args.m)