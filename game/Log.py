from cryptography.hazmat.primitives import hashes
import calendar
import time
from cryptographyc_operations import my_asymmetric
from ast import literal_eval

class Log:
    def __init__(self) -> None:
        self.file = open("audit_log.log", "w")
        self.sequence = 0
        self.pre_line = "".encode("UTF-8")

    def write(self, text, key):
        current_GMT = time.gmtime()
        time_stamp = calendar.timegm(current_GMT)
        line_before_signature = "{0}\t{1}\t{2}\t{3}".format(self.sequence, time_stamp, digest(self.pre_line, "sha256"), text)
        signature = my_asymmetric.sign_message(line_before_signature.encode("UTF-8"), key)
        line = line_before_signature + "\t" + repr(signature) + "\n"
        self.file.write(line)
        #print(self.pre_line, type(self.pre_line))
        #print(line, type(line), "\n")
        self.pre_line = line.encode("UTF-8")
        self.sequence +=1
    
    def log_to_string(self):
        self.file.close()
        file = open("audit_log.log", "r")
        lines = file.read().split("\n")
        str_logs = ""
        for line in lines:
            str_logs += line + "\n"
        self.file = open("audit_log.log", "a")
        return str_logs


def verify(file_lines, key):
    pre_line = "".encode("UTF-8")
    lines = file_lines.split("\n")
    for line in lines:
        if not line:
            break
        linha = line + "\n"
        #print(line, type(line), "\n")
        hash = digest(pre_line,"sha256")
        file_hash = line.split("\t")[2]
        file_signature = line.split("\t")[4]
        text = "\t".join(line.split("\t")[:4])
        signature = my_asymmetric.verify_signiture(key, text.encode("UTF-8"), literal_eval(file_signature))
        #print(pre_line, file_hash, type(file_hash))
        #print(pre_line, type(pre_line))
        if str(hash) != file_hash:
            #print(type(str(hash)), type(file_hash))
            return (False, "hash")
        if not signature:
            return (False, "signature")
        pre_line = linha.encode("UTF-8")
    return True


def digest(line: bytes, method_name: str):

    content = line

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
    return digest.finalize()

    
