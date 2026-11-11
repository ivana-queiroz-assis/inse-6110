from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Signature import pss
from Crypto.Hash import SHA256

DOCUMENT_PATH = 'inse-6110-project.pdf'

class Lawyer:
     
    def __init__(self, name):
        self.name = name
        self.rsa_private_key = None
        self.rsa_public_key = None   

    def generate_rsa_keys(self):
        key = RSA.generate(2048)
        self.rsa_private_key = key
        self.rsa_public_key = key.public_key()
        prefix = self.name
        with open(f'{prefix}_public_key_file.pem', 'wb') as puk:
            puk.write(self.rsa_public_key.export_key(format='PEM'))

        with open(f'{prefix}_private_file.pem', 'wb') as prk:
            prk.write(self.rsa_private_key .export_key(format='PEM'))    

def generate_aes_private_key():
    return get_random_bytes(32)

def sign(document, sender):
    with open( f'{sender.name}_private_file.pem', 'rt') as prk:
        private_key = RSA.import_key(prk.read())

    signature = pss.new(private_key).sign(SHA256.new(document))

    with open('signature_file', 'wb') as signature_file:
        signature_file.write(signature)
    return signature

def verify(document, signature, sender_public_key):
    try: 
        pss.new(sender_public_key).verify(SHA256.new(document), signature)
        print('Signature is valid')
    except( ValueError, TypeError):
        print('Signature is invalid')
        
def encrypt_data_with_AES( aes_symmetric_key, data):
    cipher_aes = AES.new (aes_symmetric_key, AES.MODE_GCM )
    cipher_text, tag = cipher_aes.encrypt_and_digest(data)
    return cipher_text, tag, cipher_aes.nonce

def encryption_AES_key_with_public_RSA(rsa_public_key, aes_symmetric_key ):
    encryption_rsa = PKCS1_OAEP.new(rsa_public_key, hashAlgo=SHA256)
    return encryption_rsa.encrypt(aes_symmetric_key)

    
def send( lawyerSender ,lawyerReceiver, document):
    aes_private_key = generate_aes_private_key()
    signature = sign(document, lawyerSender)
    encrypted_aes_key= encryption_AES_key_with_public_RSA( lawyerReceiver.rsa_public_key, aes_private_key)
    ciphertext,tag, nonce = encrypt_data_with_AES (aes_private_key, document)
    send_via_internet(signature, ciphertext, encrypted_aes_key)

    json = {
        'signature': signature,
        'aes_encrypted': encrypted_aes_key,
        'ciphertext': ciphertext,
        'tag': tag,
        'nonce': nonce

    }
    print(json)
    return json

def send_via_internet(signature, ciphertext, encrypted_aes_key):
    print('Lawyer received the document encrypted, signature and the aes symmetric key! ')

def read_file():
    with open(DOCUMENT_PATH, 'rb') as file:
        document = file.read()
    return document  


if __name__ == "__main__":
    # Encryption
    original_document = read_file()
    lawyerSender = Lawyer('Ivana')
    lawyerSender.generate_rsa_keys()

    lawyerReceiver = Lawyer('Karen')
    lawyerReceiver.generate_rsa_keys()

    request = send(lawyerSender, lawyerReceiver, original_document)

    
   
