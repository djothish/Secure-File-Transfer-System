from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP

def encrypt_aes_key(aes_key, public_key_path="public.pem", output_path="encrypted_aes_key.bin"):

    with open(public_key_path, "rb") as f:
        public_key = RSA.import_key(f.read())

    cipher = PKCS1_OAEP.new(public_key)

    encrypted_key = cipher.encrypt(aes_key)

    with open(output_path, "wb") as f:
        f.write(encrypted_key)

    print("AES key encrypted using RSA")
    return encrypted_key


if __name__ == "__main__":
    aes_key = b"CRYPTOGRAPHY"
    encrypt_aes_key(aes_key)
