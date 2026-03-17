from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP

def decrypt_aes_key(private_key_path="private.pem", encrypted_key_path="encrypted_aes_key.bin"):

    with open(private_key_path, "rb") as f:
        private_key = RSA.import_key(f.read())

    cipher = PKCS1_OAEP.new(private_key)

    with open(encrypted_key_path, "rb") as f:
        encrypted_key = f.read()

    aes_key = cipher.decrypt(encrypted_key)

    print("Decrypted AES Key:", aes_key)
    return aes_key


if __name__ == "__main__":
    decrypt_aes_key()
