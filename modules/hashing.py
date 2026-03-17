import hashlib

# Function to generate SHA-256 hash of a file
def generate_hash(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        while True:
            data = file.read(4096)
            if not data:
                break
            sha256.update(data)

    return sha256.hexdigest()


def generate_hash_from_bytes(data):
    return hashlib.sha256(data).hexdigest()


# Sender side
def sender(file_path):
    print("----- Sender Side -----")
    
    file_hash = generate_hash(file_path)
    
    print("File:", file_path)
    print("Generated SHA-256 Hash:", file_hash)
    
    return file_hash


# Receiver side
def receiver(file_path, received_hash):
    print("\n----- Receiver Side -----")
    
    new_hash = generate_hash(file_path)
    
    print("Received Hash:", received_hash)
    print("Recalculated Hash:", new_hash)
    
    if new_hash == received_hash:
        print("Integrity Verified: File not modified")
    else:
        print("Warning: File has been tampered!")


if __name__ == "__main__":
    file = "sample.txt"
    sent_hash = sender(file)
    input()
    receiver(file, sent_hash)
