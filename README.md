# Secure File Transfer System

This project implements a secure file transfer workflow using:
- AES-256-GCM for file encryption (confidentiality + authentication)
- RSA-2048 for AES key exchange
- SHA-256 for integrity verification

## Current Project Structure

- secure_file_transfer.py: Main entry point (menu, send, receive, audit)
- sample.txt: Demo input file
- modules/: Helper modules
  - hashing.py
  - rsa_keys.py
  - rsa_encrypt.py
  - rsa_decrypt.py
  - security_audit.py (wrapper)
  - mitm_attack_demo.py (network MITM demo)

## Current Workflow

### 1) Send Workflow (Sender Side)
1. Checks RSA keys (creates them if missing).
2. Reads input file.
3. Computes SHA-256 hash of plaintext.
4. Generates random AES-256 key and nonce.
5. Encrypts file using AES-GCM.
6. Encrypts AES key using RSA public key.
7. Saves transfer package:
   - encrypted_file.bin
   - encrypted_aes_key.bin
   - metadata.json (contains SHA-256, nonce, tag, note)

### 2) Receive Workflow (Receiver Side)
1. Loads transfer package files.
2. Decrypts AES key using RSA private key.
3. Decrypts encrypted file using AES-GCM.
4. Verifies AES-GCM authentication tag (detects ciphertext tampering).
5. Recomputes SHA-256 and compares with metadata hash.
6. Prints integrity status.

### 3) Security Audit Workflow
The integrated audit validates the full system:
1. Normal encrypt + package flow.
2. Normal decrypt + verify flow.
3. Optional tamper test (flips one byte in encrypted file).
4. Confirms tampering is detected.

## How to Run

## Prerequisite
Install dependency:

python -m pip install pycryptodome

### Option A: Beginner Menu
Run:

python secure_file_transfer.py

Menu options:
1. Send (Encrypt + Package)
2. Receive (Decrypt + Verify)
3. Security Audit (Full Validation)

### Option B: Direct Commands
Send:

python secure_file_transfer.py send --input sample.txt --out transfer_package --note "demo"

Receive:

python secure_file_transfer.py receive --package transfer_package

Audit:

python secure_file_transfer.py audit --input sample.txt --package audit_transfer_package

Audit without tamper step:

python secure_file_transfer.py audit --input sample.txt --package audit_transfer_package --skip-tamper

## MITM Scenario Note
- The integrated audit already demonstrates modification detection by simulated tampering.
- A separate live socket MITM relay demo exists in modules/mitm_attack_demo.py.
- So, MITM behavior is covered conceptually in audit and explicitly in the dedicated demo script.

## Output You Should Expect
- Normal receive: Integrity Verified: File not modified
- Tampered receive: AES-GCM authentication fails and prints tampering alert
