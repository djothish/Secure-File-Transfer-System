import argparse
import json
import os
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

from modules.hashing import generate_hash, generate_hash_from_bytes
from modules.rsa_decrypt import decrypt_aes_key
from modules.rsa_encrypt import encrypt_aes_key
from modules.rsa_keys import generate_keys


def log_step(step_no, message):
    print(f"\n[STEP {step_no}] {message}")


def ask_input(prompt_text, default_value=None):
    if default_value is None:
        return input(f"{prompt_text}: ").strip()
    value = input(f"{prompt_text} [{default_value}]: ").strip()
    return value if value else default_value


def ask_optional_input(prompt_text):
    value = input(f"{prompt_text} (press Enter to skip): ").strip()
    return value if value else None


def ensure_rsa_keys(private_key_path="private.pem", public_key_path="public.pem"):
    if not os.path.exists(private_key_path) or not os.path.exists(public_key_path):
        print("[INFO] RSA key pair not found. Generating new keys...")
        generate_keys(private_key_path=private_key_path, public_key_path=public_key_path)
    else:
        print("[INFO] RSA key pair already available.")


def build_transfer_package(input_file, output_dir="transfer_package", transfer_note=""):
    print("\n=== SECURE SEND WORKFLOW STARTED ===")

    log_step(1, "Checking RSA keys")
    ensure_rsa_keys()

    log_step(2, "Validating input file")
    input_path = Path(input_file)
    if not input_path.exists():
        raise FileNotFoundError(f"Input file not found: {input_file}")
    print(f"[INFO] Input file found: {input_path.resolve()}")

    log_step(3, "Preparing transfer package directory")
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    print(f"[INFO] Package directory: {output_path.resolve()}")

    log_step(4, "Reading file and calculating SHA-256 hash")
    plaintext = input_path.read_bytes()
    file_hash = generate_hash(str(input_path))
    print(f"[INFO] File size: {len(plaintext)} bytes")
    print(f"[INFO] SHA-256: {file_hash}")

    log_step(5, "Generating AES-256 key and nonce")
    aes_key = get_random_bytes(32)
    nonce = get_random_bytes(12)

    log_step(6, "Encrypting file with AES-256-GCM")
    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    print(f"[INFO] Ciphertext size: {len(ciphertext)} bytes")

    log_step(7, "Encrypting AES key with RSA public key")
    encrypted_key = encrypt_aes_key(
        aes_key,
        public_key_path="public.pem",
        output_path=str(output_path / "encrypted_aes_key.bin"),
    )
    print(f"[INFO] RSA-encrypted AES key size: {len(encrypted_key)} bytes")

    log_step(8, "Saving encrypted file and metadata")
    (output_path / "encrypted_file.bin").write_bytes(ciphertext)

    metadata = {
        "original_filename": input_path.name,
        "sha256": file_hash,
        "aes_mode": "AES-256-GCM",
        "nonce": nonce.hex(),
        "tag": tag.hex(),
        "transfer_note": transfer_note,
    }
    (output_path / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    log_step(9, "Package creation completed")
    print("Secure transfer package created.")
    print(f"- Encrypted file: {output_path / 'encrypted_file.bin'}")
    print(f"- RSA encrypted AES key: {output_path / 'encrypted_aes_key.bin'}")
    print(f"- Metadata + SHA-256: {output_path / 'metadata.json'}")
    print(f"Original SHA-256: {file_hash}")
    if transfer_note:
        print(f"Transfer Note: {transfer_note}")
    print("=== SECURE SEND WORKFLOW FINISHED ===\n")

    return {
        "encrypted_key": encrypted_key,
        "ciphertext": ciphertext,
        "metadata": metadata,
    }


def receive_and_decrypt(package_dir="transfer_package", output_file=None):
    print("\n=== SECURE RECEIVE WORKFLOW STARTED ===")

    log_step(1, "Validating transfer package")
    package_path = Path(package_dir)
    metadata_path = package_path / "metadata.json"
    encrypted_file_path = package_path / "encrypted_file.bin"
    encrypted_key_path = package_path / "encrypted_aes_key.bin"

    if not metadata_path.exists() or not encrypted_file_path.exists() or not encrypted_key_path.exists():
        raise FileNotFoundError("Incomplete transfer package. Expected metadata.json, encrypted_file.bin, encrypted_aes_key.bin")
    print(f"[INFO] Package directory: {package_path.resolve()}")

    log_step(2, "Loading metadata")
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    nonce = bytes.fromhex(metadata["nonce"])
    tag = bytes.fromhex(metadata["tag"])
    print(f"[INFO] Original filename: {metadata.get('original_filename')}")
    if metadata.get("transfer_note"):
        print(f"[INFO] Sender note: {metadata['transfer_note']}")

    log_step(3, "Decrypting AES key with RSA private key")
    aes_key = decrypt_aes_key(
        private_key_path="private.pem",
        encrypted_key_path=str(encrypted_key_path),
    )

    log_step(4, "Decrypting encrypted file with AES-256-GCM")
    ciphertext = encrypted_file_path.read_bytes()
    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    try:
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError:
        print("[ALERT] Tampering detected: encrypted file/authentication tag was modified.")
        print("[ALERT] AES-GCM authentication failed (MAC check failed).")
        print("=== SECURE RECEIVE WORKFLOW FINISHED ===\n")
        return {
            "output_path": None,
            "expected_hash": metadata["sha256"],
            "recalculated_hash": None,
            "integrity_ok": False,
            "auth_ok": False,
            "error": "MAC check failed",
        }

    if output_file is None:
        output_file = f"received_{metadata.get('original_filename', 'file.bin')}"

    log_step(5, "Writing decrypted file")
    output_path = package_path / output_file
    output_path.write_bytes(plaintext)

    log_step(6, "Verifying SHA-256 integrity")
    recalculated_hash = generate_hash_from_bytes(plaintext)
    original_hash = metadata["sha256"]

    print("Decryption complete.")
    print(f"- Decrypted output: {output_path}")
    print(f"- Expected SHA-256:   {original_hash}")
    print(f"- Recalculated SHA-256: {recalculated_hash}")

    if recalculated_hash == original_hash:
        print("Integrity Verified: File not modified")
    else:
        print("Integrity FAILED: File may have been tampered")
    print("=== SECURE RECEIVE WORKFLOW FINISHED ===\n")

    return {
        "output_path": str(output_path),
        "expected_hash": original_hash,
        "recalculated_hash": recalculated_hash,
        "integrity_ok": recalculated_hash == original_hash,
    }


def run_security_audit(input_file="sample.txt", package_dir="audit_transfer_package", include_tamper_test=True):
    print("\n" + "=" * 52)
    print("INITIATING SECURITY AUDIT")
    print("=" * 52)
    print("[AUDIT] Goal: Validate confidentiality, key exchange, and integrity")

    if not Path(input_file).exists():
        raise FileNotFoundError(f"Audit input file not found: {input_file}")

    print(f"[AUDIT] Using input file: {input_file}")
    print(f"[AUDIT] Using package dir: {package_dir}")

    print("\n[AUDIT-1] Encrypt + Package (AES + RSA + SHA-256 metadata)")
    build_transfer_package(input_file=input_file, output_dir=package_dir, transfer_note="security audit")

    encrypted_path = Path(package_dir) / "encrypted_file.bin"
    if encrypted_path.exists() and encrypted_path.read_bytes() != Path(input_file).read_bytes():
        print("PASS: Ciphertext differs from plaintext (confidentiality validated)")
    else:
        print("FAIL: Ciphertext validation failed")

    print("\n[AUDIT-2] Decrypt + Verify (normal path)")
    normal_result = receive_and_decrypt(package_dir=package_dir)
    if normal_result.get("integrity_ok"):
        print("PASS: Normal decrypt path integrity validated")
    else:
        print("FAIL: Normal decrypt path integrity failed")

    if include_tamper_test:
        print("\n[AUDIT-3] Tamper Detection Test")
        tamper_path = Path(package_dir) / "encrypted_file.bin"
        tampered = bytearray(tamper_path.read_bytes())
        if tampered:
            tampered[0] ^= 0x01
            tamper_path.write_bytes(bytes(tampered))
            print("[AUDIT] Simulated modification: flipped 1 byte in encrypted_file.bin")

        tamper_result = receive_and_decrypt(package_dir=package_dir, output_file="tampered_should_fail.bin")
        if not tamper_result.get("integrity_ok", False):
            print("PASS: Tampering detected successfully")
        else:
            print("FAIL: Tampering was not detected")

    print("\n" + "=" * 52)
    print("SECURITY AUDIT COMPLETE")
    print("=" * 52 + "\n")


def main():
    parser = argparse.ArgumentParser(description="Secure File Transfer: AES file encryption + RSA key exchange + SHA-256 integrity")
    subparsers = parser.add_subparsers(dest="command", required=False)

    send_parser = subparsers.add_parser("send", help="Encrypt a file and create transfer package")
    send_parser.add_argument("--input", required=False, help="Path to plaintext file")
    send_parser.add_argument("--out", default="transfer_package", help="Output package directory")
    send_parser.add_argument("--note", default="", help="Optional transfer note/message")
    send_parser.add_argument("--interactive", action="store_true", help="Prompt for input values")

    recv_parser = subparsers.add_parser("receive", help="Decrypt transfer package and verify integrity")
    recv_parser.add_argument("--package", default="transfer_package", help="Transfer package directory")
    recv_parser.add_argument("--output", default=None, help="Output filename for decrypted file")
    recv_parser.add_argument("--interactive", action="store_true", help="Prompt for input values")

    audit_parser = subparsers.add_parser("audit", help="Run integrated security audit")
    audit_parser.add_argument("--input", default="sample.txt", help="Input file for audit")
    audit_parser.add_argument("--package", default="audit_transfer_package", help="Audit package directory")
    audit_parser.add_argument("--skip-tamper", action="store_true", help="Skip tamper detection test")

    subparsers.add_parser("menu", help="Open simple interactive menu (recommended for beginners)")

    args = parser.parse_args()

    if args.command is None or args.command == "menu":
        print("\n=== SECURE FILE TRANSFER MENU ===")
        print("1) Send (Encrypt + Package)")
        print("2) Receive (Decrypt + Verify)")
        print("3) Security Audit (Full Validation)")
        choice = ask_input("Choose option", "1")

        if choice == "1":
            input_file = ask_input("Enter input file path", "sample.txt")
            output_dir = ask_input("Enter output package directory", "transfer_package")
            note = ask_optional_input("Enter optional transfer note")
            build_transfer_package(input_file=input_file, output_dir=output_dir, transfer_note=note or "")
            return

        if choice == "2":
            package_dir = ask_input("Enter transfer package directory", "transfer_package")
            output_file = ask_optional_input("Enter output filename")
            receive_and_decrypt(package_dir=package_dir, output_file=output_file)
            return

        if choice == "3":
            input_file = ask_input("Enter audit input file", "sample.txt")
            package_dir = ask_input("Enter audit package directory", "audit_transfer_package")
            tamper_choice = ask_input("Include tamper test? (y/n)", "y").lower()
            run_security_audit(
                input_file=input_file,
                package_dir=package_dir,
                include_tamper_test=(tamper_choice != "n"),
            )
            return

        raise ValueError("Invalid menu choice. Use 1 for send or 2 for receive.")

    if args.command == "send":
        input_file = args.input
        output_dir = args.out
        note = args.note

        if args.interactive:
            print("\n[INTERACTIVE MODE] Secure Send")
            input_file = ask_input("Enter input file path", input_file)
            output_dir = ask_input("Enter output package directory", output_dir)
            note = ask_input("Enter optional transfer note", note)

        if not input_file:
            raise ValueError("--input is required unless provided in --interactive mode")

        build_transfer_package(input_file=input_file, output_dir=output_dir, transfer_note=note)
    elif args.command == "receive":
        package_dir = args.package
        output_file = args.output

        if args.interactive:
            print("\n[INTERACTIVE MODE] Secure Receive")
            package_dir = ask_input("Enter transfer package directory", package_dir)
            output_file = ask_optional_input("Enter output filename")

        receive_and_decrypt(package_dir=package_dir, output_file=output_file)
    elif args.command == "audit":
        run_security_audit(
            input_file=args.input,
            package_dir=args.package,
            include_tamper_test=not args.skip_tamper,
        )


if __name__ == "__main__":
    main()
