import os
import base64
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.fernet import Fernet


#Generate a key for the encryption
def generate_key(password: str, salt:bytes):
    # Derive a key from the password and salt using PBKDF2
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
    )
    key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
    return key


def encrypt_file(file_path: str, password: str):
    # Generate a random salt
    salt = os.urandom(16)
    
    # Generate a key from the password and salt
    key = generate_key(password, salt)
    fernet = Fernet(key)

    # Read the file data
    with open(file_path, 'rb') as file:
        file_data = file.read()

    # Encrypt the file data
    encrypted_data = fernet.encrypt(file_data)

    # Save the encrypted data to a new file
    encrypted_file_path = file_path + '.enc'
    with open(encrypted_file_path, 'wb') as encrypted_file:
        encrypted_file.write(salt + encrypted_data)  # Prepend salt to the encrypted data

    print(f"File '{file_path}' has been encrypted and saved as '{encrypted_file_path}'.")

def decrypt_file(file_path: str, password: str):
    # Read the encrypted file data
    with open(file_path, 'rb') as file:
        file_data = file.read()
        salt = file_data[:16]  # Read the salt (first 16 bytes)
        encrypted_data = file_data[16:]  # Read the rest of the data

    # Generate a key from the password and salt
    key = generate_key(password, salt)
    fernet = Fernet(key)
    try:
        decrypted_data = fernet.decrypt(encrypted_data)

        # Remove .enc extension
        output_file = file_path.replace(".enc", "")

        with open(output_file, "wb") as file:
            file.write(decrypted_data)

        print(f"Decrypted file saved as: {output_file}")

    except:
        print("Invalid password or corrupted file.")


def main():
    print("FILE ENCRYPTION TOOL")
    print("1. Encrypt File")
    print("2. Decrypt File")

    choice = input("Choose an option: ")

    file_path = input("Enter file path: ")
    password = input("Enter password: ")

    if choice == "1":
        encrypt_file(file_path, password)

    elif choice == "2":
        decrypt_file(file_path, password)

    else:
        print("Invalid option.")

if __name__ == "__main__":
    main()