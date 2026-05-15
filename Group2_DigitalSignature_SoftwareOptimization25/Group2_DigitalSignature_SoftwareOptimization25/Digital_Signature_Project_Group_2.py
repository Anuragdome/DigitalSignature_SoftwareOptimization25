import os
import tkinter as tk
from tkinter import filedialog, messagebox
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature

current_file = None

#Generating the key
def generate_key_pair(name):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    with open(f"private_key_{name}.pem", "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))

    with open(f"public_key_{name}.pem", "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))

    messagebox.showinfo("Keys Generated", f"{name.capitalize()}'s RSA key pair generated!")

def generate_all_keys():
    generate_key_pair("alice")
    generate_key_pair("bob")

#Signing of Document
def sign_file(file_to_sign):
    try:
        with open("private_key_alice.pem", "rb") as key_file:
            private_key = serialization.load_pem_private_key(key_file.read(), password=None)

        with open(file_to_sign, "rb") as f:
            data = f.read()

        signature = private_key.sign(
            data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )

        with open("generated_signature.bin", "wb") as sig_file:
            sig_file.write(signature)

        status_label.config(text=f"File signed successfully.", fg="green")
        messagebox.showinfo("Success", f"'{os.path.basename(file_to_sign)}' signed successfully.")
    except Exception as e:
        status_label.config(text="Signing failed.", fg="red")
        messagebox.showerror("Error", f"Signing failed: {str(e)}")

#Verification with Alice's Key
def verify_signature(file_to_verify):
    try:
        with open("public_key_alice.pem", "rb") as key_file:
            public_key = serialization.load_pem_public_key(key_file.read())

        with open(file_to_verify, "rb") as f:
            content = f.read()

        with open("generated_signature.bin", "rb") as sig_file:
            sig_data = sig_file.read()

        public_key.verify(
            sig_data,
            content,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        status_label.config(text="Signature is VALID ", fg="green")
        messagebox.showinfo("Verification", "Signature is VALID. The file is authentic.")
    except InvalidSignature:
        status_label.config(text="Signature INVALID ", fg="red")
        messagebox.showerror("Invalid", "Signature is INVALID. The file may be tampered.")
    except Exception as e:
        messagebox.showerror("Error", f"Verification failed: {str(e)}")

#Bob Verifies the document with Alice's key
def bob_verifies_with_alices_key():
    try:
        with open("public_key_alice.pem", "rb") as key_file:
            alices_public_key = serialization.load_pem_public_key(key_file.read())

        with open(current_file, "rb") as f:
            content = f.read()

        with open("generated_signature.bin", "rb") as sig_file:
            sig_data = sig_file.read()

        alices_public_key.verify(
            sig_data,
            content,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        status_label.config(text="Bob using Alice's key: Signature VALID ", fg="green")
        messagebox.showinfo("Verification", "Bob successfully verified the file using Alice's public key.")
    except InvalidSignature:
        status_label.config(text="Bob using Alice's key: Signature INVALID ", fg="red")
        messagebox.showerror("Verification", "Bob could not verify the file — invalid signature.")
    except Exception as e:
        messagebox.showerror("Error", f"Verification failed: {str(e)}")


#Verifying with Bob's key
def verify_with_wrong_key(file_to_verify):
    try:
        with open("public_key_bob.pem", "rb") as key_file:
            wrong_public_key = serialization.load_pem_public_key(key_file.read())

        with open(file_to_verify, "rb") as f:
            content = f.read()

        with open("generated_signature.bin", "rb") as sig_file:
            sig_data = sig_file.read()

        wrong_public_key.verify(
            sig_data,
            content,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        status_label.config(text="Bob's Key: Signature VALID  (Unexpected)", fg="orange")
        messagebox.showinfo("Verification", "Signature is VALID (unexpected with Bob's key).")
    except InvalidSignature:
        status_label.config(text="Bob's Key: Signature INVALID  (Expected)", fg="blue")
        messagebox.showinfo("Verification", "Bob's Key: Signature is INVALID (as expected).")
    except Exception as e:
        messagebox.showerror("Error", f"Verification failed with Bob's key: {str(e)}")

# File Tampering

def tamper_file():
    if not current_file:
        messagebox.showwarning("Warning", "Please select a file first.")
        return
    try:
        with open(current_file, "a") as f:
            f.write("\nThis line simulates tampering.")
        status_label.config(text="File has been tampered!", fg="red")
        messagebox.showinfo("Tamper", "File has been tampered with.")
    except Exception as e:
        messagebox.showerror("Error", f"Tampering failed: {str(e)}")

# Selecting the file
def browse_file():
    global current_file
    file_path = filedialog.askopenfilename()
    if file_path:
        current_file = file_path
        file_label.config(text=f"Selected File: {os.path.basename(file_path)}")
        status_label.config(text="File selected. Ready to sign or verify.", fg="black")

# GUI
app = tk.Tk()
app.title(" Digital Signature Project ")
app.geometry("500x460")
app.resizable(False, False)

# Heading
tk.Label(app, text="Digital Signature of Text Document (By- Group 2)", font=("Arial", 14, "bold")).pack(pady=10)

# Buttons

btn_frame = tk.Frame(app)
btn_frame.pack(pady=5)

tk.Button(btn_frame, text=" Generate Keys", width=28, command=generate_all_keys).grid(row=0, column=0, padx=5, pady=5)
tk.Button(btn_frame, text=" Select File", width=28, command=browse_file).grid(row=1, column=0, padx=5, pady=5)
tk.Button(btn_frame, text=" Sign File as Alice", width=28, command=lambda: sign_file(current_file)).grid(row=2, column=0, padx=5, pady=5)
tk.Button(btn_frame, text=" Verify with Alice's Key", width=28, command=lambda: verify_signature(current_file)).grid(row=3, column=0, padx=5, pady=5)
tk.Button(btn_frame, text=" Bob Verifies with Alice's Key", width=28, command=bob_verifies_with_alices_key).grid(row=5, column=0, padx=5, pady=5)
tk.Button(btn_frame, text=" Verify with Bob's Key ", width=28, command=lambda: verify_with_wrong_key(current_file)).grid(row=4, column=0, padx=5, pady=5)
tk.Button(btn_frame, text=" Tamper the File", width=28, command=tamper_file).grid(row=6, column=0, padx=5, pady=5)

# File status label
file_label = tk.Label(app, text="No file selected", fg="gray")
file_label.pack(pady=5)

# Result status label
status_label = tk.Label(app, text="", font=("Arial", 11))
status_label.pack(pady=5)

# Run the GUI
app.mainloop()
