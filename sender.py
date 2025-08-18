import customtkinter as ctk
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from Crypto.Cipher import AES, ChaCha20, Salsa20, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256, HMAC
from Crypto.Protocol.KDF import HKDF
import os
import json
import traceback
import threading
import struct

# --- Secure Cryptographic Engine ---
class CryptoEngine:
    def encrypt(self, data: bytes, public_key_pem: str, session_key: bytes, algo_chain: list) -> bytes:
        if not algo_chain: raise ValueError("Algorithm chain cannot be empty.")
        recipient_key = RSA.import_key(public_key_pem)
        cipher_rsa = PKCS1_OAEP.new(recipient_key)
        encrypted_session_key = cipher_rsa.encrypt(session_key)
        current_data = data
        encryption_metadata = []
        extra_keys = algo_chain.count("Salsa20") + algo_chain.count("ChaCha20")
        num_keys_needed = len(algo_chain) + extra_keys
        salt = get_random_bytes(16)
        derived_keys = HKDF(master=session_key, key_len=32, salt=salt, hashmod=SHA256, num_keys=num_keys_needed)
        if num_keys_needed == 1: derived_keys = [derived_keys]
        key_cursor = 0
        for algo_name in algo_chain:
            if algo_name == "AES-256 (GCM)":
                layer_key = derived_keys[key_cursor]; key_cursor += 1
                cipher = AES.new(layer_key, AES.MODE_GCM)
                current_data, tag = cipher.encrypt_and_digest(current_data)
                encryption_metadata.append({'algo': algo_name, 'nonce': cipher.nonce.hex(), 'tag': tag.hex()})
            elif algo_name in ["ChaCha20", "Salsa20"]:
                cipher_key = derived_keys[key_cursor]; hmac_key = derived_keys[key_cursor + 1]; key_cursor += 2
                cipher = ChaCha20.new(key=cipher_key) if algo_name == "ChaCha20" else Salsa20.new(key=cipher_key)
                nonce = cipher.nonce; ciphertext = cipher.encrypt(current_data)
                hmac = HMAC.new(hmac_key, digestmod=SHA256); hmac.update(nonce + ciphertext); tag = hmac.digest()
                current_data = ciphertext
                encryption_metadata.append({'algo': algo_name, 'nonce': nonce.hex(), 'tag': tag.hex()})
        final_payload = {'rsa_protected_session_key': encrypted_session_key.hex(), 'hkdf_salt': salt.hex(), 'encryption_metadata': encryption_metadata, 'final_ciphertext': current_data.hex()}
        return json.dumps(final_payload).encode('utf-8')

    def decrypt(self, rsa_key, encrypted_data: bytes) -> bytes:
        if not rsa_key: raise ValueError("Decryption failed: Your private key is not loaded.")
        try:
            payload = json.loads(encrypted_data.decode('utf-8'))
            encrypted_session_key = bytes.fromhex(payload['rsa_protected_session_key'])
            salt = bytes.fromhex(payload['hkdf_salt'])
            metadata_chain = payload['encryption_metadata']
            current_data = bytes.fromhex(payload['final_ciphertext'])
            cipher_rsa = PKCS1_OAEP.new(rsa_key)
            session_key = cipher_rsa.decrypt(encrypted_session_key)
            algo_list = [m['algo'] for m in metadata_chain]
            extra_keys = algo_list.count("Salsa20") + algo_list.count("ChaCha20")
            num_keys_needed = len(metadata_chain) + extra_keys
            derived_keys = HKDF(master=session_key, key_len=32, salt=salt, hashmod=SHA256, num_keys=num_keys_needed)
            if num_keys_needed == 1: derived_keys = [derived_keys]
            key_cursor = num_keys_needed
            for metadata in reversed(metadata_chain):
                algo_name = metadata['algo']; nonce = bytes.fromhex(metadata['nonce']); tag = bytes.fromhex(metadata['tag'])
                if algo_name == "AES-256 (GCM)":
                    key_cursor -= 1; layer_key = derived_keys[key_cursor]
                    cipher = AES.new(layer_key, AES.MODE_GCM, nonce=nonce)
                    current_data = cipher.decrypt_and_verify(current_data, tag)
                elif algo_name in ["ChaCha20", "Salsa20"]:
                    key_cursor -= 2; cipher_key = derived_keys[key_cursor]; hmac_key = derived_keys[key_cursor + 1]
                    hmac = HMAC.new(hmac_key, digestmod=SHA256); hmac.update(nonce + current_data)
                    if hmac.digest() != tag: raise ValueError(f"Message authentication failed for {algo_name} layer.")
                    cipher = ChaCha20.new(key=cipher_key, nonce=nonce) if algo_name == "ChaCha20" else Salsa20.new(key=cipher_key, nonce=nonce)
                    current_data = cipher.decrypt(current_data)
            return current_data
        except Exception as e:
            print(f"Decryption error trace: {traceback.format_exc()}"); raise ValueError("Decryption failed. File may be corrupt, or a key is incorrect.")

# --- Main Application GUI ---
class GuardianApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.engine = CryptoEngine()
        self.rsa_key = None
        self.session_key = None
        self.available_algorithms = ["AES-256 (GCM)", "ChaCha20", "Salsa20"]

        self.title("Project Guardian: Sender Application")
        self.geometry("950x700")
        self.minsize(900, 650)
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.build_gui()

    def build_gui(self):
        main_frame = ctk.CTkFrame(self, fg_color="transparent")
        main_frame.pack(padx=10, pady=10, fill="both", expand=True)
        main_frame.grid_columnconfigure((0, 1), weight=1)
        main_frame.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(main_frame, text="Project Guardian: Sender 🛡️", font=ctk.CTkFont(size=28, weight="bold")).grid(row=0, column=0, columnspan=2, pady=(10,20))
        
        # --- Keychain Panel ---
        keychain_frame = ctk.CTkFrame(main_frame)
        keychain_frame.grid(row=1, column=0, sticky="nsew", padx=(10, 5))
        self.create_keychain_panel(keychain_frame)

        # --- Actions Panel ---
        actions_frame = ctk.CTkFrame(main_frame)
        actions_frame.grid(row=1, column=1, sticky="nsew", padx=(5, 10))
        self.create_actions_panel(actions_frame)

    def create_keychain_panel(self, parent):
        parent.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(parent, text="My RSA Keychain", font=ctk.CTkFont(size=22, weight="bold")).pack(pady=(10,15))
        
        rsa_frame = ctk.CTkFrame(parent)
        rsa_frame.pack(fill="x", padx=15, pady=5)
        ctk.CTkLabel(rsa_frame, text="My RSA Keys", font=ctk.CTkFont(size=16, weight="bold")).pack(anchor="w", padx=10, pady=5)
        
        rsa_button_frame = ctk.CTkFrame(rsa_frame, fg_color="transparent")
        rsa_button_frame.pack(fill="x", padx=5)
        rsa_button_frame.grid_columnconfigure((0,1), weight=1)
        
        ctk.CTkButton(rsa_button_frame, text="Generate My RSA Keys", command=self.generate_rsa_keys).grid(row=0, column=0, padx=5, pady=5, sticky="ew")
        ctk.CTkButton(rsa_button_frame, text="Load My Private Key", command=self.load_private_key).grid(row=0, column=1, padx=5, pady=5, sticky="ew")

        self.pubkey_textbox = ctk.CTkTextbox(rsa_frame, height=100, font=("Courier", 12))
        self.pubkey_textbox.pack(fill="x", padx=10, pady=5)
        self.pubkey_textbox.insert("1.0", "Generate or load keys to see your Public Key here.")
        self.pubkey_textbox.configure(state="disabled")
        
        ctk.CTkButton(rsa_frame, text="Copy My Public Key", command=self.copy_public_key).pack(anchor="e", padx=10, pady=(0,10))

    def create_actions_panel(self, parent):
        parent.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(parent, text="Encryption Actions", font=ctk.CTkFont(size=22, weight="bold")).pack(pady=(10,15))
        
        # --- Session Key Management ---
        session_frame = ctk.CTkFrame(parent)
        session_frame.pack(fill="x", padx=15, pady=5)
        ctk.CTkLabel(session_frame, text="Session Key", font=ctk.CTkFont(size=16, weight="bold")).pack(anchor="w", padx=10, pady=5)
        
        session_button_frame = ctk.CTkFrame(session_frame, fg_color="transparent")
        session_button_frame.pack(fill="x", padx=5)
        session_button_frame.grid_columnconfigure(0, weight=1)
        
        ctk.CTkButton(session_button_frame, text="Generate from Secret File...", command=self.generate_session_key).grid(row=0, column=0, padx=5, pady=5, sticky="ew")
        
        self.fingerprint_label = ctk.CTkLabel(session_frame, text="Fingerprint: N/A", font=("Courier", 12), text_color="gray", anchor="w")
        self.fingerprint_label.pack(fill="x", padx=10, pady=5)

        # --- Encryption Action Panel ---
        action_frame = ctk.CTkFrame(parent, fg_color="transparent")
        action_frame.pack(fill="both", expand=True, padx=15, pady=10)
        
        ctk.CTkLabel(action_frame, text="Algorithm Chain (Order Matters):", anchor="w").pack(anchor="w", padx=10, pady=(5,0))
        self.algo_1 = ctk.CTkComboBox(action_frame, values=self.available_algorithms)
        self.algo_1.pack(fill="x", padx=10, pady=5)
        self.algo_2 = ctk.CTkComboBox(action_frame, values=["(None)"] + self.available_algorithms)
        self.algo_2.pack(fill="x", padx=10, pady=(0,10)); self.algo_2.set("(None)")

        ctk.CTkLabel(action_frame, text="Recipient's Public RSA Key:", anchor="w").pack(anchor="w", padx=10)
        self.recipient_pubkey = ctk.CTkTextbox(action_frame, height=80, font=("Courier", 12))
        self.recipient_pubkey.pack(fill="x", expand=True, padx=10, pady=5)
        
        self.encrypt_button = ctk.CTkButton(action_frame, text="Select File and Encrypt", command=self.encrypt_action, height=35)
        self.encrypt_button.pack(fill="x", padx=10, pady=10)

    # --- Command Functions ---
    def generate_rsa_keys(self):
        self.rsa_key = RSA.generate(2048)
        pubkey_pem = self.rsa_key.publickey().export_key().decode('utf-8')
        
        self.pubkey_textbox.configure(state="normal")
        self.pubkey_textbox.delete("1.0", tk.END)
        self.pubkey_textbox.insert("1.0", pubkey_pem)
        self.pubkey_textbox.configure(state="disabled")
        
        # Ask to save the private key
        if messagebox.askyesno("Save Private Key", "Your RSA key pair has been generated. Would you like to save the private key now?"):
            self.save_private_key()

    def save_private_key(self):
        if not self.rsa_key:
            messagebox.showerror("Error", "No key to save. Please generate one first.")
            return
        
        password = self.ask_password("Create a password to protect your private key:")
        if not password: return

        filepath = filedialog.asksaveasfilename(
            title="Save Private Key",
            defaultextension=".pem",
            filetypes=[("PEM Files", "*.pem")]
        )
        if filepath:
            try:
                encrypted_key = self.rsa_key.export_key(passphrase=password, pkcs=8, protection="scryptAndAES128-CBC")
                with open(filepath, 'wb') as f:
                    f.write(encrypted_key)
                messagebox.showinfo("Success", "Private key saved successfully.")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to save key: {e}")

    def load_private_key(self):
        filepath = filedialog.askopenfilename(title="Load Private Key", filetypes=[("PEM Files", "*.pem")])
        if not filepath: return

        password = self.ask_password("Enter the password for your private key:")
        if not password: return

        try:
            with open(filepath, 'rb') as f:
                encrypted_key = f.read()
            self.rsa_key = RSA.import_key(encrypted_key, passphrase=password)
            pubkey_pem = self.rsa_key.publickey().export_key().decode('utf-8')
            self.pubkey_textbox.configure(state="normal")
            self.pubkey_textbox.delete("1.0", tk.END)
            self.pubkey_textbox.insert("1.0", pubkey_pem)
            self.pubkey_textbox.configure(state="disabled")
            messagebox.showinfo("Success", "Private key loaded successfully.")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load key. Check password or file integrity.\n\n{e}")

    def copy_public_key(self, textbox):
        key = self.pubkey_textbox.get("1.0", tk.END).strip()
        if "BEGIN PUBLIC KEY" in key:
            self.clipboard_clear()
            self.clipboard_append(key)
            messagebox.showinfo("Copied", "Public key copied to clipboard.")
        else:
            messagebox.showerror("Error", "No public key to copy.")

    def generate_session_key(self):
        filepath = filedialog.askopenfilename(title="Select a shared secret file")
        if not filepath: return
        try:
            file_stat = os.stat(filepath)
            metadata_string = f"{os.path.basename(filepath)}-{file_stat.st_size}-{file_stat.st_mtime}"
            self.session_key = SHA256.new(metadata_string.encode()).digest()
            
            fingerprint = SHA256.new(self.session_key).hexdigest()[:8].upper()
            self.fingerprint_label.configure(text=f"Fingerprint: {fingerprint}", text_color="cyan")
            messagebox.showinfo("Success", f"Session key generated.\n\nFingerprint: {fingerprint}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to generate session key: {e}")

    def encrypt_action(self):
        algo_chain = []; algo1 = self.algo_1.get(); algo2 = self.algo_2.get()
        if algo1 and algo1 != "(None)": algo_chain.append(algo1)
        if algo2 and algo2 != "(None)": algo_chain.append(algo2)
        recipient_pubkey_pem = self.recipient_pubkey.get("1.0", tk.END).strip()

        if not all([algo_chain, self.session_key, "BEGIN PUBLIC KEY" in recipient_pubkey_pem]):
            messagebox.showerror("Error", "Please complete all steps: Generate Session Key, select Algorithm(s), and provide Recipient's Public Key."); return
        
        in_filepath = filedialog.askopenfilename(title="Select the file to encrypt")
        if not in_filepath: return
        
        out_filepath = filedialog.asksaveasfilename(title="Save encrypted file as", defaultextension=".guardian", filetypes=[("Guardian Encrypted Files", "*.guardian")])
        if not out_filepath: return
        
        try:
            with open(in_filepath, 'rb') as f_in: secret_data = f_in.read()
            filename_bytes = os.path.basename(in_filepath).encode('utf-8')
            data_to_encrypt = struct.pack('>I', len(filename_bytes)) + filename_bytes + secret_data
            
            encrypted_data = self.engine.encrypt(data_to_encrypt, recipient_pubkey_pem, self.session_key, algo_chain)
            
            with open(out_filepath, 'wb') as f_out: f_out.write(encrypted_data)
            messagebox.showinfo("Success", f"File successfully encrypted as {os.path.basename(out_filepath)}.")
        except Exception as e:
            messagebox.showerror("Encryption Error", f"An error occurred: {e}")

    def ask_password(self, prompt):
        dialog = ctk.CTkInputDialog(text=prompt, title="Password Required")
        return dialog.get_input()

if __name__ == "__main__":
    app = GuardianApp()
    app.mainloop()
