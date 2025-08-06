import customtkinter as ctk
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from Crypto.Cipher import AES, ChaCha20, Salsa20, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256, HMAC
from Crypto.Protocol.KDF import HKDF
from PIL import Image
import os
import json
import traceback
import threading
import struct

# --- Secure Cryptographic Engine ---
class CryptoEngine:
    def __init__(self):
        self.rsa_key = None

    def generate_rsa_keys(self):
        self.rsa_key = RSA.generate(2048)
        return self.get_public_key_pem()

    def get_public_key_pem(self):
        if self.rsa_key:
            return self.rsa_key.publickey().export_key().decode('utf-8')
        return "No key loaded."

    def save_private_key(self, filepath, password):
        if not self.rsa_key:
            raise ValueError("No RSA key to save.")
        encrypted_key = self.rsa_key.export_key(
            passphrase=password, pkcs=8, protection="scryptAndAES128-CBC"
        )
        with open(filepath, 'wb') as f:
            f.write(encrypted_key)

    def load_private_key(self, filepath, password):
        with open(filepath, 'rb') as f:
            encrypted_key = f.read()
        self.rsa_key = RSA.import_key(encrypted_key, passphrase=password)
        return self.get_public_key_pem()

    def encrypt(self, data: bytes, public_key_pem: str, session_key: bytes, algo_chain: list) -> bytes:
        if not algo_chain:
            raise ValueError("Algorithm chain cannot be empty.")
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

    def decrypt(self, encrypted_data: bytes) -> bytes:
        if not self.rsa_key: raise ValueError("Decryption failed: Your private key is not loaded.")
        try:
            payload = json.loads(encrypted_data.decode('utf-8'))
            encrypted_session_key = bytes.fromhex(payload['rsa_protected_session_key'])
            salt = bytes.fromhex(payload['hkdf_salt'])
            metadata_chain = payload['encryption_metadata']
            current_data = bytes.fromhex(payload['final_ciphertext'])
            cipher_rsa = PKCS1_OAEP.new(self.rsa_key)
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
                else: raise ValueError(f"Unknown algorithm in metadata: {algo_name}")
            return current_data
        except Exception as e:
            print(f"Decryption error trace: {traceback.format_exc()}"); raise ValueError("Decryption failed. The file may be corrupt, or the session/RSA key is incorrect.")

# --- Main Application GUI ---
class EncryptionApp(ctk.CTk):
    def __init__(self, engine):
        super().__init__()
        self.engine = engine
        self.thread = None
        self.operation_success = None
        self.operation_result = None
        self.session_key = None
        self.available_algorithms = ["AES-256 (GCM)", "ChaCha20", "Salsa20"]

        self.title("Project Guardian: Multi-Algorithm Edition")
        self.geometry("950x700")
        self.minsize(900, 650)
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.build_gui()

    def build_gui(self):
        main_frame = ctk.CTkFrame(self, fg_color="transparent")
        main_frame.pack(padx=10, pady=10, fill="both", expand=True)
        main_frame.grid_columnconfigure(0, weight=1, minsize=400)
        main_frame.grid_columnconfigure(1, weight=1, minsize=400)
        main_frame.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(main_frame, text="Project Guardian 🛡️", font=ctk.CTkFont(size=28, weight="bold")).grid(row=0, column=0, columnspan=2, pady=(10,20))
        
        keychain_frame = ctk.CTkFrame(main_frame)
        keychain_frame.grid(row=1, column=0, sticky="nsew", padx=(10, 5))
        keychain_frame.grid_rowconfigure(2, weight=1)
        self.create_keychain_panel(keychain_frame)

        actions_frame = ctk.CTkFrame(main_frame)
        actions_frame.grid(row=1, column=1, sticky="nsew", padx=(5, 10))
        actions_frame.grid_rowconfigure(1, weight=1)
        self.create_actions_panel(actions_frame)

        self.menu = tk.Menu(self)
        self.config(menu=self.menu)
        help_menu = tk.Menu(self.menu, tearoff=0)
        self.menu.add_cascade(label="Help", menu=help_menu)
        help_menu.add_command(label="About Project Guardian", command=self.show_about_window)

        self.status_label = ctk.CTkLabel(self, text="Status: Welcome! Manage your RSA key, then perform actions.", wraplength=800, anchor='w')
        self.status_label.pack(pady=(0, 10), padx=20, fill="x")

    def create_keychain_panel(self, parent_frame):
        ctk.CTkLabel(parent_frame, text="My RSA Keychain", font=ctk.CTkFont(size=20, weight="bold")).pack(pady=(10,15))
        button_frame = ctk.CTkFrame(parent_frame, fg_color="transparent")
        button_frame.pack(pady=5, fill="x", padx=15)
        button_frame.grid_columnconfigure((0, 1, 2), weight=1)
        ctk.CTkButton(button_frame, text="Generate New RSA Key", command=self.generate_new_keys).grid(row=0, column=0, padx=4, pady=5, sticky="ew")
        ctk.CTkButton(button_frame, text="Save My RSA Key", command=self.save_private_key).grid(row=0, column=1, padx=4, pady=5, sticky="ew")
        ctk.CTkButton(button_frame, text="Load My RSA Key", command=self.load_private_key).grid(row=0, column=2, padx=4, pady=5, sticky="ew")
        ctk.CTkLabel(parent_frame, text="My Public RSA Key (Share this):", font=ctk.CTkFont(size=14)).pack(pady=(15, 5), anchor="w", padx=15)
        self.my_pubkey_text = ctk.CTkTextbox(parent_frame, height=200, font=("Courier", 13))
        self.my_pubkey_text.pack(fill="both", expand=True, padx=15, pady=(0, 10))
        self.my_pubkey_text.insert("1.0", "Generate or load an RSA key to see your Public Key here.")
        self.my_pubkey_text.configure(state="disabled")
        ctk.CTkButton(parent_frame, text="Copy Public Key", command=self.copy_public_key).pack(pady=5, padx=15, anchor="e")

    def create_actions_panel(self, parent_frame):
        ctk.CTkLabel(parent_frame, text="Session-Based Encryption", font=ctk.CTkFont(size=20, weight="bold")).pack(pady=(10,15))
        
        tab_view = ctk.CTkTabview(parent_frame, anchor="w")
        tab_view.pack(fill="both", expand=True, padx=5, pady=5)
        tab_view.add("Encrypt File")
        tab_view.add("Decrypt File")
        tab_view._segmented_button.grid(sticky="w")

        self.create_encrypt_tab(tab_view.tab("Encrypt File"))
        self.create_decrypt_tab(tab_view.tab("Decrypt File"))

    def create_encrypt_tab(self, tab):
        tab.grid_columnconfigure(0, weight=1)
        
        session_frame = ctk.CTkFrame(tab)
        session_frame.pack(fill="x", padx=10, pady=5)
        ctk.CTkLabel(session_frame, text="1. Session Settings", font=ctk.CTkFont(size=16, weight="bold")).pack(anchor="w", padx=10, pady=5)
        key_gen_frame = ctk.CTkFrame(session_frame)
        key_gen_frame.pack(fill="x", padx=10, pady=5)
        key_gen_frame.grid_columnconfigure(0, weight=1)
        self.session_key_status_label = ctk.CTkLabel(key_gen_frame, text="Session Key: NOT GENERATED", text_color="orange", anchor="w")
        self.session_key_status_label.grid(row=0, column=0, padx=5, sticky="w")
        ctk.CTkButton(key_gen_frame, text="Generate Key From File...", command=self.generate_session_key_from_file).grid(row=0, column=1, padx=5)
        ctk.CTkLabel(session_frame, text="Algorithm Chain (Order Matters):", anchor="w").pack(anchor="w", padx=10, pady=(5,0))
        self.algo_combobox_1 = ctk.CTkComboBox(session_frame, values=self.available_algorithms)
        self.algo_combobox_1.pack(fill="x", padx=10, pady=5)
        self.algo_combobox_2 = ctk.CTkComboBox(session_frame, values=["(None)"] + self.available_algorithms)
        self.algo_combobox_2.pack(fill="x", padx=10, pady=5); self.algo_combobox_2.set("(None)")

        encrypt_frame = ctk.CTkFrame(tab)
        encrypt_frame.pack(fill="both", expand=True, padx=10, pady=10)
        ctk.CTkLabel(encrypt_frame, text="2. Encrypt File", font=ctk.CTkFont(size=16, weight="bold")).pack(anchor="w", padx=10, pady=5)
        ctk.CTkLabel(encrypt_frame, text="Recipient's Public RSA Key:", anchor="w").pack(anchor="w", padx=10)
        self.file_recipient_pubkey_text = ctk.CTkTextbox(encrypt_frame, height=80, font=("Courier", 12))
        self.file_recipient_pubkey_text.pack(fill="x", expand=True, padx=10, pady=5)
        self.encrypt_button = ctk.CTkButton(encrypt_frame, text="Select File and Encrypt", command=self.encrypt_file_action, height=35)
        self.encrypt_button.pack(fill="x", padx=10, pady=10)
        self.progress_bar_frame_enc = ctk.CTkFrame(encrypt_frame, fg_color="transparent")
        self.progress_bar_frame_enc.pack(fill="x", padx=10, pady=(0,5))

    def create_decrypt_tab(self, tab):
        tab.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(tab, text="Decrypt a File", font=ctk.CTkFont(size=16, weight="bold")).pack(pady=10, padx=10, anchor="w")
        ctk.CTkLabel(tab, text="Select an encrypted file. Your correct RSA private key must be loaded.", wraplength=400, justify="left").pack(pady=5, padx=10, anchor="w")
        self.decrypt_button = ctk.CTkButton(tab, text="Select File and Decrypt", command=self.decrypt_file_action, height=35)
        self.decrypt_button.pack(fill="x", padx=10, pady=20)
        self.progress_bar_frame_dec = ctk.CTkFrame(tab, fg_color="transparent")
        self.progress_bar_frame_dec.pack(fill="x", padx=10, pady=(0,5))

    def generate_session_key_from_file(self):
        filepath = filedialog.askopenfilename(title="Select a file to generate the session key")
        if not filepath: self.status_label.configure(text="Status: Session key generation cancelled."); return
        try:
            file_stat = os.stat(filepath); filename = os.path.basename(filepath)
            metadata_string = f"{filename}-{file_stat.st_size}-{file_stat.st_mtime}"
            self.session_key = SHA256.new(metadata_string.encode()).digest()
            self.session_key_status_label.configure(text=f"Key from: {filename}", text_color="lightgreen")
            self.status_label.configure(text="Status: Session key generated. Ready to encrypt.")
            messagebox.showinfo("Success", f"Session key generated successfully from '{filename}'.")
        except Exception as e: self.handle_error(e, "generate session key")

    def get_selected_algo_chain(self):
        chain = []; algo1 = self.algo_combobox_1.get(); algo2 = self.algo_combobox_2.get()
        if algo1 and algo1 != "(None)": chain.append(algo1)
        if algo2 and algo2 != "(None)": chain.append(algo2)
        if not chain: messagebox.showerror("Error", "Please select at least one algorithm."); return None
        return chain

    def encrypt_file_action(self):
        algo_chain = self.get_selected_algo_chain()
        recipient_pubkey_pem = self.file_recipient_pubkey_text.get("1.0", tk.END).strip()
        if not all([algo_chain, self.session_key, "BEGIN PUBLIC KEY" in recipient_pubkey_pem]):
            messagebox.showerror("Error", "Please complete all steps: Generate Session Key, select Algorithm(s), and provide Recipient's Public Key."); return
        
        in_filepath = filedialog.askopenfilename(title="Select the file to encrypt")
        if not in_filepath: return
        
        output_filepath = filedialog.asksaveasfilename(title="Save encrypted file as", defaultextension=".guardian", filetypes=[("Guardian Encrypted Files", "*.guardian")])
        if not output_filepath: return
        
        args = (in_filepath, output_filepath, recipient_pubkey_pem, self.session_key, algo_chain)
        self.start_threaded_operation(self._threaded_encrypt_file, args, self.encrypt_button, self.progress_bar_frame_enc)

    def decrypt_file_action(self):
        if not self.engine.rsa_key: messagebox.showerror("Error", "Cannot decrypt. Please load your private RSA key first."); return
        
        in_filepath = filedialog.askopenfilename(title="Select the encrypted file to decrypt", filetypes=[("Guardian Encrypted Files", "*.guardian")])
        if not in_filepath: return
        
        self.start_threaded_operation(self._threaded_decrypt_file, (in_filepath,), self.decrypt_button, self.progress_bar_frame_dec)

    def _threaded_encrypt_file(self, in_filepath, out_filepath, pubkey_pem, session_key, algo_chain):
        try:
            with open(in_filepath, 'rb') as f_in: secret_data = f_in.read()
            filename_bytes = os.path.basename(in_filepath).encode('utf-8')
            data_to_encrypt = struct.pack('>I', len(filename_bytes)) + filename_bytes + secret_data
            encrypted_data = self.engine.encrypt(data_to_encrypt, pubkey_pem, session_key, algo_chain)
            with open(out_filepath, 'wb') as f_out: f_out.write(encrypted_data)
            self.operation_success = True
            self.operation_result = os.path.basename(out_filepath)
        except Exception as e: self.operation_success = False; self.operation_result = e

    def _threaded_decrypt_file(self, in_filepath):
        try:
            with open(in_filepath, 'rb') as f_in: encrypted_data = f_in.read()
            decrypted_payload = self.engine.decrypt(encrypted_data)
            
            header_len = struct.unpack('>I', decrypted_payload[:4])[0]
            original_filename = decrypted_payload[4:4+header_len].decode('utf-8')
            original_data = decrypted_payload[4+header_len:]
            
            save_dir = filedialog.askdirectory(title="Select folder to save the decrypted file")
            if not save_dir:
                self.operation_success = False
                self.operation_result = "Save cancelled by user."
                return

            final_save_path = os.path.join(save_dir, original_filename)
            with open(final_save_path, 'wb') as f_out: f_out.write(original_data)
            self.operation_success = True
            self.operation_result = os.path.basename(final_save_path)
        except Exception as e: self.operation_success = False; self.operation_result = e
            
    def update_my_public_key_display(self, pub_key_pem):
        self.my_pubkey_text.configure(state="normal"); self.my_pubkey_text.delete("1.0", tk.END); self.my_pubkey_text.insert("1.0", pub_key_pem); self.my_pubkey_text.configure(state="disabled")

    def generate_new_keys(self):
        pub_key = self.engine.generate_rsa_keys(); self.update_my_public_key_display(pub_key); self.status_label.configure(text="Status: New RSA key generated. Don't forget to save it!"); messagebox.showinfo("Success", "A new RSA key pair has been generated. Click 'Save My RSA Key' to keep it safe.")

    def save_private_key(self):
        if not self.engine.rsa_key: messagebox.showerror("Error", "No RSA key to save. Please generate one first."); return
        password = self.ask_password(title="Create Password", prompt="Create a strong password to protect your RSA key file:")
        if not password: self.status_label.configure(text="Status: Save key cancelled."); return
        filepath = filedialog.asksaveasfilename(title="Save Private RSA Key", defaultextension=".pem", filetypes=[("PEM files", "*.pem")])
        if filepath:
            try: self.engine.save_private_key(filepath, password); self.status_label.configure(text=f"Status: RSA key securely saved to {os.path.basename(filepath)}"); messagebox.showinfo("Success", "Your private RSA key was saved and encrypted successfully.")
            except Exception as e: self.handle_error(e, "save RSA key")

    def load_private_key(self):
        filepath = filedialog.askopenfilename(title="Load Private RSA Key", filetypes=[("PEM files", "*.pem")]);
        if not filepath: return
        password = self.ask_password(title="Enter Password", prompt="Enter the password for your RSA key file:")
        if not password: self.status_label.configure(text="Status: Load key cancelled."); return
        try:
            pub_key = self.engine.load_private_key(filepath, password); self.update_my_public_key_display(pub_key)
            self.status_label.configure(text=f"Status: RSA key loaded from {os.path.basename(filepath)}. You can now decrypt files.")
            messagebox.showinfo("Success", "Your private RSA key was loaded successfully.")
        except Exception as e: self.handle_error(e, "load RSA key")

    def copy_public_key(self):
        key = self.my_pubkey_text.get("1.0", tk.END).strip()
        if "BEGIN PUBLIC KEY" in key: self.clipboard_clear(); self.clipboard_append(key); self.status_label.configure(text="Status: Public RSA key copied to clipboard.")
        else: messagebox.showerror("Error", "No public key to copy.")

    def start_threaded_operation(self, target_func, args, button, progress_bar_frame):
        button.configure(state="disabled"); self.status_label.configure(text=f"Status: Processing... please wait.")
        for widget in progress_bar_frame.winfo_children(): widget.destroy()
        progress_bar = ttk.Progressbar(progress_bar_frame, mode='indeterminate', style="custom.Horizontal.TProgressbar")
        progress_bar.pack(fill='x', expand=True); progress_bar.start(10)
        self.thread = threading.Thread(target=target_func, args=args); self.thread.start()
        self.monitor_thread(button, progress_bar)

    def monitor_thread(self, button, progress_bar):
        if self.thread.is_alive(): self.after(100, lambda: self.monitor_thread(button, progress_bar))
        else:
            progress_bar.stop(); progress_bar.destroy(); button.configure(state="normal")
            if self.operation_success: self.status_label.configure(text=f"Status: Success! File saved to {self.operation_result}"); messagebox.showinfo("Success", f"Operation completed successfully!\nFile saved to: {self.operation_result}")
            else: self.handle_error(self.operation_result, "file operation")

    def handle_error(self, error, context):
        self.status_label.configure(text=f"Status: Failed to {context}. Error: {error}"); messagebox.showerror(f"{context.title()} Error", f"An unexpected error occurred during {context}:\n\n{error}")

    def ask_password(self, title, prompt):
        dialog = ctk.CTkInputDialog(text=prompt, title=title); return dialog.get_input()

    def show_about_window(self):
        about_window = ctk.CTkToplevel(self); about_window.title("About Project Guardian"); about_window.geometry("600x600"); about_window.resizable(False, False)
        about_text = """
**Project Title: Session-Based Multi-Algorithm Encryption**

This application demonstrates a secure, session-based encryption system using a chain of modern cryptographic algorithms.

**Core Concepts Demonstrated:**
1.  **Chained Encryption:** Data is encrypted sequentially through multiple layers (e.g., AES -> ChaCha20 -> Salsa20). To decrypt, the layers must be unwrapped in the exact reverse order.
2.  **Session-Based Keys from File Metadata:** The encryption process is driven by a session key generated from the metadata of a shared secret file.
3.  **Key Derivation (HKDF):** We use HKDF to produce unique, strong keys for each algorithm in the chain from the single session key.
4.  **Hybrid Encryption (RSA + Session Key):** The session key itself is protected using RSA, ensuring only the intended recipient can access the key to begin the decryption and extraction process.

**Created by [Your Name Here]**
Final Year Project - [Your Course/University Here]
"""
        ctk.CTkLabel(about_window, text="About Project Guardian 🛡️", font=ctk.CTkFont(size=20, weight="bold")).pack(pady=15)
        textbox = ctk.CTkTextbox(about_window, font=ctk.CTkFont(size=14)); textbox.pack(fill="both", expand=True, padx=15, pady=10)
        textbox.insert("1.0", about_text); textbox.configure(state="disabled")
        ctk.CTkButton(about_window, text="Close", command=about_window.destroy).pack(pady=10)
        about_window.transient(self); about_window.grab_set()

if __name__ == "__main__":
    crypto_engine = CryptoEngine()
    app = EncryptionApp(engine=crypto_engine)
    style = ttk.Style(app)
    style.theme_use('clam')
    style.configure("custom.Horizontal.TProgressbar", troughcolor='#2b2b2b', background='#3b8ed0', bordercolor='#2b2b2b', lightcolor='#3b8ed0', darkcolor='#3b8ed0')
    app.mainloop()
