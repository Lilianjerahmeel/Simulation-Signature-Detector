import os
import sqlite3
import tkinter as tk
from tkinter import filedialog, messagebox

from hash_generator import file_hashs

# ===== Fenêtre principale =====
root = tk.Tk()
root.title("Détection par Signature (Hash)")
root.geometry("800x500")

# ===== Variables =====
sidebar_visible = True
path = None
path_file_verify = None

# ===== DB INIT =====
def init_db():
    db = sqlite3.connect("BD_signature.db")
    cursor = db.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS signature(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            md5 TEXT,
            sha256 TEXT,
            description TEXT,
            date_creation TEXT DEFAULT (datetime('now','localtime'))
        )
    """)
    db.commit()
    db.close()

init_db()

# ===== Sidebar toggle =====
def toggle_sidebar():
    global sidebar_visible
    if sidebar_visible:
        sidebar_frame.pack_forget()
    else:
        sidebar_frame.pack(side="left", fill="y",before=main_frame)
    sidebar_visible = not sidebar_visible

# ===== Navigation =====
def show_frame(frame):
    for widget in main_frame.winfo_children():
        widget.pack_forget()
    frame.pack(fill="both", expand=True)

# ===== Ajouter fichier =====
def choisir_fichier():
    global path
    fichier = filedialog.askopenfilename()
    if fichier:
        path = fichier
        file_entry_add.config(state="normal")
        file_entry_add.delete(0, tk.END)
        file_entry_add.insert(0, os.path.basename(fichier))
        file_entry_add.config(state="readonly")

def show_hash():
    if not path:
        messagebox.showwarning("Attention", "Veuillez choisir un fichier")
        return

    hash_md5, hash_sha256 = file_hashs(path=path)

    md5_entry.config(state="normal")
    md5_entry.delete(0, tk.END)
    md5_entry.insert(0, hash_md5)
    md5_entry.config(state="readonly")

    sha256_entry.config(state="normal")
    sha256_entry.delete(0, tk.END)
    sha256_entry.insert(0, hash_sha256)
    sha256_entry.config(state="readonly")

def add_BD():
    hash_md5 = md5_entry.get().strip()
    hash_sha256 = sha256_entry.get().strip()
    description = desc_text.get("1.0", tk.END).strip()

    if not hash_md5 or not hash_sha256:
        messagebox.showerror("Erreur", "Générez d'abord les hash")
        return

    db = sqlite3.connect("BD_signature.db")
    cursor = db.cursor()

    cursor.execute(
        "INSERT INTO signature (md5, sha256, description) VALUES (?, ?, ?)",
        (hash_md5, hash_sha256, description)
    )

    db.commit()
    db.close()

    messagebox.showinfo("Succès", "Hash ajouté avec succès")

# ===== Vérifier fichier =====
def choisir_fichier_verifier():
    global path_file_verify
    fichier = filedialog.askopenfilename()
    if fichier:
        path_file_verify = fichier
        file_entry_verify.config(state="normal")
        file_entry_verify.delete(0, tk.END)
        file_entry_verify.insert(0, os.path.basename(fichier))
        file_entry_verify.config(state="readonly")

def scan_file():
    if not path_file_verify:
        messagebox.showwarning("Attention", "Veuillez choisir un fichier")
        return

    hash_md5, hash_sha256 = file_hashs(path=path_file_verify)

    db = sqlite3.connect("BD_signature.db")
    cursor = db.cursor()

    cursor.execute(
        "SELECT description FROM signature WHERE md5=? OR sha256=?",
        (hash_md5, hash_sha256)
    )

    result = cursor.fetchone()
    db.close()

    if result:
        info_label.config(text="Fichier malveillant", fg="red", font=("Arial", 10, "bold"))
        description_label.config(text="Description", fg="red")
        result_label.config(text=result[0], fg="red")
    else:
        info_label.config(text="Fichier sain", fg="green", font=("Arial", 10, "bold"))
        result_label.config(text="Aucune menace détectée", fg="green")

# ===== Toolbar =====
toolbar = tk.Frame(root, bg="#2c3e50", height=40)
toolbar.pack(side="top", fill="x")

tk.Button(toolbar, text="☰", bg="#2c3e50", fg="white",
          bd=0, command=toggle_sidebar).pack(side="left", padx=10)

tk.Label(toolbar, text="Détection Malware",
         bg="#2c3e50", fg="white").pack(side="left")

# ===== Sidebar =====
sidebar_frame = tk.Frame(root, bg="#34495e", width=150)
sidebar_frame.pack(side="left", fill="y")

tk.Label(sidebar_frame, text="Menu", bg="#34495e",
         fg="white").pack(pady=10)

# ===== Main Frame =====
main_frame = tk.Frame(root, bg="#ecf0f1")
main_frame.pack(fill="both", expand=True)

# ===== Page Ajouter =====
addHash_frame = tk.Frame(main_frame, bg="#ecf0f1")

tk.Button(sidebar_frame, text="Ajouter un malware", bg="#34495e",
          fg="white", bd=0,
          command=lambda: show_frame(addHash_frame)).pack(pady=5)

tk.Button(addHash_frame, text="Choisir un fichier",
          command=choisir_fichier).grid(row=0, column=0, pady=5)

file_entry_add = tk.Entry(addHash_frame, width=60, state="readonly")
file_entry_add.grid(row=0, column=1)

tk.Label(addHash_frame, text="Description :",
         bg="#ecf0f1").grid(row=1, column=0)

desc_text = tk.Text(addHash_frame, height=5, width=60)
desc_text.grid(row=1, column=1)

tk.Button(addHash_frame, text="Générer Hash",
          command=show_hash).grid(row=2, column=0, pady=5)

tk.Label(addHash_frame, text="MD5", bg="#ecf0f1").grid(row=3, column=0)
md5_entry = tk.Entry(addHash_frame, width=60, state="readonly")
md5_entry.grid(row=3, column=1)

tk.Label(addHash_frame, text="SHA256", bg="#ecf0f1").grid(row=4, column=0)
sha256_entry = tk.Entry(addHash_frame, width=60, state="readonly")
sha256_entry.grid(row=4, column=1)

tk.Button(addHash_frame, text="Ajouter à la BD",
          command=add_BD).grid(row=5, column=0, pady=10)

# ===== Page Vérification =====
verify_frame = tk.Frame(main_frame, bg="#ecf0f1")

tk.Button(sidebar_frame, text="Analyser un fichier", bg="#34495e",
          fg="white", bd=0,
          command=lambda: show_frame(verify_frame)).pack(pady=5)

tk.Button(verify_frame, text="Choisir un fichier",
          command=choisir_fichier_verifier).grid(row=0, column=0, pady=5)

file_entry_verify = tk.Entry(verify_frame, width=60, state="readonly")
file_entry_verify.grid(row=0, column=1)

tk.Button(verify_frame, text="Scanner",
          command=scan_file).grid(row=1, column=0, pady=5)

info_label = tk.Label(verify_frame, text="")
info_label.grid(row=2, column=0)

description_label = tk.Label(verify_frame, text="")
description_label.grid(row=0, column=1)

result_label = tk.Label(verify_frame, text="")
result_label.grid(row=3, column=1)

# ===== Page par défaut =====
show_frame(verify_frame)

# ===== Lancer app =====
root.mainloop()