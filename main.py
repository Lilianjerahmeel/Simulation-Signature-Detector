import os
import sqlite3
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

#import de la contion pour calculer les hash des fichiers
from hash_generator import file_hashs   

# ===== Fenêtre principale =====
root = tk.Tk()
root.title("Détection par Signature")
root.geometry("850x520")
root.configure(bg="#1e1e1e")
root.resizable(True, True)

# ===== Variables =====
sidebar_visible  = True
path             = None
path_file_verify = None

# ===== Base de données =====
def init_db():
    #Creer la base de donnée s'il elle n'existe pas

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
# fonction pour afficher ou cacher le sidebar
def toggle_sidebar():
    global sidebar_visible
    if sidebar_visible:
        sidebar_frame.pack_forget()
    else:
        sidebar_frame.pack(side="left", fill="y", before=main_frame)
    sidebar_visible = not sidebar_visible

# ===== Navigation =====
# Naviguer entre les pages
def show_frame(frame):
    for w in main_frame.winfo_children():
        w.pack_forget()
    frame.pack(fill="both", expand=True)

# 
#  PAGE : ANALYSER UN FICHIER
# fonction pour choisir le fichier à scanner
def choisir_fichier_verifier():
    global path_file_verify
    f = filedialog.askopenfilename()
    if f:
        path_file_verify = f
        file_entry_verify.config(state="normal")
        file_entry_verify.delete(0, tk.END)
        file_entry_verify.insert(0, os.path.basename(f))
        file_entry_verify.config(state="readonly")
        info_label.config(text="Fichier sélectionné. Cliquez sur Scanner.", fg="#aaaaaa")
        result_label.config(state="normal")
        result_label.delete("1.0", tk.END)
        result_label.config(state="disabled")
        hash_md5_label.config(text="")
        hash_sha256_label.config(text="")

# fonction pour scanner un fichier choisi verifie s'il est malveillant ou sain
def scan_file():
    if not path_file_verify:
        messagebox.showwarning("Attention", "Veuillez choisir un fichier")
        return
    info_label.config(text="Analyse en cours...", fg="#ffc107")
    root.update()

    hash_md5, hash_sha256 = file_hashs(path=path_file_verify)

    db = sqlite3.connect("BD_signature.db")
    cursor = db.cursor()
    cursor.execute(
        "SELECT description FROM signature WHERE md5=? OR sha256=?",
        (hash_md5, hash_sha256)
    )
    result = cursor.fetchone()
    db.close()

    hash_md5_label.config(   text=f"MD5    : {hash_md5}",    fg="#aaaaaa")
    hash_sha256_label.config(text=f"SHA256 : {hash_sha256}", fg="#aaaaaa")

    if result:
        info_label.config(text="FICHIER MALVEILLANT DÉTECTÉ", fg="#f44336")
        result_label.config(state="normal")
        result_label.delete("1.0", tk.END)
        result_label.insert("1.0", f"Description : {result[0] or 'Aucune description'}")
        result_label.config(state="disabled")
    else:
        info_label.config(text="Fichier sain — Aucune menace détectée", fg="#4caf50")
        result_label.config(state="normal")
        result_label.delete("1.0", tk.END)
        result_label.config(state="disabled")

# 
#  PAGE : AJOUTER UN MALWARE
# fonction pour choisir un fichier malveillant à ajouter dans la base de donnée de signature
def choisir_fichier():
    global path
    f = filedialog.askopenfilename()
    if f:
        path = f
        file_entry_add.config(state="normal")
        file_entry_add.delete(0, tk.END)
        file_entry_add.insert(0, os.path.basename(f))
        file_entry_add.config(state="readonly")
        status_add.config(text="Fichier sélectionné.", fg="#aaaaaa")

# Affichage des hashs du fichier malveillant
def show_hash():
    if not path:
        messagebox.showwarning("Attention", "Veuillez choisir un fichier")
        return
    status_add.config(text="Calcul en cours...", fg="#ffc107")
    root.update()

    hash_md5, hash_sha256 = file_hashs(path=path)

    md5_entry.config(state="normal")
    md5_entry.delete(0, tk.END)
    md5_entry.insert(0, hash_md5)
    md5_entry.config(state="readonly")

    sha256_entry.config(state="normal")
    sha256_entry.delete(0, tk.END)
    sha256_entry.insert(0, hash_sha256)
    sha256_entry.config(state="readonly")

    status_add.config(text="Hash générés.", fg="#4caf50")

# Ajout des hash du fichier malveillant calculer dans la base de données
def add_BD():
    hash_md5    = md5_entry.get().strip()
    hash_sha256 = sha256_entry.get().strip()
    description = desc_text.get("1.0", tk.END).strip()

    if not hash_md5 or not hash_sha256:
        messagebox.showerror("Erreur", "Générez d'abord les hash")
        return

    db = sqlite3.connect("BD_signature.db")
    cursor = db.cursor()

    cursor.execute(
        "SELECT id FROM signature WHERE md5=? AND sha256=?",
        (hash_md5, hash_sha256)
    )
    if cursor.fetchone():
        db.close()
        status_add.config(text="Cette signature existe déjà.", fg="#ffc107")
        return

    cursor.execute(
        "INSERT INTO signature (md5, sha256, description) VALUES (?, ?, ?)",
        (hash_md5, hash_sha256, description)
    )
    db.commit()
    db.close()
    status_add.config(text="Signature ajoutée avec succès.", fg="#4caf50")

# 
#  PAGE : BASE DE DONNÉES
# cette fonction charge le contenu de la BD des signatures pour afficher
def load_data():
    for row in tree.get_children():
        tree.delete(row)
    db = sqlite3.connect("BD_signature.db")
    cursor = db.cursor()
    cursor.execute("SELECT id, md5, sha256, description FROM signature")
    for row in cursor.fetchall():
        tree.insert("", "end", values=row)
    db.close()
    db_status.config(text=f"{len(tree.get_children())} signature(s) en base")

# 
#  TOOLBAR
#  Creation du toolbar
toolbar = tk.Frame(root, bg="#2a2a2a", height=44)
toolbar.pack(side="top", fill="x")
toolbar.pack_propagate(False)

tk.Button(
    toolbar, text="☰",
    bg="#2a2a2a", fg="#4a9eff",
    bd=0, activebackground="#2a2a2a",
    font=("Arial", 14, "bold"), cursor="hand2",
    command=toggle_sidebar
).pack(side="left", padx=10, pady=6)

tk.Label(
    toolbar, text="Détection par Signature (Hash)",
    bg="#2a2a2a", fg="#ffffff",
    font=("Arial", 13, "bold")
).pack(side="left", pady=6)

tk.Frame(root, bg="#3a3a3a", height=1).pack(fill="x")

# 
#  SIDEBAR
# Création du sidebar
sidebar_frame = tk.Frame(root, bg="#2a2a2a", width=170)
sidebar_frame.pack(side="left", fill="y")
sidebar_frame.pack_propagate(False)

tk.Label(
    sidebar_frame, text="Menu",
    bg="#2a2a2a", fg="#aaaaaa",
    font=("Arial", 10, "bold")
).pack(pady=(16, 8))

tk.Frame(sidebar_frame, bg="#3a3a3a", height=1).pack(fill="x", padx=10)

# 
#  MAIN FRAME
# pour afficher tout le contenu de chaque page
main_frame = tk.Frame(root, bg="#1e1e1e")
main_frame.pack(fill="both", expand=True)


# Interface pour l'analyse d'un fichier
#===================================================
verify_frame = tk.Frame(main_frame, bg="#1e1e1e")

tk.Label(
    verify_frame, text="Analyser un fichier",
    bg="#1e1e1e", fg="#ffffff",
    font=("Arial", 13, "bold")
).pack(anchor="w", padx=20, pady=(18, 4))

tk.Frame(verify_frame, bg="#3a3a3a", height=1).pack(fill="x", padx=20, pady=(0, 12))

card_v = tk.Frame(verify_frame, bg="#2a2a2a")
card_v.pack(fill="x", padx=20)

row1 = tk.Frame(card_v, bg="#2a2a2a")
row1.pack(fill="x", padx=12, pady=10)

tk.Button(
    row1, text="Choisir fichier",
    command=choisir_fichier_verifier,
    bg="#4a9eff", fg="#ffffff",
    activebackground="#3a3a3a", activeforeground="#ffffff",
    relief="flat", font=("Arial", 10, "bold"),
    cursor="hand2", width=17, pady=5
).pack(side="left")

file_entry_verify = tk.Entry(
    row1, width=44, state="readonly",
    bg="#2a2a2a", fg="#0b0b0b", insertbackground="#ffffff",
    relief="flat", font=("Arial", 10),
    highlightthickness=1, highlightbackground="#3a3a3a", highlightcolor="#4a9eff"
)
file_entry_verify.pack(side="left", padx=8)

tk.Button(
    row1, text="Scanner",
    command=scan_file,
    bg="#2e7d32", fg="#ffffff",
    activebackground="#3a3a3a", activeforeground="#ffffff",
    relief="flat", font=("Arial", 10, "bold"),
    cursor="hand2", width=12, pady=5
).pack(side="left")

tk.Frame(card_v, bg="#3a3a3a", height=1).pack(fill="x", padx=12)

result_zone = tk.Frame(card_v, bg="#2a2a2a")
result_zone.pack(fill="x", padx=12, pady=10)

info_label = tk.Label(
    result_zone,
    text="Choisissez un fichier puis cliquez sur Scanner.",
    bg="#2a2a2a", fg="#aaaaaa",
    font=("Arial", 10, "bold")
)
info_label.pack(anchor="w", pady=(0, 4))

result_label = tk.Text(
    result_zone, height=4, width=70,
    bg="#2a2a2a", fg="#FC1E0F",
    font=("Arial", 10),
    relief="flat", bd=0,
    state="disabled",
    wrap="word"
)
result_label.pack(anchor="w")

hash_md5_label = tk.Label(
    result_zone, text="",
    bg="#2a2a2a", fg="#aaaaaa",
    font=("Arial", 9)
)
hash_md5_label.pack(anchor="w", pady=(8, 0))

hash_sha256_label = tk.Label(
    result_zone, text="",
    bg="#2a2a2a", fg="#aaaaaa",
    font=("Arial", 9)
)
hash_sha256_label.pack(anchor="w")


# Interface pour ajouter un malware dans la BD des Signature
#===================================================

addHash_frame = tk.Frame(main_frame, bg="#1e1e1e")

tk.Label(
    addHash_frame, text="Ajouter une signature malware",
    bg="#1e1e1e", fg="#ffffff",
    font=("Arial", 13, "bold")
).pack(anchor="w", padx=20, pady=(18, 4))

tk.Frame(addHash_frame, bg="#3a3a3a", height=1).pack(fill="x", padx=20, pady=(0, 12))

card_a = tk.Frame(addHash_frame, bg="#2a2a2a")
card_a.pack(fill="x", padx=20)

row_a1 = tk.Frame(card_a, bg="#2a2a2a")
row_a1.pack(fill="x", padx=12, pady=10)

tk.Button(
    row_a1, text="Choisir fichier",
    command=choisir_fichier,
    bg="#4a9eff", fg="#ffffff",
    activebackground="#3a3a3a", activeforeground="#ffffff",
    relief="flat", font=("Arial", 10, "bold"),
    cursor="hand2", width=17, pady=5
).pack(side="left")

file_entry_add = tk.Entry(
    row_a1, width=42, state="readonly",
    bg="#2a2a2a", fg="#0a0a0a", insertbackground="#ffffff",
    relief="flat", font=("Arial", 10),
    highlightthickness=1, highlightbackground="#3a3a3a", highlightcolor="#4a9eff"
)
file_entry_add.pack(side="left", padx=8)

tk.Button(
    row_a1, text="Générer Hash",
    command=show_hash,
    bg="#1565c0", fg="#ffffff",
    activebackground="#3a3a3a", activeforeground="#ffffff",
    relief="flat", font=("Arial", 10, "bold"),
    cursor="hand2", width=14, pady=5
).pack(side="left")

row_a2 = tk.Frame(card_a, bg="#2a2a2a")
row_a2.pack(fill="x", padx=12, pady=(0, 6))

tk.Label(
    row_a2, text="Description :",
    bg="#2a2a2a", fg="#aaaaaa",
    font=("Arial", 10)
).pack(anchor="w")

desc_text = tk.Text(
    row_a2, height=3, width=70,
    bg="#1e1e1e", fg="#ffffff", insertbackground="#ffffff",
    relief="flat", font=("Arial", 10),
    highlightthickness=1, highlightbackground="#3a3a3a", highlightcolor="#4a9eff"
)
desc_text.pack(anchor="w", pady=4)

row_md5 = tk.Frame(card_a, bg="#2a2a2a")
row_md5.pack(fill="x", padx=12, pady=3)

tk.Label(
    row_md5, text="MD5 :",
    bg="#2a2a2a", fg="#aaaaaa",
    font=("Arial", 10), width=8, anchor="w"
).pack(side="left")

md5_entry = tk.Entry(
    row_md5, width=56, state="readonly",
    bg="#2a2a2a", fg="#070707", insertbackground="#ffffff",
    relief="flat", font=("Arial", 10),
    highlightthickness=1, highlightbackground="#3a3a3a", highlightcolor="#4a9eff"
)
md5_entry.pack(side="left")

row_sha = tk.Frame(card_a, bg="#2a2a2a")
row_sha.pack(fill="x", padx=12, pady=3)

tk.Label(
    row_sha, text="SHA256 :",
    bg="#2a2a2a", fg="#aaaaaa",
    font=("Arial", 10), width=8, anchor="w"
).pack(side="left")

sha256_entry = tk.Entry(
    row_sha, width=56, state="readonly",
    bg="#2a2a2a", fg="#070707", insertbackground="#ffffff",
    relief="flat", font=("Arial", 10),
    highlightthickness=1, highlightbackground="#3a3a3a", highlightcolor="#4a9eff"
)
sha256_entry.pack(side="left")

row_a3 = tk.Frame(card_a, bg="#2a2a2a")
row_a3.pack(fill="x", padx=12, pady=10)

tk.Button(
    row_a3, text="Ajouter à la BD",
    command=add_BD,
    bg="#2e7d32", fg="#ffffff",
    activebackground="#3a3a3a", activeforeground="#ffffff",
    relief="flat", font=("Arial", 10, "bold"),
    cursor="hand2", width=18, pady=5
).pack(side="left")

status_add = tk.Label(
    row_a3, text="",
    bg="#2a2a2a", fg="#aaaaaa",
    font=("Arial", 10)
)
status_add.pack(side="left", padx=12)


# Interface pour afficher le contenu de la BD des signatures
#===================================================
db_frame = tk.Frame(main_frame, bg="#1e1e1e")

tk.Label(
    db_frame, text="Base de données — Signatures",
    bg="#1e1e1e", fg="#ffffff",
    font=("Arial", 13, "bold")
).pack(anchor="w", padx=20, pady=(18, 4))

tk.Frame(db_frame, bg="#3a3a3a", height=1).pack(fill="x", padx=20, pady=(0, 8))

ctrl = tk.Frame(db_frame, bg="#1e1e1e")
ctrl.pack(fill="x", padx=20, pady=(0, 8))

tk.Button(
    ctrl, text="Actualiser",
    command=load_data,
    bg="#4a9eff", fg="#ffffff",
    activebackground="#3a3a3a", activeforeground="#ffffff",
    relief="flat", font=("Arial", 10, "bold"),
    cursor="hand2", width=12, pady=5
).pack(side="left")

db_status = tk.Label(
    ctrl, text="",
    bg="#1e1e1e", fg="#aaaaaa",
    font=("Arial", 10)
)
db_status.pack(side="left", padx=10)

style = ttk.Style()
style.theme_use("default")
style.configure("Dark.Treeview",
    background="#2a2a2a", foreground="#ffffff",
    fieldbackground="#2a2a2a", rowheight=24, font=("Arial", 9),
)
style.configure("Dark.Treeview.Heading",
    background="#3a3a3a", foreground="#4a9eff",
    font=("Arial", 10, "bold"), relief="flat",
)
style.map("Dark.Treeview", background=[("selected", "#4a9eff")])

tree_wrap = tk.Frame(db_frame, bg="#1e1e1e")
tree_wrap.pack(fill="both", expand=True, padx=20, pady=(0, 16))

sb = ttk.Scrollbar(tree_wrap, orient="vertical")
sb.pack(side="right", fill="y")

tree = ttk.Treeview(
    tree_wrap, style="Dark.Treeview",
    yscrollcommand=sb.set, show="headings"
)
tree.pack(fill="both", expand=True)
sb.config(command=tree.yview)

tree["columns"] = ("id", "md5", "sha256", "description")
tree.column("id",          width=40,  anchor="center")
tree.column("md5",         width=200, anchor="w")
tree.column("sha256",      width=280, anchor="w")
tree.column("description", width=240, anchor="w")

tree.heading("id",          text="ID")
tree.heading("md5",         text="MD5")
tree.heading("sha256",      text="SHA256")
tree.heading("description", text="Description")


# Bouton contenu dans le sidebar pour naviguer entre les differents pages
tk.Button(
    sidebar_frame, text="Analyser",
    command=lambda: show_frame(verify_frame),
    bg="#3a3a3a", fg="#ffffff",
    activebackground="#4a9eff", activeforeground="#ffffff",
    relief="flat", font=("Arial", 10), anchor="w",
    cursor="hand2", padx=12, pady=8, bd=0
).pack(fill="x", padx=8, pady=3)

tk.Button(
    sidebar_frame, text="Ajouter",
    command=lambda: show_frame(addHash_frame),
    bg="#3a3a3a", fg="#ffffff",
    activebackground="#4a9eff", activeforeground="#ffffff",
    relief="flat", font=("Arial", 10), anchor="w",
    cursor="hand2", padx=12, pady=8, bd=0
).pack(fill="x", padx=8, pady=3)

tk.Button(
    sidebar_frame, text="Base de données",
    command=lambda: (show_frame(db_frame), load_data()),
    bg="#3a3a3a", fg="#ffffff",
    activebackground="#4a9eff", activeforeground="#ffffff",
    relief="flat", font=("Arial", 10), anchor="w",
    cursor="hand2", padx=12, pady=8, bd=0
).pack(fill="x", padx=8, pady=3)

# ===== Page par défaut =====
show_frame(verify_frame)

root.mainloop()