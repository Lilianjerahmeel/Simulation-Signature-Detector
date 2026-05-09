# 🔍 Détection par Signature (Hash)

Un outil de simulation pédagogique de la **détection de malwares par signature cryptographique**, développé en Python avec une interface graphique Tkinter. Ce projet illustre le fonctionnement de base des antivirus modernes qui s'appuient sur des bases de données de signatures pour identifier des fichiers malveillants.

> ⚠️ **Avertissement** : Ce projet est réalisé dans un but **strictement éducatif**. Les fichiers contenu dans le dossier "File_Simulation" présents dans le dépôt sont des **fichiers de simulation** créés uniquement pour tester le programme. Ils ne contiennent **aucun code malveillant** et ne représentent **aucune menace réelle**.

---

## 📋 Fonctionnalités

- **Analyser un fichier** : calcule les hash MD5 et SHA-256 d'un fichier et les compare à la base de signatures pour déterminer s'il est malveillant ou sain.
- **Ajouter une signature** : enregistre le hash d'un fichier suspect dans la base de données, avec une description optionnelle.
- **Consulter la base de données** : affiche toutes les signatures enregistrées (ID, MD5, SHA-256, description).
- **Interface sombre** : interface graphique moderne avec thème dark, sidebar rétractable et navigation multi-pages.

---

## 🗂️ Structure du projet

```
detection-par-signature/
│
├── main.py               # Interface graphique (Tkinter) + logique principale
├── hash_generator.py     # Module de calcul des hash MD5 et SHA-256
├── BD_signature.db       # Base de données SQLite (générée automatiquement)
│
└── File_Simulation/              # Fichiers de simulation (NON malveillants)
    ├── test_malveillant1.txt     # Exemple de fichier malveillant
    └── test_malveillant1.zip   # Exemple de fichier malveillant compresser qui echappe à la detection
    ├── code_malveillant.py     # Exemple de code malveillant
    └── code_malveillant_obfusquer.py   # Exemple de code malveillant obfusquer qui echappe à la detection
        
```

---

## ⚙️ Fonctionnement technique

### 1. Calcul des hash (`hash_generator.py`)

Le module lit le contenu binaire d'un fichier et calcule deux empreintes cryptographiques via la bibliothèque standard `hashlib` :

```python
hash_md5    = hashlib.md5(content).hexdigest()
hash_sha256 = hashlib.sha256(content).hexdigest()
```

Ces hash constituent la **signature unique** du fichier. Toute modification du fichier, même minime, produit un hash complètement différent.

### 2. Base de données de signatures (`BD_signature.db`)

La base SQLite stocke les signatures connues des fichiers malveillants :

| Colonne         | Type    | Description                              |
|----------------|---------|------------------------------------------|
| `id`           | INTEGER | Identifiant auto-incrémenté              |
| `md5`          | TEXT    | Hash MD5 du fichier                      |
| `sha256`       | TEXT    | Hash SHA-256 du fichier                  |
| `description`  | TEXT    | Description de la menace                 |
| `date_creation`| TEXT    | Date d'ajout (générée automatiquement)   |

### 3. Processus de détection (`main.py`)

Lors de l'analyse d'un fichier, le programme :
1. Calcule les hash MD5 et SHA-256 du fichier cible.
2. Interroge la base SQLite : `SELECT description FROM signature WHERE md5=? OR sha256=?`
3. Si une correspondance est trouvée → **FICHIER MALVEILLANT DÉTECTÉ** (affiché en rouge).
4. Sinon → **Fichier sain** (affiché en vert).

---

## 🖥️ Interface graphique

L'application comporte trois pages accessibles via une sidebar latérale :

| Page               | Description                                              |
|--------------------|----------------------------------------------------------|
| **Analyser**       | Choisir un fichier et lancer le scan                     |
| **Ajouter**        | Enregistrer une nouvelle signature dans la base          |
| **Base de données**| Visualiser toutes les signatures enregistrées            |

---

## 🚀 Installation et exécution

### Prérequis

- Python 3.x
- Bibliothèques : `tkinter` (incluse avec Python), `hashlib` (standard), `sqlite3` (standard)

### Lancer le programme

```bash
git clone https://github.com/Lilianjerahmeel/Simulation-Signature-Detector.git
cd Simulation-Signature-Detector
python main.py
```

Aucune installation de dépendances externes n'est nécessaire.

---

## 📌 Concepts cybersécurité abordés

- **Détection par signature** : méthode utilisée par les antivirus pour identifier les malwares connus à partir de leurs empreintes numériques.
- **Fonctions de hachage cryptographique** : MD5 (128 bits) et SHA-256 (256 bits) — leurs propriétés de déterminisme et de résistance aux collisions.
- **Limites de la détection par signature** : cette approche ne peut pas détecter les malwares inconnus (zero-day) ou les variantes obfusquées.

---
## 👤 Auteur
**YANGUENDJI Jerahmeel Lilian** - [Email](mailto:liyanguendji@gmail.com) | [LinkedIn](https://linkedin.com/in/lilian-yanguendji)

---
## 📄 Licence

Ce projet est distribué à des fins **éducatives uniquement**. Toute utilisation à des fins malveillantes est strictement interdite.
