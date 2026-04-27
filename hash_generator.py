import hashlib

def file_hashs(path):
    """
        Ouvrir un fichier calculer son hash md5 et SHA256 et retourné une liste de hash
    """

    with open(path, "rb") as file:      
        content = file.read()

    hash_md5 = hashlib.md5(content).hexdigest()

    hash_sha256 = hashlib.sha256(content).hexdigest()

    return [hash_md5,hash_sha256]

