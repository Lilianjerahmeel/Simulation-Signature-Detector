import hashlib

def file_hashs(path):

    with open(path, "rb") as file:
        content = file.read()

    hash_md5 = hashlib.md5(content).hexdigest()

    hash_sha256 = hashlib.sha256(content).hexdigest()

    return [hash_md5,hash_sha256]


path = r"C:\Users\AdMin\Videos\2025-09-23\21-02-27.mp4"

hash_md5, hash_sha256 = file_hashs(path=path)

print(f"md5 : {hash_md5}")
print(f"sha256 : {hash_sha256}")