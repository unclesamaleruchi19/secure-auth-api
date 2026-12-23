from argon2 import PasswordHasher
import bcrypt

password = "MyStrongPassword123!"

# Argon2id
ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)
argon_hash = ph.hash(password)
print("Argon2id hash:")
print(argon_hash)
print("Verify correct:", end=" ")
try:
    ph.verify(argon_hash, password)
    print("TRUE")
except:
    print("FALSE")

# bcrypt
bcrypt_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))
print("\nbcrypt hash:")
print(bcrypt_hash.decode())
print("Verify correct:", bcrypt.checkpw(password.encode(), bcrypt_hash))
print("Verify wrong password:", bcrypt.checkpw(b"wrong", bcrypt_hash))

