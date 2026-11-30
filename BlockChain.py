import hashlib
import time
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def sha256(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

def merkle_root(transactions):
    hashes = [sha256(tx) for tx in transactions]
    while len(hashes) > 1:
        if len(hashes) % 2 == 1:
            hashes.append(hashes[-1])
        hashes = [sha256(hashes[i] + hashes[i + 1]) for i in range(0, len(hashes), 2)]
    return hashes[0]

class Block:
    def __init__(self, index, transactions, prev_hash):
        self.index = index
        self.transactions = transactions
        self.prev_hash = prev_hash
        self.timestamp = time.strftime("%d.%m.%Y %H:%M:%S")
        self.merkle = merkle_root(transactions)
        self.nonce = 0
        self.hash = self.calc_hash()

    def calc_hash(self):
        header = f"{self.index}{self.prev_hash}{self.merkle}{self.timestamp}{self.nonce}"
        return sha256(header)

    def mine(self, difficulty):
        while not self.hash.startswith("0" * difficulty):
            self.nonce += 1
            self.hash = self.calc_hash()

class Blockchain:
    def __init__(self, difficulty=4):
        self.difficulty = difficulty
        genesis = Block(0, ["Генезис блок"], "0" * 64)
        genesis.mine(difficulty)
        self.chain = [genesis]

    def add_block(self, transactions):
        block = Block(len(self.chain), transactions, self.chain[-1].hash)
        start = time.perf_counter()
        block.mine(self.difficulty)
        self.chain.append(block)
        return block, time.perf_counter() - start

    def is_valid(self):
        for i in range(1, len(self.chain)):
            cur, prev = self.chain[i], self.chain[i - 1]
            if cur.merkle != merkle_root(cur.transactions):
                return f"Блок {i}: транзакциите не съответстват на корена на Меркъл"
            if cur.hash != cur.calc_hash():
                return f"Блок {i}: хешът на блока е грешен"
            if cur.prev_hash != prev.hash:
                return f"Блок {i}: връзката с блок {i - 1} е прекъсната"
            if not cur.hash.startswith("0" * self.difficulty):
                return f"Блок {i}: липсва доказателство за извършена работа"
        return None

    def show(self):
        for b in self.chain:
            print(f"\n--- Блок {b.index} ({b.timestamp}) ---")
            print("Транзакции:     ", ", ".join(b.transactions))
            print("Корен на Меркъл:", b.merkle)
            print("Предходен хеш:  ", b.prev_hash)
            print("Nonce:          ", b.nonce)
            print("Хеш на блока:   ", b.hash)

def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def aes_block(key, block):
    return Cipher(algorithms.AES(key), modes.ECB()).encryptor().update(block)

def pad(data):
    n = 16 - len(data) % 16
    return data + bytes([n]) * n

def cbc_encrypt(key, iv, data):
    data, prev, blocks = pad(data), iv, []
    for i in range(0, len(data), 16):
        c = aes_block(key, xor(data[i:i + 16], prev))  # Ci = E_K(Pi XOR Ci-1)
        blocks.append(c)
        prev = c
    return blocks

def ecb_encrypt(key, data):
    data = pad(data)
    return [aes_block(key, data[i:i + 16]) for i in range(0, len(data), 16)]

def cbc_mac(key, message):
    return cbc_encrypt(key, bytes(16), message)[-1]

def cbc_demo():
    key, iv = b"KMZI-secret-key!", b"random-init-vec!"
    msg = b"SAME BLOCK 16 B." * 2 + b"Last block"
    print("\nСъобщение:", msg.decode())
    print("\nECB (еднаквите блокове дават еднакъв шифротекст):")
    for i, c in enumerate(ecb_encrypt(key, msg), 1):
        print(f"  C{i} = {c.hex()}")
    print("\nCBC (всеки блок зависи от предходния):")
    for i, c in enumerate(cbc_encrypt(key, iv, msg), 1):
        print(f"  C{i} = {c.hex()}")
    changed = msg.replace(b"Last", b"Lost")
    print("\nCBC-MAC на оригинала:     ", cbc_mac(key, msg).hex())
    print("CBC-MAC след 'Last'->'Lost':", cbc_mac(key, changed).hex())

def benchmark():
    print("\nТрудност | Среден nonce | Средно време (s)")
    for d in range(1, 6):
        nonces, times = [], []
        for _ in range(3):
            b = Block(1, ["тест"], "0" * 64)
            start = time.perf_counter()
            b.mine(d)
            times.append(time.perf_counter() - start)
            nonces.append(b.nonce)
        print(f"   {d}     | {sum(nonces) / 3:>12.0f} | {sum(times) / 3:.4f}")

def main():
    bc = Blockchain(difficulty=4)
    print("Създаден е генезис блок. Трудност:", bc.difficulty)
    while True:
        print("\n1. Добави блок   \n2. Покажи веригата   \n3. Провери целостта")
        print("4. Подправи транзакция   \n5. CBC / CBC-MAC   \n6. Замерване   \n0. Изход")
        choice = input("Избор: ").strip()
        if choice == "1":
            txs = [t.strip() for t in input("Транзакции (разделени със запетая): ").split(",") if t.strip()]
            if not txs:
                print("[!] Няма въведени транзакции.")
                continue
            block, t = bc.add_block(txs)
            print(f"[+] Блок {block.index} е добавен за {t:.3f} s, nonce = {block.nonce}")
            print("    Хеш:", block.hash)
        elif choice == "2":
            bc.show()
        elif choice == "3":
            error = bc.is_valid()
            print("[+] Веригата е валидна." if error is None else f"[-] НЕВАЛИДНА! {error}")
        elif choice == "4":
            num = input(f"Номер на блок (1-{len(bc.chain) - 1}): ").strip()
            i = int(num) if num.isdigit() else 0
            if not 1 <= i < len(bc.chain):
                print("[!] Няма такъв блок.")
                continue
            block = bc.chain[i]
            block.transactions[0] = input("Нова стойност на първата транзакция: ")
            if input("Атакуващият преизчислява ли блока (д/н)? ").strip().lower() == "д":
                block.merkle = merkle_root(block.transactions)
                block.hash = block.calc_hash()
                block.mine(bc.difficulty)
            print("[!] Блок", i, "е подправен. Проверете целостта (опция 3).")
        elif choice == "5":
            cbc_demo()
        elif choice == "6":
            benchmark()
        elif choice == "0":
            break

if __name__ == "__main__":
    main()