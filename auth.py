import socket
import threading
import os
import json
import random
import hashlib
import sys
import binascii
import traceback
import time

# ---------- small RSA utilities (Miller-Rabin, egcd, modinv) ----------
def probable_prime(n, k=8):
    if n < 2:
        return False
    small = [2,3,5,7,11,13,17,19,23,29]
    for p in small:
        if n % p == 0:
            return n == p
    r = 0
    d = n - 1
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(k):
        a = random.randrange(2, n-1)
        x = pow(a, d, n)
        if x == 1 or x == n-1:
            continue
        for _ in range(r-1):
            x = pow(x, 2, n)
            if x == n-1:
                break
        else:
            return False
    return True

def make_prime(bits):
    while True:
        cand = random.getrandbits(bits) | (1 << (bits-1)) | 1
        if probable_prime(cand):
            return cand

def egcd(a, b):
    if b == 0:
        return (a, 1, 0)
    g, x1, y1 = egcd(b, a % b)
    return (g, y1, x1 - (a // b) * y1)

def modinv(a, m):
    g, x, y = egcd(a, m)
    if g != 1:
        raise Exception("No modular inverse")
    return x % m

def make_rsa(bits=2048):
    p = make_prime(bits//2)
    q = make_prime(bits//2)
    while p == q:
        q = make_prime(bits//2)
    n = p * q
    phi = (p-1)*(q-1)
    e = 65537
    if phi % e == 0:
        e = 3
        while egcd(e, phi)[0] != 1:
            e += 2
    d = modinv(e, phi)
    return n, e, d

# ---------- Authority initialization ----------
AUTH_BITS = 2048  # safer default
print("[Auth] Generating authority RSA keys... (this may take a moment)")
AUTH_N, AUTH_E, AUTH_D = make_rsa(AUTH_BITS)
AUTH_E_HEX = hex(AUTH_E)[2:].upper()
AUTH_N_HEX = hex(AUTH_N)[2:].upper()
print("[Auth] Authority public e (hex):", AUTH_E_HEX)
print("[Auth] Authority public n (hex):", AUTH_N_HEX)

# 8 random bytes => 16 hex chars
GROUP_KEY_BYTES = os.urandom(8)
GROUP_KEY_HEX = GROUP_KEY_BYTES.hex().upper()
print("[Auth] Group DES key (hex, debug):", GROUP_KEY_HEX)

REG_LOCK = threading.Lock()
REG_FILE = "registrations.json"
LOG_FILE = "authority_registrations.log"

def load_regs():
    if not os.path.exists(REG_FILE):
        return {}
    try:
        with open(REG_FILE, "r") as f:
            return json.load(f)
    except Exception:
        return {}

def save_reg(name, e_hex, n_hex):
    with REG_LOCK:
        regs = load_regs()
        regs[name] = {"e": e_hex, "n": n_hex}
        with open(REG_FILE, "w") as f:
            json.dump(regs, f, indent=2)

def safe_recv_line(conn, timeout=None):
    """Read until newline or connection close. Returns decoded line without newline."""
    conn.settimeout(timeout)
    data = b""
    try:
        while True:
            part = conn.recv(4096)
            if not part:
                break
            data += part
            if b"\n" in part:
                break
            if len(data) > 64 * 1024:
                break
    except Exception:
        # timeout or other recv error: return what we have or None
        pass
    if not data:
        return None
    line = data.split(b"\n", 1)[0]
    return line.decode("utf-8", errors="ignore").strip()

def handle_connection(conn, addr):
    with conn:
        try:
            # Step 1: read initial REGISTER line
            text = safe_recv_line(conn, timeout=10)
            if not text:
                try:
                    conn.send(b"ERROR::NO_DATA\n")
                except:
                    pass
                return
            if not text.startswith("REGISTER::"):
                conn.send(b"ERROR::BAD_REQUEST\n")
                return
            parts = text.split("::")
            if len(parts) != 4:
                conn.send(b"ERROR::BAD_FORMAT\n")
                return
            _, username, e_hex, n_hex = parts

            # basic validation
            if "::" in username or len(username) > 64 or len(username) == 0:
                conn.send(b"ERROR::BAD_USERNAME\n")
                return
            try:
                client_e = int(e_hex, 16)
                client_n = int(n_hex, 16)
            except Exception:
                conn.send(b"ERROR::BAD_HEX_KEY\n")
                return

            if client_n.bit_length() < 512:
                conn.send(b"ERROR::MODULUS_TOO_SMALL\n")
                return

            # Step 2: issue challenge (nonce)
            nonce = os.urandom(16).hex().upper()
            try:
                conn.send(f"CHALLENGE::{nonce}\n".encode("utf-8"))
            except:
                return

            # Step 3: read response (RESP::<sig_hex>)
            resp = safe_recv_line(conn, timeout=10)
            if not resp or not resp.startswith("RESP::"):
                conn.send(b"ERROR::NO_PROOF\n")
                return
            sig_hex = resp.split("::",1)[1]

            # verify signature over nonce (sha256)
            try:
                sig_int = int(sig_hex, 16)
                h = hashlib.sha256(nonce.encode("utf-8")).hexdigest()
                h_int = int(h, 16)
                if pow(sig_int, client_e, client_n) != (h_int % client_n):
                    conn.send(b"ERROR::BAD_PROOF\n")
                    return
            except Exception:
                conn.send(b"ERROR::BAD_PROOF\n")
                return

            # proof ok -> save registration
            save_reg(username, e_hex.upper(), n_hex.upper())

            # prepare m from GROUP_KEY_HEX and encrypt
            m = int(GROUP_KEY_HEX, 16)
            if m >= client_n:
                m = m % client_n
            c = pow(m, client_e, client_n)
            c_hex = hex(c)[2:].upper()

            # sign (username || grouphex)
            to_sign = (username + GROUP_KEY_HEX).encode("utf-8")
            h = hashlib.sha256(to_sign).hexdigest()
            h_int = int(h, 16)
            sig_int2 = pow(h_int, AUTH_D, AUTH_N)
            sig_hex2 = hex(sig_int2)[2:].upper()

            resp_final = "::".join([
                "KEY", c_hex,
                "AUTH_PUB", AUTH_E_HEX, AUTH_N_HEX,
                "SIG", sig_hex2,
                "GROUP_LEN", str(len(GROUP_KEY_HEX))
            ]) + "\n"
            conn.send(resp_final.encode("utf-8"))

            with open(LOG_FILE, "a") as f:
                f.write(f"{addr} REGISTER {username} e_len={len(e_hex)} n_len={len(n_hex)} proof=OK\n")

            print(f"[Auth] Registered {username} from {addr}")
        except Exception as ex:
            print("[Auth] Error handling connection:", ex)
            traceback.print_exc()
            try:
                conn.send(b"ERROR::SERVER_EXCEPTION\n")
            except:
                pass

def main():
    host = input("Bind IP for Authority (default 0.0.0.0): ").strip() or "0.0.0.0"
    port = int(input("Authority port (default 7000): ").strip() or "7000")

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(5)
    print(f"[Auth] Listening on {host}:{port}")
    try:
        while True:
            conn, addr = s.accept()
            t = threading.Thread(target=handle_connection, args=(conn, addr), daemon=True)
            t.start()
    except KeyboardInterrupt:
        print("[Auth] shutting down...")
        s.close()
        sys.exit(0)

if __name__ == "__main__":
    main()
