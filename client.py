import socket
import json
import os
import hashlib
import random
import sys
import threading
from DES import des_encrypt_hex, des_decrypt_hex

# ---------------- RSA utils (same as before) ----------------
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
        raise Exception("No inverse")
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

# ---------------- framing helpers ----------------
def recv_exact(sock, n):
    buf = b''
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf

def recv_framed(sock):
    hdr = recv_exact(sock, 4)
    if not hdr:
        return None
    length = int.from_bytes(hdr, "big")
    data = recv_exact(sock, length)
    if data is None:
        return None
    return data.decode("utf-8", errors="ignore")

def send_framed(sock, obj):
    raw = json.dumps(obj).encode("utf-8")
    hdr = len(raw).to_bytes(4, "big")
    sock.sendall(hdr + raw)

# ---------------- line recv for authority ----------------
def recv_line(sock, timeout=None, max_bytes=65536):
    sock.settimeout(timeout)
    data = b""
    try:
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
            if b"\n" in chunk:
                break
            if len(data) > max_bytes:
                break
    except socket.timeout:
        pass
    except Exception:
        pass
    if not data:
        return None
    line = data.split(b"\n", 1)[0]
    return line.decode("utf-8", errors="ignore").strip()

# ---------------- authority registration (challenge-response) ----------------
def register_to_authority(username, e_hex, n_hex, auth_timeout=15):
    host = input("Authority IP (default 127.0.0.1): ").strip() or "127.0.0.1"
    port = int(input("Authority port (default 7000): ").strip() or "7000")
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.settimeout(auth_timeout)
        s.connect((host, port))
        s.sendall(f"REGISTER::{username}::{e_hex}::{n_hex}\n".encode("utf-8"))
        line = recv_line(s, timeout=auth_timeout)
        if line is None:
            s.close()
            return {"error":"NO_RESPONSE"}
        if line.startswith("CHALLENGE::"):
            nonce = line.split("::",1)[1]
            return {"socket": s, "nonce": nonce}
        else:
            # authority might have returned final KEY line directly
            final_line = line
            # try read any additional bytes
            more = recv_line(s, timeout=1)
            if more:
                final_line += "\n" + more
            s.close()
            return {"final": final_line}
    except Exception as ex:
        try:
            s.close()
        except:
            pass
        return {"error": f"CONNECT_FAIL:{ex}"}

def complete_authority_registration(sock_obj, signature_hex, timeout=15):
    s = sock_obj
    try:
        s.settimeout(timeout)
        s.sendall((f"RESP::{signature_hex}\n").encode("utf-8"))
        final = recv_line(s, timeout=timeout)
        try:
            s.close()
        except:
            pass
        if final is None:
            return {"error":"NO_FINAL"}
        return {"final": final}
    except Exception as ex:
        try:
            s.close()
        except:
            pass
        return {"error": f"SEND_FAIL:{ex}"}

def parse_final_resp(line):
    if not line:
        return {}
    if line.startswith("ERROR::"):
        return {"error": line}
    parts = line.split("::")
    mp = {}
    i = 0
    while i < len(parts):
        key = parts[i]
        if key == "KEY" and i+1 < len(parts):
            mp["enc"] = parts[i+1]; i += 2
        elif key == "AUTH_PUB" and i+2 < len(parts):
            mp["auth_e"] = parts[i+1]; mp["auth_n"] = parts[i+2]; i += 3
        elif key == "SIG" and i+1 < len(parts):
            mp["sig"] = parts[i+1]; i += 2
        elif key == "GROUP_LEN" and i+1 < len(parts):
            try:
                mp["group_len"] = int(parts[i+1])
            except:
                mp["group_len"] = None
            i += 2
        else:
            i += 1
    return mp

# ---------------- receiver thread ----------------
def receiver_thread(sock, group_key_hex):
    while True:
        try:
            raw = recv_framed(sock)
            if raw is None:
                print("[recv] server closed connection.")
                break
            try:
                payload = json.loads(raw)
            except Exception:
                print("[recv] malformed payload (not JSON).")
                continue

            sender = payload.get("username", "<unknown>")
            ciphertext_hex = payload.get("ciphertext", "")
            sig_hex = payload.get("sig", "")

            # Attempt to decrypt and display
            if not group_key_hex:
                print("[recv] no group key; cannot decrypt.")
                continue
            try:
                plain_hex = des_decrypt_hex(ciphertext_hex, group_key_hex)
                # plain_hex is hex string (uppercase). Convert to bytes and decode utf-8
                try:
                    b = bytes.fromhex(plain_hex)
                    text = b.decode("utf-8", errors="replace")
                except Exception:
                    text = f"<decode error: {plain_hex}>"
                print(text)
            except Exception as e:
                print("[recv] decrypt error:", e)
        except Exception as e:
            # socket error or JSON error
            # print and break out
            # (don't spam on occasional decode exceptions)
            # print("[receiver] thread exception:", e)
            break

# ---------------- main ----------------
def main():
    username = input("Username: ").strip()
    if not username:
        print("Username required."); return

    print("[Client] generating RSA keypair (this may take a moment)...")
    client_n, client_e, client_d = make_rsa(2048)
    print("[Client] RSA ready.")

    e_hex = hex(client_e)[2:].upper()
    n_hex = hex(client_n)[2:].upper()

    reg = register_to_authority(username, e_hex, n_hex)
    if "error" in reg:
        print("[Client] Authority Error:", reg["error"])
        return

    if "socket" in reg and "nonce" in reg:
        nonce = reg["nonce"]
        sock_obj = reg["socket"]
        # sign nonce
        h = hashlib.sha256(nonce.encode("utf-8")).hexdigest()
        h_int = int(h, 16)
        sig_int = pow(h_int, client_d, client_n)
        sig_hex = hex(sig_int)[2:].upper()
        final_res = complete_authority_registration(sock_obj, sig_hex)
        if "error" in final_res:
            print("[Client] Authority Error:", final_res["error"])
            return
        final_line = final_res.get("final")
    else:
        final_line = reg.get("final")

    mapping = parse_final_resp(final_line)
    if "error" in mapping:
        print("[Client] Authority Error:", mapping["error"])
        return
    if "enc" not in mapping:
        print("[Client] Authority response missing key. Resp:", final_line)
        return

    enc_hex = mapping["enc"]
    auth_e_hex = mapping.get("auth_e")
    auth_n_hex = mapping.get("auth_n")
    sig_hex = mapping.get("sig")
    group_len = mapping.get("group_len", 16)

    try:
        c_int = int(enc_hex, 16)
        m_int = pow(c_int, client_d, client_n)
        group_key_hex = format(m_int, 'x').upper().zfill(group_len)
    except Exception as ex:
        print("[Client] Failed to decrypt group key:", ex)
        return

    # verify authority signature if provided
    if auth_e_hex and auth_n_hex and sig_hex:
        try:
            auth_e = int(auth_e_hex, 16)
            auth_n = int(auth_n_hex, 16)
            sig_int2 = int(sig_hex, 16)
            to_verify = (username + group_key_hex).encode("utf-8")
            h2 = hashlib.sha256(to_verify).hexdigest()
            h2_int = int(h2, 16)
            if pow(sig_int2, auth_e, auth_n) != (h2_int % auth_n):
                print("[Client] Authority signature verification FAILED. Aborting.")
                return
        except Exception as ex:
            print("[Client] Authority signature parse error:", ex)
            return

    print("[Client] Group key received:", group_key_hex)
    GROUP_KEY = group_key_hex

    # connect to chat server
    server_ip = input("Server IP (default 127.0.0.1): ").strip() or "127.0.0.1"
    server_port = int(input("Server port (default 8000): ").strip() or "8000")

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.connect((server_ip, server_port))
    except Exception as ex:
        print("[Client] Cannot connect to server:", ex)
        return
    print("[Client] Connected to server.")

    # start receiver thread
    t = threading.Thread(target=receiver_thread, args=(s, GROUP_KEY), daemon=True)
    t.start()

    try:
        while True:
            text = input().rstrip("\n")
            if not text:
                continue
            if text.upper() == "EXIT":
                break

            now = __import__("datetime").datetime.now()
            stamp = now.strftime("%m-%d-%Y %H:%M:%S")
            formatted = f"[{stamp}] {username}: {text}"
            pt_hex = formatted.encode("utf-8").hex().upper()

            ciphertext_hex = des_encrypt_hex(pt_hex, GROUP_KEY)

            h = hashlib.sha256(ciphertext_hex.encode("utf-8")).hexdigest()
            h_int = int(h, 16)
            sig_i = pow(h_int, client_d, client_n)
            sig_hex_msg = hex(sig_i)[2:].upper()

            payload = {"username": username, "ciphertext": ciphertext_hex, "sig": sig_hex_msg}
            send_framed(s, payload)
            # local echo already printed by formatted variable if you want:
            print("[Client] Sent encrypted message.")
    except (KeyboardInterrupt, EOFError):
        print("\n[Client] exiting.")
    except Exception as ex:
        print("[Client] error:", ex)
    finally:
        try:
            s.close()
        except:
            pass

if __name__ == "__main__":
    main()
