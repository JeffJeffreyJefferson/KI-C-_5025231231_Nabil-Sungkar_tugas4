import socket
import threading
import json
import os
import datetime
import traceback

REG_FILE = "registrations.json"
LOG_FILE = "server_logMessage.txt"

def set_socket_reuse(s):
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    except:
        pass
    if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 0)
        except:
            pass

def recv_all(sock, n):
    data = b''
    while len(data) < n:
        try:
            chunk = sock.recv(n - len(data))
        except:
            return None
        if not chunk:
            return None
        data += chunk
    return data

def recv_framed(sock):
    hdr = recv_all(sock, 4)
    if not hdr:
        return None
    try:
        length = int.from_bytes(hdr, "big")
    except:
        return None
    if length <= 0:
        return None
    body = recv_all(sock, length)
    return body

def send_framed(sock, data_bytes):
    try:
        hdr = len(data_bytes).to_bytes(4, "big")
        sock.sendall(hdr + data_bytes)
    except Exception:
        raise

def load_regs():
    if not os.path.exists(REG_FILE):
        return {}
    try:
        with open(REG_FILE, "r") as f:
            return json.load(f)
    except:
        return {}

def verify_sig(username, ciphertext_hex, sig_hex):
    regs = load_regs()
    info = regs.get(username)
    if not info:
        return False, "UNREGISTERED"
    try:
        e = int(info["e"], 16)
        n = int(info["n"], 16)
        sig_int = int(sig_hex, 16)
        import hashlib
        h = hashlib.sha256(ciphertext_hex.encode("utf-8")).hexdigest()
        h_int = int(h, 16)
        verified = pow(sig_int, e, n)
        if verified == (h_int % n):
            return True, "VERIFIED"
        else:
            return False, "FAILED"
    except Exception:
        return False, "ERROR"

def log_entry(timestamp, username, status, sig_hex, ct_hex):
    line = f"{timestamp} | {username} | {status} | sig={sig_hex} | {ct_hex}\n"
    try:
        with open(LOG_FILE, "a") as f:
            f.write(line)
    except:
        pass

def client_worker(sock, clients, lock):
    try:
        while True:
            raw = recv_framed(sock)
            if raw is None:
                break
            # keep raw for broadcasting if valid
            try:
                payload = json.loads(raw.decode("utf-8"))
                username = payload.get("username", "<unknown>")
                ciphertext_hex = payload.get("ciphertext", "")
                sig_hex = payload.get("sig", "")
            except Exception:
                username = "<malformed>"
                ciphertext_hex = raw.hex()
                sig_hex = ""

            ok, status = verify_sig(username, ciphertext_hex, sig_hex)
            ts = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
            log_entry(ts, username, status, sig_hex, ciphertext_hex)

            # Only broadcast if signature VERIFIED
            if ok:
                with lock:
                    dead = []
                    for c in clients:
                        if c is not sock:
                            try:
                                send_framed(c, raw)
                            except Exception:
                                dead.append(c)
                    for d in dead:
                        if d in clients:
                            try:
                                d.close()
                            except:
                                pass
                            clients.remove(d)
            else:
                # Optionally send back an error to sender (silently ignore to avoid churn)
                # To inform sender, uncomment below:
                # try:
                #     err = {"error":"SIGNATURE_FAILED","status":status}
                #     send_framed(sock, json.dumps(err).encode("utf-8"))
                # except:
                #     pass
                pass
    except Exception:
        traceback.print_exc()
    finally:
        with lock:
            if sock in clients:
                clients.remove(sock)
        try:
            sock.close()
        except:
            pass

def main():
    host = input("Server bind IP (default 127.0.0.1): ").strip() or "127.0.0.1"
    while True:
        p = input("Server port (e.g. 8000): ").strip()
        try:
            port = int(p)
            if 0 < port < 65536:
                break
        except:
            pass
        print("Invalid port. Try again.")

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    set_socket_reuse(s)
    while True:
        try:
            s.bind((host, port))
            break
        except OSError as e:
            print("Bind failed:", e)
            new = input("Enter different port or press Enter to abort: ").strip()
            if not new:
                s.close()
                return
            try:
                port = int(new)
            except:
                print("Invalid; aborting.")
                s.close()
                return

    s.listen(50)
    print(f"[Server] Listening on {host}:{port}")
    clients = []
    clients_lock = threading.Lock()
    try:
        while True:
            client_sock, addr = s.accept()
            print("[Server] Connection from", addr)
            with clients_lock:
                clients.append(client_sock)
            t = threading.Thread(target=client_worker, args=(client_sock, clients, clients_lock), daemon=True)
            t.start()
    except KeyboardInterrupt:
        print("\n[Server] Shutting down...")
    finally:
        with clients_lock:
            for c in clients:
                try:
                    c.shutdown(socket.SHUT_RDWR)
                except:
                    pass
                try:
                    c.close()
                except:
                    pass
            clients.clear()
        try:
            s.close()
        except:
            pass
        print("[Server] Closed cleanly.")

if __name__ == "__main__":
    main()
