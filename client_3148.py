#!/usr/bin/env python3
"""
IE2102 - Network Programming Assignment
Secure TCP Client
Registration: IT24103148
Hostname: surani
File: client_3148.py
"""

import socket
import sys

# ── Configuration ──────────────────────────────────────────────
SERVER_HOST = "127.0.0.1"
SERVER_PORT  = 50148
MAX_PAYLOAD  = 4096

# ── Protocol helpers ───────────────────────────────────────────

def send_command(sock: socket.socket, command: str) -> str:
    """Frame the command with LEN:<n> header and send it."""
    payload = command.encode()
    if len(payload) > MAX_PAYLOAD:
        print(f"[CLIENT] Error: Payload too large ({len(payload)} bytes). Max is {MAX_PAYLOAD}.")
        return ""

    frame = f"LEN:{len(payload)}\n".encode() + payload
    sock.sendall(frame)

    # Read response until newline
    response = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        response += chunk
        if b"\n" in response:
            break
    return response.decode(errors="replace").strip()


# ── Main interactive loop ──────────────────────────────────────

def main():
    host = SERVER_HOST
    port = SERVER_PORT

    # Allow CLI overrides: python3 client_3148.py <host> <port>
    if len(sys.argv) >= 3:
        host = sys.argv[1]
        port = int(sys.argv[2])
    elif len(sys.argv) == 2:
        host = sys.argv[1]

    print("============================================")
    print("  IE2102 Network Programming Assignment")
    print("  Client  | RegNo: IT24103148")
    print(f"  Server  : {host}:{port}")
    print("============================================")
    print("Connecting...")

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((host, port))
        print("[CLIENT] Connected successfully.\n")
    except Exception as e:
        print(f"[CLIENT] Connection failed: {e}")
        sys.exit(1)

    # Read welcome banner from server
    try:
        banner = sock.recv(4096).decode(errors="replace").strip()
        print(f"[SERVER] {banner}\n")
    except Exception:
        pass

    print("Available commands:")
    print("  REGISTER <user> <pass>  - Create a new account")
    print("  LOGIN <user> <pass>     - Login to your account")
    print("  LOGOUT                  - Logout from current session")
    print("  ECHO <message>          - Echo a message (requires login)")
    print("  TIME                    - Get server time (requires login)")
    print("  WHOAMI                  - Get current username (requires login)")
    print("  QUIT                    - Disconnect\n")

    try:
        while True:
            try:
                cmd = input(">> ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\n[CLIENT] Interrupted. Sending QUIT...")
                cmd = "QUIT"

            if not cmd:
                continue

            response = send_command(sock, cmd)
            if response:
                print(f"<< {response}")

            if cmd.upper() in ("QUIT", "EXIT"):
                break

    finally:
        sock.close()
        print("[CLIENT] Connection closed.")


if __name__ == "__main__":
    main()
