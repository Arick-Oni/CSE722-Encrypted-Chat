# CSE722 Project 1 – Encrypted Peer-to-Peer Chat

A console chat application in Python that runs between two machines over TCP. It supports:

* a long-term **RSA-2048 identity key pair**, generated on first launch and stored in `./keys/`
* a **SHA-256 fingerprint** of the identity key, checked out of band
* **plaintext chat** (step iv)
* **public-key exchange with fingerprint verification by both users** (step v)
* **AES-256 session-key transport** with confidentiality (RSA-OAEP), integrity and authenticity (RSA-PSS signature), freshness (nonce + timestamp) and key confirmation. Every verification step is printed on screen (step vi)
* **encrypted chat** with AES-256-GCM and replay protection through sequence numbers (step vii)

Authors: Arick Sarkar (22101016), Sharmin Ahmed Nova (22101028) – CSE722 Section 01

---

## 1. Requirements

* Windows 10/11 (also works on Linux and macOS)
* Python 3.9 or newer – https://www.python.org/downloads/ (tick **"Add Python to PATH"** while installing)
* Two computers on the **same network** (same Wi-Fi or LAN)

## 2. Installation (Windows, run on BOTH computers)

```powershell
git clone https://github.com/Arick-Oni/CSE722-Encrypted-Chat.git
cd CSE722-Encrypted-Chat
pip install -r requirements.txt
```

### Allow the chat through Windows Firewall (both computers, run PowerShell as Administrator)

```powershell
New-NetFirewallRule -DisplayName "CSE722 Chat" -Direction Inbound -Protocol TCP -LocalPort 5000 -Action Allow
```

(Alternatively, click **Allow access** when Windows asks the first time you run the program.)

## 3. Running

On **both** computers:

```powershell
python chat.py
```

The program prints the identity-key fingerprint and the computer's IP address, then asks:

```
Peer IP to connect to (ip or ip:port), or press Enter to wait for the peer:
```

* On computer **B** press **Enter**. It waits for the connection.
* On computer **A** type **B's IP address** (shown on B's screen, e.g. `192.168.0.176`) and press Enter.

Options: `--port 5000` sets the listening port and `--keydir keys` sets the folder for the identity key.
To test on one computer, open two terminals:

```powershell
python chat.py --port 5000 --keydir keysA
python chat.py --port 5001 --keydir keysB
```

In the second terminal, connect to `127.0.0.1:5000`.

## 4. Demo walkthrough (matches the project steps)

| Step | Client A | Client B |
|------|----------|----------|
| ii   | `/fp` shows A's fingerprint | `/fp` shows B's fingerprint |
| iii  | type B's IP | press Enter |
| iv   | `hello` (sent in **plaintext**) | `hi` (reply in plaintext) |
| v    | `/sendkey` | B receives A's key and **automatically sends its own back** |
| v    | compare B's fingerprint aloud → `/accept <B's full fingerprint>` | compare A's fingerprint aloud → `/accept <A's full fingerprint>` |
| vi   | `/keyx` creates and sends the AES-256 key | B prints the **7 verification checks** and sends a confirmation |
| vii  | `secret message` (**encrypted**) | `secret reply` (**encrypted**) |

Extra demo: `/keyx tamper` flips one bit of the encrypted key after signing it. B must report **"RSA-PSS signature INVALID"**, which shows that the authenticity and integrity checks work.

All commands: `/help /fp /peerfp /sendkey /accept <fingerprint> /reject /keyx /keyx tamper /status /quit`

### Fingerprint acceptance (step v)

After comparing the peer's fingerprint with their `/fp` output out of band, type
`/accept` followed by all 64 hexadecimal digits of that fingerprint. Spaces between
groups and uppercase/lowercase letters are accepted. A bare `/accept`, incomplete
fingerprint, or mismatch leaves the key untrusted. If another key arrives before
acceptance, compare its fingerprint out of band before approving it. Once trusted,
the peer identity is fixed for that connection. Start a fresh connection to verify
a different identity.

### Encryption transition (steps vi-vii)

While `/keyx` awaits confirmation, outgoing chat and additional `/keyx` commands
are blocked. Chat text entered during this period must be resent after the exchange
completes. `/status` shows the pending exchange and whether an existing encryption
key is active. A successful exchange enables AES-256-GCM and rejects incoming
plaintext chat. A failed exchange reports the resulting encryption state. Failure
of the initial exchange leaves plaintext mode active; failure to replace an existing
session key keeps that key active.

## 5. Capturing packets with Wireshark

1. Install Wireshark (https://www.wireshark.org/download.html) with **Npcap**.
2. Start a capture on the Wi-Fi/Ethernet adapter and apply the display filter `tcp.port == 5000`.
3. Send a plaintext message (step iv). Right-click the packet → **Follow → TCP Stream**. The text `"type": "MSG", "text": "hello"` is readable. Take a screenshot.
4. After `/keyx`, send messages again. The stream now shows only `"type": "ENC"` with base64 `ct` (ciphertext) and the message text is not readable. Take a screenshot.
5. When testing on one computer, capture on the **Npcap Loopback Adapter** instead.

## 6. Protocol summary

```
Identity:     RSA-2048 key pair per client, FP = SHA-256(DER public key)

Key exchange (A = initiator, B = responder; public keys already verified by fingerprint):
  A: K  <- 32 random bytes                          (AES-256 session key)
     C  =  RSA-OAEP-SHA256(PK_B, K)                  confidentiality
     N  <- 16 random bytes,  T = unix time           freshness / anti-replay
     S  =  RSA-PSS-SHA256(SK_A, "CSE722-KEYX-v1"|FP_A|FP_B|N|T|C)
                                                     authenticity + integrity
     A -> B : KEYX {FP_A, FP_B, N, T, C, S}
  B: check FP_A is the verified peer key, FP_B is mine, verify S with PK_A,
     |now - T| <= 120 s, N not seen before, K = RSA-OAEP-Decrypt(SK_B, C)
     B -> A : KEYCONF {AES-GCM(K, "KEYCONF"|N)}      key confirmation
  A: decrypt KEYCONF, check N  ->  session established

Messages:     ENC {seq, nonce(12 B random), AES-256-GCM(K, text, AAD = "MSG"|FP_sender|seq)}
              receiver rejects any seq <= last seq (replay) and any bad GCM tag (tampering)
```

Wire format: every frame is a 4-byte big-endian length followed by a UTF-8 JSON object.

### Regression checks

Run `python -m unittest discover -s tests -v` from the repository directory after
installing the requirements. These checks cover chat-state enforcement, key
confirmation, fingerprint validation, and concurrent public-key acceptance. The
console walkthrough also launches two clients on local TCP ports, exercises the
tamper demo and encrypted chat in both directions, and checks clean exit and
identity-key persistence after restart.

## 7. Files

| File | Purpose |
|------|---------|
| `chat.py` | networking, protocol state machine, console UI |
| `crypto_utils.py` | RSA key handling, fingerprint, OAEP, PSS, AES-GCM helpers |
| `requirements.txt` | Python dependency (`cryptography`) |
| `keys/` | created on first run. **Contains your private key and must never be committed** (it is in `.gitignore`) |

## 8. References

* Python `cryptography` library – https://cryptography.io/
* Python `socket` and `threading` standard library – https://docs.python.org/3/library/
* NIST SP 800-38D (AES-GCM); RFC 8017 (PKCS #1: RSA-OAEP and RSA-PSS)
* Development assisted by Claude (Anthropic), an LLM coding assistant
