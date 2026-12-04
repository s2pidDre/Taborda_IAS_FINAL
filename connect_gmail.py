"""Create gmail.json using a Google Desktop app OAuth client."""
import base64
import hashlib
import json
import re
import secrets
import tempfile
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import Request, urlopen

SCOPE = "https://www.googleapis.com/auth/gmail.send"


def authorize(client, sender):
    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
    challenge = challenge.decode().rstrip("=")
    result = {}

    class Callback(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass  # Keep authorization codes out of terminal logs.

        def do_GET(self):
            parsed = urlsplit(self.path)
            params = parse_qs(parsed.query)
            if (self.headers.get("Host") != f"127.0.0.1:{self.server.server_port}"
                    or parsed.path != "/callback"
                    or params.get("state") != [state]):
                self.send_error(400, "Invalid callback.")
                return
            if "error" in params or not params.get("code"):
                result["error"] = True
            else:
                result["code"] = params["code"][0]
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(b"Return to the Python setup terminal.")

    with HTTPServer(("127.0.0.1", 0), Callback) as server:
        redirect = f"http://127.0.0.1:{server.server_port}/callback"
        params = {
            "client_id": client["client_id"],
            "redirect_uri": redirect,
            "response_type": "code",
            "scope": SCOPE,
            "access_type": "offline",
            "prompt": "consent select_account",
            "login_hint": sender,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        url = "https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(params)
        print("Sign in to Google using your sender Gmail and allow sending email.")
        print("If the browser does not open, visit this link:\n" + url, flush=True)
        webbrowser.open(url)

        server.timeout = 1
        deadline = time.monotonic() + 300
        while not result and time.monotonic() < deadline:
            server.handle_request()
        if not result.get("code"):
            raise ValueError("Authorization was declined or timed out. Run setup again.")

    data = urlencode({
        "client_id": client["client_id"],
        "client_secret": client["client_secret"],
        "redirect_uri": redirect,
        "grant_type": "authorization_code",
        "code": result["code"],
        "code_verifier": verifier,
    }).encode()
    request = Request("https://oauth2.googleapis.com/token", data=data)
    with urlopen(request, timeout=20) as response:
        grant = json.load(response)
    if not grant.get("refresh_token") or SCOPE not in grant.get("scope", "").split():
        raise ValueError("Google did not grant offline sending access. Run setup again and approve email sending.")

    return {
        "sender": sender,
        "client_id": client["client_id"],
        "client_secret": client["client_secret"],
        "refresh_token": grant["refresh_token"],
    }


def main():
    source = Path(input("Paste the path of your downloaded Google Desktop client JSON: ").strip().strip('"'))
    sender = input("Enter your Haven sender Gmail address: ").strip().lower()
    if not re.fullmatch(r"[a-z0-9.]+@gmail\.com", sender):
        raise ValueError("Enter the Gmail address you will authorize.")
    with source.open(encoding="utf-8-sig") as file:
        client = json.load(file).get("installed")
    if not client or not client.get("client_id") or not client.get("client_secret"):
        raise ValueError("Choose the JSON downloaded from a Desktop app OAuth client.")
    settings = authorize(client, sender)

    folder = Path(tempfile.mkdtemp(prefix="basic-auth-gmail-", dir=Path.home()))
    output = folder / "gmail.json"
    with output.open("x", encoding="utf-8") as file:
        json.dump(settings, file, indent=2)
    print("\nGmail connected. Your private file is here:")
    print(output)
    print("\nCopy this PowerShell command to set the file for your project:")
    print("$env:GMAIL_CREDENTIALS_FILE = '" + str(output).replace("'", "''") + "'")
    print("Then run: python server.py")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError):
        print("Setup could not finish. Check that the client file is correct, Gmail API is enabled, "
              "and the sender account can authorize the OAuth app. Then run the script again.")
        raise SystemExit(1)
