"""
CertChain - Blockchain Certificate Verification System
A tamper-proof certificate issuance and verification tool powered by AI.
"""

import hashlib
import json
import time
import os
import anthropic
from datetime import datetime
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt, Confirm
from rich.text import Text
from rich import box

console = Console()
client = anthropic.Anthropic()

CHAIN_FILE = "data/chain.json"
CERTS_FILE = "data/certificates.json"


# ── Blockchain Core ────────────────────────────────────────────────────────────

class Block:
    def __init__(self, index, data, previous_hash):
        self.index = index
        self.timestamp = datetime.utcnow().isoformat()
        self.data = data
        self.previous_hash = previous_hash
        self.nonce = 0
        self.hash = self._mine()

    def _compute_hash(self):
        content = json.dumps({
            "index": self.index,
            "timestamp": self.timestamp,
            "data": self.data,
            "previous_hash": self.previous_hash,
            "nonce": self.nonce
        }, sort_keys=True)
        return hashlib.sha256(content.encode()).hexdigest()

    def _mine(self, difficulty=3):
        """Proof-of-work: hash must start with `difficulty` zeros."""
        target = "0" * difficulty
        while True:
            h = self._compute_hash()
            if h.startswith(target):
                return h
            self.nonce += 1

    def to_dict(self):
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "data": self.data,
            "previous_hash": self.previous_hash,
            "nonce": self.nonce,
            "hash": self.hash
        }


class CertChain:
    def __init__(self):
        self.chain = []
        self._load_or_create()

    def _load_or_create(self):
        if os.path.exists(CHAIN_FILE):
            with open(CHAIN_FILE) as f:
                raw = json.load(f)
            self.chain = [self._dict_to_block(b) for b in raw]
        else:
            genesis = Block(0, {"type": "GENESIS", "message": "CertChain Genesis Block"}, "0")
            self.chain = [genesis]
            self._save()

    def _dict_to_block(self, d):
        b = Block.__new__(Block)
        b.index = d["index"]
        b.timestamp = d["timestamp"]
        b.data = d["data"]
        b.previous_hash = d["previous_hash"]
        b.nonce = d["nonce"]
        b.hash = d["hash"]
        return b

    def _save(self):
        os.makedirs("data", exist_ok=True)
        with open(CHAIN_FILE, "w") as f:
            json.dump([b.to_dict() for b in self.chain], f, indent=2)

    def add_certificate(self, cert_data):
        prev = self.chain[-1]
        block = Block(len(self.chain), cert_data, prev.hash)
        self.chain.append(block)
        self._save()
        return block

    def is_valid(self):
        for i in range(1, len(self.chain)):
            curr = self.chain[i]
            prev = self.chain[i - 1]
            if curr.previous_hash != prev.hash:
                return False
            # Recompute hash to detect tampering
            content = json.dumps({
                "index": curr.index,
                "timestamp": curr.timestamp,
                "data": curr.data,
                "previous_hash": curr.previous_hash,
                "nonce": curr.nonce
            }, sort_keys=True)
            if hashlib.sha256(content.encode()).hexdigest() != curr.hash:
                return False
        return True

    def find_cert(self, cert_id):
        for block in self.chain[1:]:
            if block.data.get("cert_id") == cert_id:
                return block
        return None


# ── Certificate Store ──────────────────────────────────────────────────────────

def load_certs():
    if os.path.exists(CERTS_FILE):
        with open(CERTS_FILE) as f:
            return json.load(f)
    return {}

def save_certs(certs):
    os.makedirs("data", exist_ok=True)
    with open(CERTS_FILE, "w") as f:
        json.dump(certs, f, indent=2)

def generate_cert_id(name, course, issuer):
    raw = f"{name}{course}{issuer}{time.time()}"
    return "CERT-" + hashlib.sha256(raw.encode()).hexdigest()[:10].upper()


# ── Claude AI Analysis ─────────────────────────────────────────────────────────

def ai_verify_report(cert_data, block, chain_valid):
    prompt = f"""You are a blockchain certificate verification AI for CertChain.

A certificate has been retrieved from the blockchain. Analyze it and produce a short verification report.

Certificate Details:
- ID: {cert_data.get('cert_id')}
- Recipient: {cert_data.get('recipient_name')}
- Course/Degree: {cert_data.get('course')}
- Issuing Organization: {cert_data.get('issuer')}
- Issue Date: {cert_data.get('issue_date')}
- Grade/Score: {cert_data.get('grade')}
- Blockchain Block #: {block.index}
- Block Hash: {block.hash}
- Chain Integrity: {"INTACT" if chain_valid else "COMPROMISED"}

Write a concise 3-4 line professional verification report covering:
1. Authenticity status
2. Chain integrity
3. Any concerns or confirmation of legitimacy
Keep it factual, professional, like a real verification authority would write."""

    with console.status("[bold cyan]Claude AI is analyzing certificate...[/]"):
        response = client.messages.create(
            model="claude-sonnet-4-6",
            max_tokens=300,
            messages=[{"role": "user", "content": prompt}]
        )
    return response.content[0].text


def ai_fraud_check(cert_data):
    prompt = f"""You are a fraud detection AI for CertChain certificate verification system.

Analyze this certificate for any suspicious patterns:
- Recipient: {cert_data.get('recipient_name')}
- Course: {cert_data.get('course')}
- Issuer: {cert_data.get('issuer')}
- Grade: {cert_data.get('grade')}
- Issue Date: {cert_data.get('issue_date')}

Flag any concerns (e.g., unusual grade format, suspicious issuer name, date anomalies).
If everything looks normal, say so clearly. Be brief — 2-3 sentences max."""

    with console.status("[bold yellow]Running AI fraud detection...[/]"):
        response = client.messages.create(
            model="claude-sonnet-4-6",
            max_tokens=150,
            messages=[{"role": "user", "content": prompt}]
        )
    return response.content[0].text


# ── UI Helpers ─────────────────────────────────────────────────────────────────

def print_banner():
    console.print()
    console.print(Panel.fit(
        "[bold cyan]  ██████╗███████╗██████╗ ████████╗ ██████╗██╗  ██╗ █████╗ ██╗███╗   ██╗\n"
        " ██╔════╝██╔════╝██╔══██╗╚══██╔══╝██╔════╝██║  ██║██╔══██╗██║████╗  ██║\n"
        " ██║     █████╗  ██████╔╝   ██║   ██║     ███████║███████║██║██╔██╗ ██║\n"
        " ██║     ██╔══╝  ██╔══██╗   ██║   ██║     ██╔══██║██╔══██║██║██║╚██╗██║\n"
        " ╚██████╗███████╗██║  ██║   ██║   ╚██████╗██║  ██║██║  ██║██║██║ ╚████║\n"
        "  ╚═════╝╚══════╝╚═╝  ╚═╝   ╚═╝    ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝[/]\n"
        "[dim]     Blockchain-Powered Certificate Verification System • AI Enhanced[/]",
        border_style="cyan"
    ))
    console.print()


def show_menu():
    console.print(Panel(
        "[bold white]1.[/] [cyan]Issue New Certificate[/]\n"
        "[bold white]2.[/] [green]Verify Certificate[/]\n"
        "[bold white]3.[/] [yellow]View All Certificates[/]\n"
        "[bold white]4.[/] [magenta]Inspect Blockchain[/]\n"
        "[bold white]5.[/] [red]Exit[/]",
        title="[bold]MAIN MENU[/]",
        border_style="dim white",
        padding=(1, 4)
    ))


def print_block(block):
    t = Table(box=box.SIMPLE_HEAVY, show_header=False, padding=(0, 1))
    t.add_column("Field", style="dim cyan", width=18)
    t.add_column("Value", style="white")
    t.add_row("Block #", str(block.index))
    t.add_row("Timestamp", block.timestamp)
    t.add_row("Prev Hash", block.previous_hash[:20] + "...")
    t.add_row("Hash", f"[bold green]{block.hash[:20]}...[/]")
    t.add_row("Nonce", str(block.nonce))
    console.print(t)


# ── Actions ────────────────────────────────────────────────────────────────────

def issue_certificate(chain, certs):
    console.print(Panel("[bold cyan]ISSUE NEW CERTIFICATE[/]", border_style="cyan"))

    name    = Prompt.ask("[cyan]Recipient Name[/]")
    course  = Prompt.ask("[cyan]Course / Degree[/]")
    issuer  = Prompt.ask("[cyan]Issuing Organization[/]")
    grade   = Prompt.ask("[cyan]Grade / Score[/]", default="A")
    date    = Prompt.ask("[cyan]Issue Date[/]", default=datetime.today().strftime("%Y-%m-%d"))

    cert_id = generate_cert_id(name, course, issuer)

    cert_data = {
        "type": "CERTIFICATE",
        "cert_id": cert_id,
        "recipient_name": name,
        "course": course,
        "issuer": issuer,
        "grade": grade,
        "issue_date": date,
        "issued_at": datetime.utcnow().isoformat()
    }

    console.print()
    with console.status("[bold cyan]Mining block on chain...[/]"):
        block = chain.add_certificate(cert_data)

    certs[cert_id] = cert_data
    save_certs(certs)

    console.print(Panel(
        f"[bold green]✔ Certificate Issued Successfully![/]\n\n"
        f"[white]Certificate ID :[/] [bold yellow]{cert_id}[/]\n"
        f"[white]Block Number   :[/] [bold cyan]#{block.index}[/]\n"
        f"[white]Block Hash     :[/] [dim]{block.hash}[/]\n\n"
        f"[dim]Save your Certificate ID to verify later.[/]",
        border_style="green"
    ))


def verify_certificate(chain, certs):
    console.print(Panel("[bold green]VERIFY CERTIFICATE[/]", border_style="green"))
    cert_id = Prompt.ask("[green]Enter Certificate ID[/]").strip().upper()

    block = chain.find_cert(cert_id)
    if not block:
        console.print("[bold red]✘ Certificate NOT found on blockchain.[/]")
        return

    cert_data = block.data
    chain_valid = chain.is_valid()

    # Status badge
    status_color = "green" if chain_valid else "red"
    status_text  = "VERIFIED ✔" if chain_valid else "CHAIN COMPROMISED ✘"

    console.print()
    console.print(Panel(
        f"[bold {status_color}]{status_text}[/]",
        border_style=status_color,
        padding=(0, 4)
    ))

    # Certificate details table
    t = Table(title="Certificate Details", box=box.ROUNDED, border_style="cyan")
    t.add_column("Field", style="dim cyan", min_width=20)
    t.add_column("Value", style="bold white")
    t.add_row("Certificate ID",    cert_data.get("cert_id", "—"))
    t.add_row("Recipient",         cert_data.get("recipient_name", "—"))
    t.add_row("Course / Degree",   cert_data.get("course", "—"))
    t.add_row("Issued By",         cert_data.get("issuer", "—"))
    t.add_row("Grade",             cert_data.get("grade", "—"))
    t.add_row("Issue Date",        cert_data.get("issue_date", "—"))
    t.add_row("Block #",           str(block.index))
    t.add_row("Block Hash",        f"[dim]{block.hash}[/]")
    console.print(t)

    # AI report
    console.print()
    ai_report = ai_verify_report(cert_data, block, chain_valid)
    console.print(Panel(
        f"[italic]{ai_report}[/]",
        title="[bold magenta]AI Verification Report[/]",
        border_style="magenta"
    ))

    # Fraud check
    fraud_result = ai_fraud_check(cert_data)
    fraud_color = "red" if any(w in fraud_result.lower() for w in ["suspicious", "concern", "unusual", "flag"]) else "green"
    console.print(Panel(
        f"[{fraud_color}]{fraud_result}[/]",
        title="[bold yellow]Fraud Detection[/]",
        border_style="yellow"
    ))

    # Block info
    console.print(Panel(
        "",
        title="[bold dim]Block Info[/]",
        border_style="dim"
    ))
    print_block(block)


def view_all_certs(certs):
    if not certs:
        console.print("[yellow]No certificates issued yet.[/]")
        return

    t = Table(title=f"All Issued Certificates ({len(certs)})", box=box.ROUNDED, border_style="cyan")
    t.add_column("#",          style="dim", width=4)
    t.add_column("Cert ID",    style="yellow", min_width=16)
    t.add_column("Recipient",  style="white")
    t.add_column("Course",     style="cyan")
    t.add_column("Issuer",     style="magenta")
    t.add_column("Grade",      style="green", justify="center")
    t.add_column("Date",       style="dim")

    for i, (cid, c) in enumerate(certs.items(), 1):
        t.add_row(
            str(i),
            cid,
            c.get("recipient_name", "—"),
            c.get("course", "—"),
            c.get("issuer", "—"),
            c.get("grade", "—"),
            c.get("issue_date", "—"),
        )
    console.print(t)


def inspect_blockchain(chain):
    console.print(Panel("[bold magenta]BLOCKCHAIN INSPECTOR[/]", border_style="magenta"))
    valid = chain.is_valid()

    integrity_text = "[bold green]✔ Chain Intact[/]" if valid else "[bold red]✘ Chain Compromised![/]"
    console.print(f"  Blocks  : [bold]{len(chain.chain)}[/]  (including genesis)")
    console.print(f"  Status  : {integrity_text}")
    console.print()

    for block in chain.chain:
        label = "[dim]GENESIS[/]" if block.index == 0 else f"[cyan]CERT: {block.data.get('cert_id', '—')}[/]"
        console.print(f"  [bold]Block #{block.index}[/]  {label}")
        console.print(f"    Hash      : [green]{block.hash[:40]}...[/]")
        console.print(f"    Prev Hash : [dim]{block.previous_hash[:40]}{'...' if len(block.previous_hash) > 40 else ''}[/]")
        console.print(f"    Timestamp : [dim]{block.timestamp}[/]")
        console.print()


# ── Main Loop ──────────────────────────────────────────────────────────────────

def main():
    os.makedirs("data", exist_ok=True)
    os.makedirs("reports", exist_ok=True)

    chain = CertChain()
    certs = load_certs()

    print_banner()
    console.print(f"  [dim]Chain loaded:[/] [bold]{len(chain.chain)}[/] blocks  |  "
                  f"[dim]Certificates:[/] [bold]{len(certs)}[/] issued\n")

    while True:
        show_menu()
        choice = Prompt.ask("[bold white]Choose[/]", choices=["1","2","3","4","5"])

        if choice == "1":
            issue_certificate(chain, certs)
        elif choice == "2":
            verify_certificate(chain, certs)
        elif choice == "3":
            view_all_certs(certs)
        elif choice == "4":
            inspect_blockchain(chain)
        elif choice == "5":
            console.print("\n[bold cyan]Goodbye from CertChain![/]\n")
            break

        console.print()


if __name__ == "__main__":
    main()
