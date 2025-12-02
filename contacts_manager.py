# contacts_manager.py
import json
import os
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography import x509

CONTACTS_FILE = "contacts.json"

def _load_private_key(email):
    """Load the private key for a given user."""
    with open(f"certs/{email}.key", "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)

def _load_public_key(email):
    """Load the public key from the user's certificate."""
    with open(f"certs/{email}.crt", "rb") as f:
        cert_data = f.read()
    cert = x509.load_pem_x509_certificate(cert_data)
    return cert.public_key()

def save_contacts(contacts, email):
    """Save contacts"""
    data = json.dumps(contacts, indent=4).encode()

    priv = _load_private_key(email)
    signature = priv.sign(
        data,
        padding.PKCS1v15(),
        hashes.SHA256()
    )

    with open(CONTACTS_FILE, "wb") as f:
        f.write(data + b"\nSIGNATURE:" + signature)

def load_contacts(email):
    """Load contacts"""
    if not os.path.exists(CONTACTS_FILE):
        return {}

    with open(CONTACTS_FILE, "rb") as f:
        content = f.read()

    try:
        data, signature = content.split(b"\nSIGNATURE:")
    except ValueError:
        raise ValueError("Contacts file format invalid or missing signature.")

    pub = _load_public_key(email)
    pub.verify(
        signature,
        data,
        padding.PKCS1v15(),
        hashes.SHA256()
    )

    return json.loads(data.decode())

def add_contact(user_email, contact_email):
    """Add a contact for a given user, then re sign the file."""
    contacts = load_contacts(user_email)
    if user_email not in contacts:
        contacts[user_email] = []
    if contact_email not in contacts[user_email]:
        contacts[user_email].append(contact_email)
    save_contacts(contacts, user_email)

def list_contacts(user_email):
    """List contacts for a user."""
    contacts = load_contacts(user_email)
    return contacts.get(user_email, [])

def init_milestone_contacts(email):
    """Prepopulate contacts for milestone 3 and sign them with user's cert."""
    contacts = {
        "UA@example.com": ["UB@example.com", "UD@example.com", "UE@example.com"],
        "UB@example.com": ["UA@example.com", "UB@example.com", "UC@example.com"],
        "UC@example.com": ["UB@example.com"]
    }
    save_contacts(contacts, email)
    print("Milestone 3 contacts initialized securely with certificate signing.")

    """
    Run once to initialize milestone contacts:
    python -c "from contacts_manager import init_milestone_contacts; init_milestone_contacts('UA@example.com')"
    To list UA's contacts:
    python -c "from contacts_manager import list_contacts; print(list_contacts('UA@example.com'))"
    """


