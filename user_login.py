from getpass import getpass
from utils import verify_password
from user_registration import load_users
from contacts_manager import add_contact, list_contacts
from network import send_tls_file, start_tls_receiver


def user_login():
    users = load_users()
    verify_loop = True
    email = None
    
    # Login loop
    while verify_loop:
        email = input("Enter Email Address: ")
        password = getpass("Enter Password: ")
        if email not in users or not verify_password(password, users[email]['password_hash']):
            print("Email and Password Combination Invalid.\n")
        else:
            print("Welcome to SecureDrop.\nType \"help\" for Commands.")
            verify_loop = False

    
    # Command loop
    while True:
        command = input("secure_drop> ").strip().lower()
        if command == "help":
            print("  \"add\"  -> Add a new contact")
            print("  \"list\" -> List all contacts")
            print("  \"send\" -> Transfer file to a contact (TLS)")
            print("  \"recv\" -> Start TLS receiver to accept files")
            print("  \"exit\" -> Exit SecureDrop")
        elif command == "add":
            contact_email = input("Enter contact email: ").strip().lower()
            add_contact(email, contact_email)
            print(f"Contact {contact_email} added for {email}.")
        elif command == "list":
            contacts = list_contacts(email)
            if contacts:
                print("Your contacts:")
                for c in contacts:
                    print("  -", c)
            else:
                print("No contacts found.")
        elif command == "send":
            contacts = list_contacts(email)
            if not contacts:
                print("No contacts found.")
                continue
            print("Your contacts:")
            for idx, c in enumerate(contacts):
                print(f"  {idx}: {c}")
            try:
                sel = int(input("Select contact index: ").strip())
                recipient = contacts[sel]
            except Exception:
                print("Invalid selection.")
                continue
            filepath = input("Path to file: ").strip()
            host = input("Receiver host [127.0.0.1]: ").strip() or "127.0.0.1"
            port = int(input("Receiver port [5555]: ").strip() or "5555")
            send_tls_file(sender_email=email, recipient_email=recipient,
                          server_host=host, server_port=port, filepath=filepath)
        elif command == "recv":
            host = input("Bind host [0.0.0.0]: ").strip() or "0.0.0.0"
            port = int(input("Bind port [5555]: ").strip() or "5555")
            save_dir = input("Save dir [inbox]: ").strip() or "inbox"
            start_tls_receiver(user_email=email, bind_host=host,
                               bind_port=port, save_dir=save_dir)
        elif command == "exit":
            exit(0)
        else:
            print("Unknown command. Type \"help\" for available commands.")
            