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
    return email