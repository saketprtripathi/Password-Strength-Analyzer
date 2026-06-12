import re
import secrets
import string
import hashlib

# Load common passwords
try:
    with open("common_passwords.txt", "r") as file:
        common_passwords = file.read().splitlines()
except FileNotFoundError:
    common_passwords = []


# Hash Password
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


# Check Password Reuse
def check_password_reuse(password):
    hashed = hash_password(password)

    try:
        with open("used_passwords.txt", "r") as file:
            old_hashes = file.read().splitlines()

        return hashed in old_hashes

    except FileNotFoundError:
        return False


# Save Password Hash
def save_password(password):
    hashed = hash_password(password)

    with open("used_passwords.txt", "a") as file:
        file.write(hashed + "\n")


# Analyze Password
def analyze_password(password):
    score = 0
    suggestions = []

    if len(password) >= 8:
        score += 20
    else:
        suggestions.append("Use at least 8 characters")

    if len(password) >= 12:
        score += 10

    if re.search(r"[A-Z]", password):
        score += 15
    else:
        suggestions.append("Add uppercase letters")

    if re.search(r"[a-z]", password):
        score += 15
    else:
        suggestions.append("Add lowercase letters")

    if re.search(r"\d", password):
        score += 15
    else:
        suggestions.append("Add numbers")

    if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        score += 15
    else:
        suggestions.append("Add special characters")

    if password.lower() not in common_passwords:
        score += 10
    else:
        suggestions.append("Avoid common passwords")

    if score < 40:
        strength = "Weak"
    elif score < 70:
        strength = "Medium"
    elif score < 90:
        strength = "Strong"
    else:
        strength = "Very Strong"

    return score, strength, suggestions


# Generate Strong Password
def generate_password(length=14):
    chars = (
        string.ascii_letters
        + string.digits
        + "!@#$%^&*"
    )

    return ''.join(
        secrets.choice(chars)
        for _ in range(length)
    )


# Main Program
password = input("Enter Password: ")

# Reuse Check
if check_password_reuse(password):
    print("\nPassword already used before!")
else:
    save_password(password)

    score, strength, suggestions = analyze_password(password)

    print("\nPassword Analysis")
    print("-------------------")
    print("Score:", score, "/100")
    print("Strength:", strength)

    if suggestions:
        print("\nSuggestions:")
        for item in suggestions:
            print("-", item)

    print("\nSuggested Strong Password:")
    print(generate_password())