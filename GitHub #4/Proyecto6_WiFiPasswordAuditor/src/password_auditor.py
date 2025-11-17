import math
import re

# Lista básica de contraseñas débiles comunes
COMMON_PASSWORDS = [
    "password", "123456", "qwerty", "admin", "letmein",
    "12345678", "iloveyou", "000000", "password1"
]

def calculate_entropy(password):
    """Calcula la entropía aproximada de una contraseña."""
    charset = 0

    if re.search(r"[a-z]", password):
        charset += 26
    if re.search(r"[A-Z]", password):
        charset += 26
    if re.search(r"[0-9]", password):
        charset += 10
    if re.search(r"[!@#$%^&*()_\-+=\[\]{};:,.<>?/]", password):
        charset += 32

    if charset == 0:
        return 0

    return round(len(password) * math.log2(charset), 2)


def check_common_patterns(password):
    """Detecta si la contraseña usa patrones débiles."""
    patterns = [
        r"(123456|1234|1111|0000)",
        r"(qwerty|asdf|zxcv)",
        r"(aaaa|bbbb|cccc)",
        r"(password)"
    ]

    for pattern in patterns:
        if re.search(pattern, password.lower()):
            return True
    return False


def score_password(password):
    """Evalúa la fortaleza de la contraseña y devuelve un puntaje."""
    score = 0
    issues = []

    # Longitud
    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1
    else:
        issues.append("La contraseña es demasiado corta.")

    # Complejidad
    if re.search(r"[A-Z]", password): score += 1
    else: issues.append("Faltan mayúsculas.")

    if re.search(r"[a-z]", password): score += 1
    else: issues.append("Faltan minúsculas.")

    if re.search(r"[0-9]", password): score += 1
    else: issues.append("Faltan números.")

    if re.search(r"[!@#$%^&*()_\-+=\[\]{};:,.<>?/]", password):
        score += 1
    else:
        issues.append("Faltan símbolos especiales.")

    # Diccionario y patrones
    if password.lower() in COMMON_PASSWORDS:
        issues.append("La contraseña está en la lista de contraseñas comunes.")
    if check_common_patterns(password):
        issues.append("La contraseña contiene patrones predecibles.")

    # Entropía
    entropy = calculate_entropy(password)
    if entropy >= 60:
        score += 2
    elif entropy >= 45:
        score += 1
    else:
        issues.append("La entropía es baja (fácil de adivinar).")

    return score, entropy, issues


def main():
    print("=" * 55)
    print("     🔐 WiFi Password Strength Auditor v1.0")
    print("=" * 55)

    password = input("Ingresa la contraseña WiFi a evaluar: ").strip()

    print("\nAnalizando...\n")

    score, entropy, issues = score_password(password)

    print("===== RESULTADOS =====")
    print(f"🔢 Entropía: {entropy} bits")
    print(f"⭐ Puntaje total: {score} / 10\n")

    if score >= 8:
        print("✔ Nivel de seguridad: ALTO 🔵")
    elif score >= 5:
        print("✔ Nivel de seguridad: MEDIO 🟡")
    else:
        print("✔ Nivel de seguridad: BAJO 🔴")

    print("\n--- Detalles ---")
    if issues:
        for issue in issues:
            print(f"⚠ {issue}")
    else:
        print("🎉 ¡La contraseña no presenta problemas conocidos!")

    print("\nEvaluación completada.")


if __name__ == "__main__":
    main()
