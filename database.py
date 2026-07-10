"""
database.py — Fonctions utilisées par app.py pour écrire dans la base
SQLite partagée avec dashboard.py (security_logs.db).

Le schéma (tables alertes/statistiques) est identique à celui que
dashboard.py crée déjà de son côté dans verifier_base_de_donnees() —
les deux fichiers peuvent tourner sans se marcher dessus, SQLite gère
très bien plusieurs "CREATE TABLE IF NOT EXISTS" identiques.

Utilisation dans app.py :

    import database
    database.init_db()

    database.log_connexion(ip, methode, chemin, status_code)
    database.log_alerte(ip, type_attaque, description)
    database.incrementer_bloques()
"""

import sqlite3
from datetime import datetime

DB_NAME = "security_logs.db"


def init_db():
    """Crée les tables si elles n'existent pas encore (idempotent)."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS alertes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            horodatage DATETIME DEFAULT CURRENT_TIMESTAMP,
            ip TEXT,
            type_attaque TEXT,
            description TEXT
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS statistiques (
            cle TEXT PRIMARY KEY,
            valeur INTEGER
        )
    ''')
    cursor.execute("INSERT OR IGNORE INTO statistiques (cle, valeur) VALUES ('total_requetes', 0)")
    cursor.execute("INSERT OR IGNORE INTO statistiques (cle, valeur) VALUES ('total_bloques', 0)")

    # Table d'audit complet de toutes les connexions (requis par le sujet :
    # "Toutes les activités sont enregistrées pour analyse et audit")
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS connexions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            horodatage TEXT NOT NULL,
            ip TEXT NOT NULL,
            methode TEXT NOT NULL,
            chemin TEXT NOT NULL,
            status_code INTEGER
        )
    ''')

    conn.commit()
    conn.close()


def log_connexion(ip, methode, chemin, status_code):
    """Enregistre une requête HTTP reçue et incrémente le compteur total_requetes."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    horodatage = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute(
        "INSERT INTO connexions (horodatage, ip, methode, chemin, status_code) VALUES (?, ?, ?, ?, ?)",
        (horodatage, ip, methode, chemin, status_code),
    )
    cursor.execute("UPDATE statistiques SET valeur = valeur + 1 WHERE cle = 'total_requetes'")
    conn.commit()
    conn.close()


def log_alerte(ip, type_attaque, description):
    """Enregistre une alerte de sécurité (lue directement par dashboard.py)."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO alertes (ip, type_attaque, description) VALUES (?, ?, ?)",
        (ip, type_attaque, description),
    )
    conn.commit()
    conn.close()


def incrementer_bloques():
    """Incrémente le compteur total_bloques (lu directement par dashboard.py)."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("UPDATE statistiques SET valeur = valeur + 1 WHERE cle = 'total_bloques'")
    conn.commit()
    conn.close()


if __name__ == "__main__":
    # Petit test manuel : lance "python database.py" pour vérifier que tout s'écrit bien
    init_db()
    log_connexion("127.0.0.1", "GET", "/", 200)
    log_alerte("10.0.0.5", "BRUTE FORCE / DDOS", "Test manuel")
    incrementer_bloques()
    print("Test terminé, vérifie security_logs.db avec un outil SQLite si besoin.")
