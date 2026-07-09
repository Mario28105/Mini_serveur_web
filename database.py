"""
database.py — Gestion de la base de données SQLite pour l'IDS.

Rôle : centraliser toutes les écritures dans `security_logs.db`, en
respectant EXACTEMENT le schéma déjà attendu par dashboard.py :

    - table `alertes` : colonnes (id, horodatage, ip, type_attaque, description)
    - table `statistiques` : compteurs clé/valeur ('total_requetes', 'total_bloques')

En plus de ce schéma minimal (déjà lu par le dashboard), on garde deux
tables supplémentaires pour un audit complet (exigé par le sujet :
"Toutes les activités sont enregistrées pour analyse et audit") :

    - table `connexions` : le détail de CHAQUE requête HTTP reçue
    - table `blocages`   : le détail de CHAQUE blocage d'IP avec sa durée

Important (SQLite + threading) :
    Chaque fonction ouvre sa propre connexion et la referme aussitôt.
    C'est la manière la plus simple d'éviter les erreurs SQLite liées au
    partage d'une connexion entre plusieurs threads (Flask traite les
    requêtes dans des threads différents, et les alertes sont envoyées
    via Thread()).

Utilisation typique (dans app.py) :

    import database
    database.init_db()                      # une fois au démarrage
    database.log_connexion(ip, methode, chemin, status_code)
    database.log_alerte(ip, type_attaque, description)
    database.log_blocage(ip, motif, duree_secondes)
"""

import sqlite3
from datetime import datetime

DB_NAME = "security_logs.db"


def _get_connexion():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Crée toutes les tables si elles n'existent pas encore (idempotent)."""
    conn = _get_connexion()
    try:
        cursor = conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS alertes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                horodatage DATETIME DEFAULT CURRENT_TIMESTAMP,
                ip TEXT,
                type_attaque TEXT,
                description TEXT
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS statistiques (
                cle TEXT PRIMARY KEY,
                valeur INTEGER
            )
        """)
        cursor.execute("INSERT OR IGNORE INTO statistiques (cle, valeur) VALUES ('total_requetes', 0)")
        cursor.execute("INSERT OR IGNORE INTO statistiques (cle, valeur) VALUES ('total_bloques', 0)")

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS connexions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                horodatage TEXT NOT NULL,
                ip TEXT NOT NULL,
                methode TEXT NOT NULL,
                chemin TEXT NOT NULL,
                status_code INTEGER
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS blocages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                motif TEXT NOT NULL,
                bloque_le TEXT NOT NULL,
                expire_le TEXT NOT NULL
            )
        """)

        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alertes_horodatage ON alertes(horodatage)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_connexions_ip ON connexions(ip)")

        conn.commit()
    finally:
        conn.close()


def _maintenant():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _incrementer_compteur(cle, pas=1):
    conn = _get_connexion()
    try:
        conn.execute(
            "UPDATE statistiques SET valeur = valeur + ? WHERE cle = ?",
            (pas, cle),
        )
        conn.commit()
    finally:
        conn.close()


# Écritures — appelées depuis app.py

def log_connexion(ip, methode, chemin, status_code):
    """
    Enregistre une requête HTTP reçue : à la fois dans la table détaillée
    `connexions` (audit complet) et dans le compteur `total_requetes`
    (lu directement par le dashboard).
    """
    conn = _get_connexion()
    try:
        conn.execute(
            "INSERT INTO connexions (horodatage, ip, methode, chemin, status_code) VALUES (?, ?, ?, ?, ?)",
            (_maintenant(), ip, methode, chemin, status_code),
        )
        conn.commit()
    finally:
        conn.close()

    _incrementer_compteur("total_requetes")


def log_alerte(ip, type_attaque, description):
    """
    Enregistre une alerte de sécurité. Colonnes identiques à celles
    attendues par dashboard.py (ip, type_attaque, description).
    """
    conn = _get_connexion()
    try:
        conn.execute(
            "INSERT INTO alertes (ip, type_attaque, description) VALUES (?, ?, ?)",
            (ip, type_attaque, description),
        )
        conn.commit()
    finally:
        conn.close()


def log_blocage(ip, motif, duree_secondes):
    """
    Enregistre un blocage d'IP (table détaillée `blocages`) et incrémente
    le compteur `total_bloques` lu par le dashboard.
    """
    conn = _get_connexion()
    try:
        maintenant = datetime.now()
        expire_le = maintenant.timestamp() + duree_secondes
        conn.execute(
            "INSERT INTO blocages (ip, motif, bloque_le, expire_le) VALUES (?, ?, ?, ?)",
            (ip, motif, maintenant.strftime("%Y-%m-%d %H:%M:%S"), str(expire_le)),
        )
        conn.commit()
    finally:
        conn.close()

    _incrementer_compteur("total_bloques")


def reinitialiser_compteur_bloques():
    """Utilisé par le bouton 'Effacer l'historique' du dashboard."""
    conn = _get_connexion()
    try:
        conn.execute("UPDATE statistiques SET valeur = 0 WHERE cle = 'total_bloques'")
        conn.commit()
    finally:
        conn.close()


# Lectures — utiles pour des tests ou une future extension du dashboard

def get_alertes_recentes(limite=50):
    conn = _get_connexion()
    try:
        rows = conn.execute(
            "SELECT id, horodatage, ip, type_attaque, description FROM alertes ORDER BY id DESC LIMIT ?",
            (limite,),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def get_stats_globales():
    conn = _get_connexion()
    try:
        total_alertes = conn.execute("SELECT COUNT(*) AS n FROM alertes").fetchone()["n"]
        total_requetes = conn.execute(
            "SELECT valeur AS n FROM statistiques WHERE cle='total_requetes'"
        ).fetchone()["n"]
        total_bloques = conn.execute(
            "SELECT valeur AS n FROM statistiques WHERE cle='total_bloques'"
        ).fetchone()["n"]
        return {
            "total_requetes": total_requetes,
            "total_alertes": total_alertes,
            "total_bloques": total_bloques,
        }
    finally:
        conn.close()


# Test rapide en exécutant directement ce fichier

if __name__ == "__main__":
    init_db()
    log_connexion("127.0.0.1", "GET", "/", 200)
    log_alerte("10.0.0.5", "BRUTE FORCE / DDOS", "6 requêtes en moins de 10s")
    log_blocage("10.0.0.5", "Seuil dépassé", 30)

    print("Stats globales :", get_stats_globales())
    print("Alertes récentes :", get_alertes_recentes())
