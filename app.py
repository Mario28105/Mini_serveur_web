from flask import Flask, jsonify, request, abort
import logging
from collections import defaultdict
from threading import Thread 
import time

import database

app = Flask(__name__)
database.init_db()

# --- CONFIGURATION DU SEUIL DE SÉCURITÉ ---
LIMIT_REQUETES = 5
FENETRE_TEMPS = 10
TEMPS_BLOCAGE = 30

# Seuils pour les nouvelles détections
SEUIL_404_SCAN = 3          # Max d'erreurs 404 avant blocage (Scan de ports/URL)
SEUIL_400_MALFORME = 3      # Max de requêtes mal formées
RESSOURCES_SENSIBLES = ["/.env", "/wp-admin", "/admin", "/config.php", "/etc/passwd"]

# --- CONFIGURATION DU LOGGING ---
logging.basicConfig(
    filename='incidents_securite.log',
    level=logging.INFO,
    format='%(asctime)s - [%(levelname)s] - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)

# --- STRUCTURES DE DONNÉES ---
historique_requetes = defaultdict(list)
historique_404 = defaultdict(list)
historique_400 = defaultdict(list)
ip_bloquees = {}

# --- FONCTIONS DE SÉCURITÉ ---

def envoyer_alerte_temps_reel(ip, type_attaque, details):
    """Envoie une alerte en temps réel en tâche de fond (Thread)"""
    msg_alerte = f"ALERTE SÉCURITÉ [{type_attaque}]: IP {ip} - {details}"
    print(f"\n[EN DIRECT] {msg_alerte}\n")
    logging.error(msg_alerte)
    database.log_alerte(ip, type_attaque, details)


def bloquer_ip(ip, type_attaque, details):
    """Bloque une IP et déclenche l'alerte"""
    temps_actuel = time.time()
    ip_bloquees[ip] = temps_actuel + TEMPS_BLOCAGE
    database.incrementer_bloques()
    Thread(target=envoyer_alerte_temps_reel, args=(ip, type_attaque, details)).start()


def verifier_et_filtrer_ip(ip):
    """Vérifie si l'IP est bloquée ou si elle dépasse les limites de trafic"""
    temps_actuel = time.time()

    # 1. Vérification si déjà bloquée
    if ip in ip_bloquees:
        if temps_actuel < ip_bloquees[ip]:
            logging.warning(f"IP: {ip} - Tentative d'accès refusée (IP bloquée).")
            return False
        else:
            del ip_bloquees[ip]
            logging.info(f"IP: {ip} - Blocage temporaire levé automatiquement.") 

    # 2. Analyse du trafic (Brute force / Requêtes répétées / DDoS)
    # Nettoyage de l'historique ancien
    historique_requetes[ip] = [t for t in historique_requetes[ip] if temps_actuel - t < FENETRE_TEMPS]
    historique_requetes[ip].append(temps_actuel)

    if len(historique_requetes[ip]) > LIMIT_REQUETES:
        details = f"{len(historique_requetes[ip])} requêtes en moins de {FENETRE_TEMPS}s (Seuil dépassé)."
        bloquer_ip(ip, "BRUTE FORCE / DDOS", details)
        return False

    return True

# --- MIDDLEWARES FLASK ---

@app.before_request
def block_middleware():
    """S'exécute automatiquement avant chaque route"""
    ip = request.remote_addr
    path = request.path

    # 1. Détection d'accès à des ressources interdites / sensibles
    if any(ressource in path for ressource in RESSOURCES_SENSIBLES):
        details = f"Tentative d'accès à la ressource interdite: {path}"
        bloquer_ip(ip, "ACCÈS INTERDIT", details)
        abort(403)

    # 2. Vérification du Rate Limiting classique
    if not verifier_et_filtrer_ip(ip):
        abort(403)


@app.after_request
def detecter_anomalies_reponses(response):
    """Analyse les réponses HTTP pour détecter les scans (404) ou requêtes mal formées (400)"""
    ip = request.remote_addr
    temps_actuel = time.time()

    # Journalisation de la connexion (audit complet, lu par le dashboard)
    database.log_connexion(ip, request.method, request.path, response.status_code)

    # Détection Scan de ports / URL (Erreurs 404 répétées)
    if response.status_code == 404:
        historique_404[ip] = [t for t in historique_404[ip] if temps_actuel - t < FENETRE_TEMPS]
        historique_404[ip].append(temps_actuel)
        
        if len(historique_404[ip]) >= SEUIL_404_SCAN:
            details = f"Scan suspect détecté ({len(historique_404[ip])} erreurs 404 générées)."
            bloquer_ip(ip, "SCAN DE VULNÉRABILITÉS / PORTS", details)

    # Détection Requêtes mal formées (Erreurs 400 répétées)
    elif response.status_code == 400:
        historique_400[ip] = [t for t in historique_400[ip] if temps_actuel - t < FENETRE_TEMPS]
        historique_400[ip].append(temps_actuel)
        
        if len(historique_400[ip]) >= SEUIL_400_MALFORME:
            details = f"Répétition de requêtes mal formées (Erreur 400)."
            bloquer_ip(ip, "REQUÊTES MAL FORMÉES", details)

    return response

# --- ROUTES DE L'APPLICATION ---

@app.route('/')
def home():
    return "Projet fin d'année."

@app.route('/api/data')
def get_data():
    data = {
        "status": "succès",
        "message": "Connexion réussie au serveur",
        "version": "1.0"
    }
    return jsonify(data)

if __name__ == '__main__':
    app.run(debug=True, port=5000)
    
