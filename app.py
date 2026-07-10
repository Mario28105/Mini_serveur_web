from flask import Flask, request, jsonify, abort, after_this_request
from collections import defaultdict
from threading import Thread
import requests
import time
import logging
import database

LIMIT_REQUETES = 5
FENETRE_TEMPS = 10
TEMPS_BLOCAGE = 30
SEUIL_404_SCAN = 3

historique = defaultdict(list)
historique_404 = defaultdict(list)
ip_bloquees = {}

logging.basicConfig(
    filename="incidents_securite.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

app = Flask(__name__)
database.init_db()

def envoyer_alerte_temps_reel(ip, type_attaque, details):
    msg_alerte = f"⚠ ALERTE IDS [ {type_attaque} ] : IP {ip} - {details}"
    print(f"\n[EN DIRECT] {msg_alerte}\n")
    logging.warning(msg_alerte)
    database.log_alerte(ip, type_attaque, details)

def bloquer_ip(ip, type_attaque, details):
    temps_actuel = time.time()
    ip_bloquees[ip] = temps_actuel + TEMPS_BLOCAGE
    database.incrementer_bloques()
    Thread(target=envoyer_alerte_temps_reel, args=(ip, type_attaque, details)).start()

def analyser_traffic(ip):
    maintenant = time.time()
    
    if ip in ip_bloquees:
        if maintenant < ip_bloquees[ip]:
            return False
        else:
            del ip_bloquees[ip]
            
    historique[ip] = [t for t in historique[ip] if maintenant - t < FENETRE_TEMPS]
    historique[ip].append(maintenant)
    
    if len(historique[ip]) > LIMIT_REQUETES:
        bloquer_ip(ip, "FREQUENCE ANORMALE", f"{len(historique[ip])} requêtes en {FENETRE_TEMPS}s")
        return False
    return True

@app.before_request
def surveillance():
    ip = request.remote_addr
    chemin = request.path
    print(f"Requête reçue : {ip} {chemin}")
    
    if not analyser_traffic(ip):
        abort(403)

    @after_this_request
    def post_traitement(response):
        temps_actuel = time.time()
        database.log_connexion(ip, request.method, request.path, response.status_code)
        
        if response.status_code == 404:
            historique_404[ip] = [t for t in historique_404[ip] if temps_actuel - t < FENETRE_TEMPS]
            historique_404[ip].append(temps_actuel)
            if len(historique_404[ip]) >= SEUIL_404_SCAN:
                details = f"Scan suspect détecté ({len(historique_404[ip])} erreurs 404 générées)."
                bloquer_ip(ip, "SCAN DE VULNÉRABILITÉS / PORTS", details)
        return response

@app.route("/")
def accueil():
    return "Serveur IDS actif"

@app.route("/api/data")
def api():
    return jsonify({"message": "Données accessibles"})

def client_test():
    time.sleep(2)
    url = "http://127.0.0.1:5000"
    
    print("\n--- Début des tests du client ---")
    requests.get(url + "/")
    requests.get(url + "/api/data")
    
    for i in range(7):
        r = requests.get(url + "/api/data")
        print(f"Client requête {i} -> Statut: {r.status_code}")
        time.sleep(0.3)

if __name__ == "__main__":
    Thread(target=client_test, daemon=True).start()
    app.run(port=5000, debug=True, use_reloader=False)
