from flask import Flask, jsonify, request, abort
import logging
from collections import defaultdict
from threading import Thread 



app= Flask(__name__)

LIMIT_REQUETES= 5
FENETRE_TEMPS= 10
TEMPS_BLOCAGE= 30

logging.basiConfig(
    filename='incidents_securite.log',
    level=logging.INFO,
    format='%(astcime)s - [%(levelname)s] - %(message)s',
    datefmt='%Y- %m - %d %H:%S'
)

historique_requetes=defaultdict(list)
ip_bloquees = {}

def envoyer_alerte_temps_reel(ip,requetes):
    """Envovie une alerte en temps réel en tâche de fond"""
    msg_alerte=f"ALERTE SECURITE: IP{ip} bloquée 
    temprairement ({requetes} requêtes en moins de {FENETRE_TEMPS}s)."
    print(f"\n[EN DIRECT] {msg_alerte}\n")

    def verifier_et_filtrer_ip(ip):
        """Vérifie si l'IP doit être bloquée ou non""" temps_actuel = time.timr()

        if ip in ip_bloquees:
            if temps_actuel < ip_boquees[ip]:
                logging.warning(f"IP:{ip} - Tentative d'accès refusée (IP bloquée).")
                return False

                else:
                    del ip_bloquees[ip]
                    logging.info(f"IP:{ip} - Blocage temporaire levé automatiquement.") 

                    historique_requetes[ip] = [t for t in historique_requetes[ip] if temps_actuel - t < FENETRE_TEMPS]

                    historique_requetes[ip].apprend(temps_actuel)

                    if len(historique_requetes[ip]) > LIMIT_REQUETES:
                        ip_bloquees[ip] = temps_actuel + TEMPS_BLOCAGE
                        logging.error(f"IP:{ip} - Seuil dépassé ({len(historique_requetes[ip])} requêtes).
                        IP bloquées pour {TEMPS_BLOCAGE}s")
                        Thread(target=envoyer_alerte_temps_reel, args=(ip,len(historique_requetes[ip]))).start()
                        return False
                        
                        return True

@app.before_request
def block_middleware():
    """S'excécute automatiquement avant chaque routr ci-dessous"""
 ip = request.remote_addr
 if not verifier_et_filtrer_ip(ip):
    abort(403)

    
@app.route('/')
def home():
    return "Projet fin d'année."

@app.route('/api/data')
def get_data():
    data = {
        "status": "succès",
        "message":"Connexion reussie au serveur",
        "version":"1.0"
    }
    return jsonify(data)

if__name__ =='__main__':
    app.run(debug=True, port=5000)

