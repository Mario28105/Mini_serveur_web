# =========================
# IMPORTATIONS
# =========================

from flask import Flask, request, jsonify, abort
from collections import defaultdict
from threading import Thread
import requests
import time
import logging


# =========================
# CONFIGURATION IDS
# =========================

LIMIT_REQUETES = 5
FENETRE_TEMPS = 10
TEMPS_BLOCAGE = 30


historique = defaultdict(list)
ip_bloquees = {}


logging.basicConfig(
    filename="incidents_securite.log",
    level=logging.INFO
)


# =========================
# DETECTEUR IDS
# =========================

def alerte(ip, type_alerte, details):

    message = f"""
⚠️ ALERTE IDS
IP : {ip}
Type : {type_alerte}
Détails : {details}
"""

    print(message)
    logging.warning(message)



def analyser_traffic(ip):

    maintenant = time.time()


    if ip in ip_bloquees:

        if maintenant < ip_bloquees[ip]:
            return False

        else:
            del ip_bloquees[ip]


    historique[ip] = [
        t for t in historique[ip]
        if maintenant - t < FENETRE_TEMPS
    ]


    historique[ip].append(maintenant)



    if len(historique[ip]) > LIMIT_REQUETES:

        ip_bloquees[ip] = maintenant + TEMPS_BLOCAGE


        Thread(
            target=alerte,
            args=(
                ip,
                "FREQUENCE ANORMALE",
                f"{len(historique[ip])} requêtes en {FENETRE_TEMPS}s"
            )
        ).start()


        return False


    return True



# =========================
# SERVEUR FLASK
# =========================

app = Flask(__name__)


@app.before_request
def surveillance():

    ip = request.remote_addr

    chemin = request.path


    print(
        "Requête reçue :",
        ip,
        chemin
    )


    if not analyser_traffic(ip):
        abort(403)



@app.route("/")
def accueil():

    return "Serveur IDS actif"



@app.route("/api/data")
def api():

    return jsonify(
        {
            "message":"Données accessibles"
        }
    )



# =========================
# CLIENT DE TEST
# =========================

def client_test():

    time.sleep(2)

    url="http://127.0.0.1:5000"


    # Navigation normale

    requests.get(url+"/")

    requests.get(url+"/api/data")


    # Simulation trafic anormal

    for i in range(10):

        r=requests.get(url+"/api/data")

        print(
            "Client requête",
            i,
            r.status_code
        )

        time.sleep(0.5)



# =========================
# EXECUTION
# =========================

if __name__=="__main__":


    Thread(
        target=client_test
    ).start()


    app.run(
        port=5000,
        debug=False
    )