# Mini_serveur_web

# Mini Serveur Web avec IDS — Guide de lancement et de test (Windows)

## 1. Préparation (une seule fois)

Ouvrir `cmd`, se placer dans le dossier du projet :

```
cd C:\Users\WINDOWS 10\Documents\Mini_serveur_web
```

Créer et activer l'environnement virtuel :

```
python -m venv venv
venv\Scripts\activate
```

Installer Flask :

```
pip install flask
```
### 2. Installer la bibliothèque
Exécutez la commande suivante dans votre terminal pour installer le module requis :

pip install requests
---

## 3. Lancer le serveur (Terminal 1)

```
cd C:\Users\WINDOWS 10\Documents\Mini_serveur_web
venv\Scripts\activate
python app.py
```

Attendu : une ligne du type `* Running on http://127.0.0.1:5000`.
Ne pas fermer cette fenêtre — elle doit rester ouverte tant que le serveur tourne.

---

## 4. Lancer le tableau de bord (Terminal 2, nouvelle fenêtre)

```
cd C:\Users\WINDOWS 10\Documents\Mini_serveur_web
venv\Scripts\activate
python dashboard.py
```

Attendu : une fenêtre graphique avec 3 cartes (Alertes Totales, IPs Bloquées, Requêtes Analysées), toutes à 0 au départ. Elle se rafraîchit automatiquement toutes les 2 secondes.

---

## 5. Tests dans le navigateur

Ouvrir un navigateur et tester chaque adresse une par une :

| Adresse | Résultat attendu |
|---|---|
| `http://127.0.0.1:5000/` | Affiche "Projet fin d'année." |
| `http://127.0.0.1:5000/api/data` | Affiche "Données accessibles" |
| `http://127.0.0.1:5000/admin` | Erreur 404 (génère un scan suspect si répétée 3 fois) |

Après chaque test, regarder la fenêtre du dashboard : les compteurs et le tableau doivent se mettre à jour.

---

## 6. Test du blocage par répétition (Brute force / DDoS)

Rafraîchir rapidement (F5 en boucle, 6 à 8 fois en quelques secondes) sur :
```
http://127.0.0.1:5000/api/data
```
Attendu : les premières requêtes passent (200), puis ça bascule en 403. Une alerte "BRUTE FORCE / DDOS" doit apparaître dans le dashboard.

---

## 7. Test du scan de vulnérabilités (erreurs 404 répétées)

Visiter 3 pages qui n'existent pas, à la suite :
```
http://127.0.0.1:5000/x1
http://127.0.0.1:5000/x2
http://127.0.0.1:5000/x3
```
Attendu : après la 3e erreur 404, une alerte "SCAN DE VULNÉRABILITÉS / PORTS" apparaît, et l'IP est bloquée.

---

## 8. Vérifier la base de données directement (Terminal 3)

```
cd C:\Users\WINDOWS 10\Documents\Mini_serveur_web
venv\Scripts\activate
python database.py
```

Ceci insère une ligne de test et confirme que `security_logs.db` est accessible en écriture.

---

## 9. Tester depuis un autre PC (même réseau Wi-Fi/local)

**a) Modifier la dernière ligne de `app.py`** pour écouter sur toutes les interfaces réseau :
```python
if __name__ == '__main__':
    app.run(host='0.0.0.0', debug=True, port=5000)
```

**b) Trouver l'adresse IP locale de la machine qui héberge le serveur :**
```
ipconfig
```
Chercher la ligne "Adresse IPv4" (ex: `192.168.1.XX`).

**c) Autoriser le port dans le pare-feu Windows :**
Panneau de configuration → Pare-feu Windows Defender → Paramètres avancés → Règles de trafic entrant → Nouvelle règle → Port → TCP → `5000` → Autoriser la connexion.

**d) Depuis l'autre PC**, ouvrir un navigateur et aller sur :
```
http://192.168.1.XX:5000/
```
(remplacer par l'IP réelle trouvée à l'étape b)

---

## 10. Nettoyer les fichiers de logs entre deux sessions de test

Fermer le serveur (`Ctrl+C` dans le Terminal 1) avant toute suppression, puis :

```
del incidents_securite.log
del security_logs.db
```

Les deux fichiers seront recréés automatiquement (vides) au prochain lancement de `python app.py`.

---

## 11. Arrêter proprement

Dans chaque terminal où un script tourne (`app.py`, `dashboard.py`) :
```
Ctrl+C
```
Puis, pour quitter l'environnement virtuel :
```
deactivate
```
