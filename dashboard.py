import tkinter as tk
from tkinter import ttk, messagebox
import sqlite3
import threading
import time

DB_NAME = "security_logs.db"

class SecurityDashboard:
    def __init__(self, root):
        self.root = root
        self.root.title("Tableau de bord de sécurité - IDS local")
        self.root.geometry("900x600")
        self.root.configure(bg="#2c3e50")

        self.total_alert_var = tk.StringVar(value="0")
        self.blocked_ips_var = tk.StringVar(value="0")
        self.total_requests_var = tk.StringVar(value="0")

        self.style = ttk.Style()
        self.style.theme_use("clam")
        self.style.configure("Treeview", background="white", fieldbackground="white", foreground="black", font=("Helvetica", 10))
        self.style.configure("Treeview.Heading", background="#34495e", foreground="white", font=("Helvetica", 10, "bold"))
        self.style.map("Treeview", background=[('selected', '#2980b9')])

        stats_frame = tk.Frame(self.root, bg="#2c3e50")
        stats_frame.pack(pady=20, fill=tk.X, padx=20)

        card_opts = {"font": ("Helvetica", 12, "bold"), "bg": "#34495e", "fg": "#ecf0f1", "bd": 2, "relief": "groove", "width": 22, "height": 3}

        # --- Carte : Alertes totales (manquait dans la version originale) ---
        lbl_alerts = tk.Label(stats_frame, text="Alertes Totales\n", **card_opts)
        lbl_alerts.grid(row=0, column=0, padx=10)
        lbl_alerts_val = tk.Label(stats_frame, textvariable=self.total_alert_var, font=("Helvetica", 14, "bold"), bg="#34495e", fg="#e74c3c")
        lbl_alerts_val.place(x=80, y=35)

        lbl_blocked = tk.Label(stats_frame, text="IPs Bloquées\n", **card_opts)
        lbl_blocked.grid(row=0, column=1, padx=10)
        lbl_blocked_val = tk.Label(stats_frame, textvariable=self.blocked_ips_var, font=("Helvetica", 14, "bold"), bg="#34495e", fg="#f1c40f")
        lbl_blocked_val.place(x=315, y=35)

        lbl_requests = tk.Label(stats_frame, text="Requêtes Analysées\n", **card_opts)
        lbl_requests.grid(row=0, column=2, padx=10)
        lbl_requests_val = tk.Label(stats_frame, textvariable=self.total_requests_var, font=("Helvetica", 14, "bold"), bg="#34495e", fg="#2ecc71")
        lbl_requests_val.place(x=550, y=35)

        # --- TABLEAU DES ALERTES (TREEVIEW) ---
        table_frame = tk.Frame(self.root, bg="#2c3e50")
        table_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=10)

        columns = ("id", "horodatage", "ip", "type", "description")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings")

        self.tree.heading("id", text="ID")
        self.tree.heading("horodatage", text="Horodatage")
        self.tree.heading("ip", text="Adresse IP")
        self.tree.heading("type", text="Type d'Attaque")
        self.tree.heading("description", text="Description")

        self.tree.column("id", width=50, anchor=tk.CENTER)
        self.tree.column("horodatage", width=150, anchor=tk.CENTER)
        self.tree.column("ip", width=120, anchor=tk.CENTER)
        self.tree.column("type", width=150, anchor=tk.W)
        self.tree.column("description", width=380, anchor=tk.W)

        scrollbar = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)

        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # --- BOUTONS D'ACTION ---
        btn_frame = tk.Frame(self.root, bg="#2c3e50")
        btn_frame.pack(fill=tk.X, padx=20, pady=15)

        btn_clear = tk.Button(btn_frame, text="Effacer l'historique", command=self.effacer_historique, bg="#e74c3c", fg="white", font=("Helvetica", 10, "bold"), relief="flat", padx=10, pady=5)
        btn_clear.pack(side=tk.RIGHT)

        # Initialisation de la base et lancement de la boucle de rafraîchissement
        self.verifier_base_de_donnees()
        self.rafraichir_donnees()

    def verifier_base_de_donnees(self):
        """Crée la table des alertes si elle n'existe pas encore."""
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
        # Table optionnelle pour traquer le total des requêtes
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS statistiques (
                cle TEXT PRIMARY KEY,
                valeur INTEGER
            )
        ''')
        cursor.execute("INSERT OR IGNORE INTO statistiques (cle, valeur) VALUES ('total_requetes', 0)")
        cursor.execute("INSERT OR IGNORE INTO statistiques (cle, valeur) VALUES ('total_bloques', 0)")
        conn.commit()
        conn.close()

    def rafraichir_donnees(self):
        """Récupère les logs de la BDD et met à jour l'interface toutes les 2 secondes."""
        try:
            conn = sqlite3.connect(DB_NAME)
            cursor = conn.cursor()

            # 1. Nettoyage et rechargement du tableau (50 dernières alertes)
            for row in self.tree.get_children():
                self.tree.delete(row)

            cursor.execute("SELECT id, horodatage, ip, type_attaque, description FROM alertes ORDER BY id DESC LIMIT 50")
            for alerte in cursor.fetchall():
                self.tree.insert("", tk.END, values=alerte)

            # 2. Mise à jour des compteurs
            cursor.execute("SELECT COUNT(*) FROM alertes")
            self.total_alert_var.set(str(cursor.fetchone()[0]))

            cursor.execute("SELECT valeur FROM statistiques WHERE cle='total_bloques'")
            res_bloque = cursor.fetchone()
            self.blocked_ips_var.set(str(res_bloque[0]) if res_bloque else "0")

            cursor.execute("SELECT valeur FROM statistiques WHERE cle='total_requetes'")
            res_req = cursor.fetchone()
            self.total_requests_var.set(str(res_req[0]) if res_req else "0")

            conn.close()
        except sqlite3.Error as e:
            print(f"Erreur BDD : {e}")

        # Relance la fonction automatiquement après 2000ms (2s)
        self.root.after(2000, self.rafraichir_donnees)

    def effacer_historique(self):
        """Vide l'historique de la table des alertes."""
        if messagebox.askyesno("Confirmation", "Voulez-vous vraiment vider les alertes ?"):
            try:
                conn = sqlite3.connect(DB_NAME)
                cursor = conn.cursor()
                cursor.execute("DELETE FROM alertes")
                cursor.execute("UPDATE statistiques SET valeur=0 WHERE cle='total_bloques'")
                conn.commit()
                conn.close()
                self.rafraichir_donnees()
            except sqlite3.Error as e:
                messagebox.showerror("Erreur", f"Impossible de vider la base : {e}")

# --- BLOC DE LANCEMENT ---
if __name__ == "__main__":
    root = tk.Tk()
    app = SecurityDashboard(root)
    root.mainloop()
