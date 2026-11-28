"""Démonstration : chiffrement et hachage dans PostgreSQL (pgcrypto).

Deux tables reçoivent les mêmes données :
  - clients_clair  : tout en clair (mauvaise pratique)
  - clients_secure : téléphone chiffré (PGP/AES-256), mot de passe haché (bcrypt), index aveugle (HMAC)
"""
import os
import time

import psycopg
from flask import Flask, jsonify, redirect, render_template, request, url_for

app = Flask(__name__)

DATABASE_URL = os.environ["DATABASE_URL"]
DEMO_KEY = os.environ.get("DEMO_KEY", "cle-de-demo-a-changer")     # clé de chiffrement (hors base)
HMAC_KEY = os.environ.get("HMAC_KEY", "cle-index-a-changer")        # clé de l'index aveugle (différente)


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True, application_name="demo-web")


def init_db():
    with db() as c:
        c.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto")
        c.execute("""CREATE TABLE IF NOT EXISTS clients_clair (
                       id serial PRIMARY KEY, nom text NOT NULL, telephone text NOT NULL, mot_de_passe text NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS clients_secure (
                       id serial PRIMARY KEY, nom text NOT NULL, telephone bytea NOT NULL,
                       tel_idx bytea NOT NULL, mot_de_passe text NOT NULL)""")
        n = c.execute("SELECT count(*) FROM clients_clair").fetchone()[0]
        if n > 0:
            row = c.execute("SELECT telephone FROM clients_secure ORDER BY id LIMIT 1").fetchone()
            try:
                if row:
                    c.execute("SELECT pgp_sym_decrypt(%s::bytea, %s::text)", (bytes(row[0]), DEMO_KEY))
            except psycopg.Error:      # lignes chiffrées avec une ancienne clé : on repart de zéro
                c.execute("TRUNCATE clients_clair, clients_secure RESTART IDENTITY")
                n = 0
        if n == 0:
            for nom, tel, mdp in [("Awa", "+22670000001", "Secret2026"), ("Issa", "+22670000002", "Azerty123")]:
                insert_client(c, nom, tel, mdp)


def insert_client(c, nom, tel, mdp):
    c.execute("INSERT INTO clients_clair (nom, telephone, mot_de_passe) VALUES (%s, %s, %s)", (nom, tel, mdp))
    c.execute(
        """INSERT INTO clients_secure (nom, telephone, tel_idx, mot_de_passe)
           VALUES (%s::text,
                   pgp_sym_encrypt(%s::text, %s::text, 'cipher-algo=aes256'),
                   hmac(%s::text, %s::text, 'sha256'),
                   crypt(%s::text, gen_salt('bf', 12)))""",
        (nom, tel, DEMO_KEY, tel, HMAC_KEY, mdp))


@app.before_request
def _once():
    if not app.config.get("_ready"):
        init_db()
        app.config["_ready"] = True


@app.get("/")
def index():
    with db() as c:
        clair = c.execute("SELECT id, nom, telephone, mot_de_passe FROM clients_clair ORDER BY id").fetchall()
        secure = c.execute(
            """SELECT id, nom, left(encode(telephone,'hex'), 40) || '…', left(mot_de_passe, 29) || '…'
               FROM clients_secure ORDER BY id""").fetchall()
        dechiffre = []
        for rid, nom, tel in c.execute("SELECT id, nom, telephone FROM clients_secure ORDER BY id").fetchall():
            try:
                clair_tel = c.execute("SELECT pgp_sym_decrypt(%s::bytea, %s::text)", (bytes(tel), DEMO_KEY)).fetchone()[0]
            except psycopg.Error:
                clair_tel = "illisible (mauvaise clé)"
            dechiffre.append((rid, nom, clair_tel))
        ssl = c.execute("SELECT ssl, version, cipher, bits FROM pg_stat_ssl WHERE pid = pg_backend_pid()").fetchone()
        version = c.execute("SHOW server_version").fetchone()[0]
        enc = c.execute("SHOW password_encryption").fetchone()[0]
    return render_template("index.html", clair=clair, secure=secure, dechiffre=dechiffre, ssl=ssl,
                           version=version, enc=enc, msg=request.args.get("msg"), kind=request.args.get("kind", "ok"),
                           bench=request.args.get("bench"))


@app.post("/register")
def register():
    nom = request.form.get("nom", "").strip()
    tel = request.form.get("telephone", "").strip()
    mdp = request.form.get("mot_de_passe", "")
    if not (1 <= len(nom) <= 60 and 5 <= len(tel) <= 20 and 4 <= len(mdp) <= 72):
        return redirect(url_for("index", msg="Champs invalides (mot de passe : 4 à 72 caractères).", kind="err"))
    with db() as c:
        insert_client(c, nom, tel, mdp)
    return redirect(url_for("index", msg=f"« {nom} » enregistré dans les deux tables."))


@app.post("/login")
def login():
    nom = request.form.get("nom", "").strip()
    mdp = request.form.get("mot_de_passe", "")
    with db() as c:
        clair = c.execute("SELECT 1 FROM clients_clair WHERE nom = %s AND mot_de_passe = %s", (nom, mdp)).fetchone()
        secure = c.execute("SELECT 1 FROM clients_secure WHERE nom = %s AND mot_de_passe = crypt(%s::text, mot_de_passe)",
                           (nom, mdp)).fetchone()
    txt = "Table claire : %s | Table sécurisée (bcrypt) : %s" % ("connexion OK" if clair else "refusé", "connexion OK" if secure else "refusé")
    return redirect(url_for("index", msg=txt, kind="ok" if secure else "err"))


@app.post("/search")
def search():
    tel = request.form.get("telephone", "").strip()
    with db() as c:
        row = c.execute("SELECT nom FROM clients_secure WHERE tel_idx = hmac(%s::text, %s::text, 'sha256')", (tel, HMAC_KEY)).fetchone()
    txt = f"Index aveugle : trouvé → {row[0]}" if row else "Index aveugle : aucun client avec ce numéro."
    return redirect(url_for("index", msg=txt, kind="ok" if row else "err"))


@app.post("/bench")
def bench():
    with db() as c:
        t = time.perf_counter()
        c.execute("SELECT count(*) FROM (SELECT digest(i::text,'sha256') FROM generate_series(1,10000) i) s").fetchone()
        sha = (time.perf_counter() - t) * 1000
        res = []
        for cost in (6, 10, 12):
            t = time.perf_counter()
            c.execute("SELECT crypt('x', gen_salt('bf', %s))", (cost,)).fetchone()
            res.append((cost, (time.perf_counter() - t) * 1000))
    txt = "SHA-256 ×10 000 : %.1f ms | " % sha + " | ".join("bcrypt coût %d ×1 : %.0f ms" % r for r in res)
    return redirect(url_for("index", bench=txt))


@app.post("/reset")
def reset():
    with db() as c:
        c.execute("TRUNCATE clients_clair, clients_secure RESTART IDENTITY")
        for nom, tel, mdp in [("Awa", "+22670000001", "Secret2026"), ("Issa", "+22670000002", "Azerty123")]:
            insert_client(c, nom, tel, mdp)
    return redirect(url_for("index", msg="Données de démonstration réinitialisées."))


# ---------------------------------------------------------------------------
# Atelier SQL : chaque étape montre la requête exécutée et son résultat.
# Les requêtes sont fixes (valeurs passées en paramètres) : pas de SQL libre.
# ---------------------------------------------------------------------------
def lit(v):
    """Littéral SQL pour l'affichage uniquement (l'exécution utilise des paramètres)."""
    return "'" + str(v).replace("'", "''") + "'"


def clip(v, n=200):
    v = "" if v is None else str(v)
    return v if len(v) <= n else v[:n] + "…"


@app.get("/lab")
def lab():
    return render_template("lab.html")


@app.post("/api/lab/<step>")
def lab_step(step):
    d = request.get_json(silent=True) or {}
    g = lambda k, default="": str(d.get(k, default))[:200]
    out = {"sql": "", "rows": []}
    with db() as c:
        if step == "hash":
            a, b = g("a", "Bonjour"), g("b", "bonjour")
            out["sql"] = "\n".join([
                f"SELECT encode(digest({lit(a)}, 'sha256'), 'hex');",
                f"SELECT encode(digest({lit(b)}, 'sha256'), 'hex');"])
            for t in (a, b):
                out["rows"].append((f"SHA-256({t!r})", c.execute("SELECT encode(digest(%s::text,'sha256'),'hex')", (t,)).fetchone()[0]))
            same = sum(x == y for x, y in zip(out["rows"][0][1], out["rows"][1][1]))
            out["note"] = f"Seule différence entre les deux textes : leur contenu. Caractères hexadécimaux identiques aux mêmes positions : {same} sur 64 (le hasard donnerait environ 4)."
        elif step == "bcrypt":
            p = g("password", "MonSecret123")
            out["sql"] = "\n".join([
                f"SELECT crypt({lit(p)}, gen_salt('bf', 12));   -- exécuté 2 fois",
                "-- vérification : on recalcule avec le sel contenu dans l'empreinte stockée",
                f"SELECT empreinte = crypt({lit(p)}, empreinte);",
                "SELECT empreinte = crypt('mauvais', empreinte);"])
            h1 = c.execute("SELECT crypt(%s::text, gen_salt('bf', 12))", (p,)).fetchone()[0]
            h2 = c.execute("SELECT crypt(%s::text, gen_salt('bf', 12))", (p,)).fetchone()[0]
            ok = c.execute("SELECT %s::text = crypt(%s::text, %s::text)", (h1, p, h1)).fetchone()[0]
            ko = c.execute("SELECT %s::text = crypt('mauvais', %s::text)", (h1, h1)).fetchone()[0]
            out["rows"] = [("Empreinte n°1", h1), ("Empreinte n°2 (même mot de passe)", h2),
                           ("Vérification, bon mot de passe", str(ok)), ("Vérification, mauvais mot de passe", str(ko))]
            out["note"] = "Deux empreintes différentes pour le même mot de passe : c'est le sel (22 caractères après $2a$12$). Le mot de passe n'est jamais déchiffré, on compare."
        elif step == "encrypt":
            t, k, kf = g("texte", "+22670123456"), g("cle", "ma_cle_secrete"), g("cle_fausse", "mauvaise_cle")
            out["sql"] = "\n".join([
                "CREATE EXTENSION IF NOT EXISTS pgcrypto;",
                f"SELECT pgp_sym_encrypt({lit(t)}, {lit(k)}, 'cipher-algo=aes256');   -- chiffrer",
                "SELECT pgp_sym_decrypt(donnee_chiffree, " + lit(k) + ");           -- déchiffrer, bonne clé",
                "SELECT pgp_sym_decrypt(donnee_chiffree, " + lit(kf) + ");          -- déchiffrer, mauvaise clé"])
            enc = c.execute("SELECT pgp_sym_encrypt(%s::text, %s::text, 'cipher-algo=aes256')", (t, k)).fetchone()[0]
            out["rows"].append(("Texte clair", t))
            out["rows"].append(("Chiffré (octets, en hexadécimal)", clip(bytes(enc).hex(), 160)))
            out["rows"].append(("Déchiffré avec la bonne clé", c.execute("SELECT pgp_sym_decrypt(%s::bytea, %s::text)", (enc, k)).fetchone()[0]))
            try:
                c.execute("SELECT pgp_sym_decrypt(%s::bytea, %s::text)", (enc, kf)).fetchone()
                out["rows"].append(("Déchiffré avec la mauvaise clé", "(a réussi : clés identiques ?)"))
            except psycopg.Error as e:
                out["rows"].append(("Déchiffré avec la mauvaise clé", "ERREUR : " + str(e).splitlines()[0]))
            out["note"] = "Chiffrer deux fois la même valeur donne deux résultats différents (sel et clé de session aléatoires). Sans la bonne clé, PostgreSQL refuse de déchiffrer."
        elif step == "column":
            t, k = g("texte", "+22670000009"), g("cle", "ma_cle_secrete")
            out["sql"] = "\n".join([
                "CREATE TABLE IF NOT EXISTS lab_notes (id serial PRIMARY KEY, note bytea);",
                f"INSERT INTO lab_notes (note) VALUES (pgp_sym_encrypt({lit(t)}, {lit(k)}, 'cipher-algo=aes256'));",
                "SELECT id, left(encode(note,'hex'), 40) FROM lab_notes;              -- ce que voit un voleur",
                f"SELECT id, pgp_sym_decrypt(note, {lit(k)}) FROM lab_notes;           -- ce que voit l'application"])
            c.execute("CREATE TABLE IF NOT EXISTS lab_notes (id serial PRIMARY KEY, note bytea)")
            c.execute("INSERT INTO lab_notes (note) VALUES (pgp_sym_encrypt(%s::text, %s::text, 'cipher-algo=aes256'))", (t, k))
            c.execute("DELETE FROM lab_notes WHERE id NOT IN (SELECT id FROM lab_notes ORDER BY id DESC LIMIT 5)")
            raw = c.execute("SELECT id, left(encode(note,'hex'), 40) || '…' FROM lab_notes ORDER BY id").fetchall()
            for i, h in raw:
                out["rows"].append((f"Ligne {i} : vue du voleur", h))
            try:
                dec = c.execute("SELECT id, pgp_sym_decrypt(note, %s::text) FROM lab_notes ORDER BY id", (k,)).fetchall()
                for i, v in dec:
                    out["rows"].append((f"Ligne {i} : avec la clé", v))
            except psycopg.Error:
                out["rows"].append(("Avec cette clé", "ERREUR : certaines lignes ont été chiffrées avec une autre clé"))
            out["note"] = "Les 5 dernières lignes sont conservées. Essayez une autre clé pour voir qu'elle ne peut pas lire les lignes chiffrées avec la première."
        elif step == "hmac":
            t, k = g("texte", "+22670000002"), g("cle", "cle_index")
            out["sql"] = f"SELECT encode(hmac({lit(t)}, {lit(k)}, 'sha256'), 'hex');"
            out["rows"].append(("HMAC-SHA-256", c.execute("SELECT encode(hmac(%s::text, %s::text, 'sha256'),'hex')", (t, k)).fetchone()[0]))
            out["rows"].append(("Même texte, autre clé", c.execute("SELECT encode(hmac(%s::text, 'autre_cle', 'sha256'),'hex')", (t,)).fetchone()[0]))
            out["note"] = "Un HMAC dépend de la clé : stocké à côté d'une colonne chiffrée, il permet de chercher par égalité exacte sans déchiffrer (index aveugle)."
        elif step == "config":
            out["sql"] = "\n".join([
                "SHOW server_version;", "SHOW password_encryption;", "SHOW ssl;",
                "SELECT ssl, version, cipher, bits FROM pg_stat_ssl WHERE pid = pg_backend_pid();",
                "SELECT extname, extversion FROM pg_extension WHERE extname = 'pgcrypto';"])
            out["rows"].append(("server_version", c.execute("SHOW server_version").fetchone()[0]))
            out["rows"].append(("password_encryption", c.execute("SHOW password_encryption").fetchone()[0]))
            out["rows"].append(("ssl (serveur)", c.execute("SHOW ssl").fetchone()[0]))
            s = c.execute("SELECT ssl, version, cipher, bits FROM pg_stat_ssl WHERE pid = pg_backend_pid()").fetchone()
            out["rows"].append(("Cette connexion chiffrée ?", ("oui · %s · %s · %s bits" % (s[1], s[2], s[3])) if s and s[0] else "non"))
            e = c.execute("SELECT extversion FROM pg_extension WHERE extname='pgcrypto'").fetchone()
            out["rows"].append(("pgcrypto", e[0] if e else "non installée"))
            out["note"] = "Valeurs lues en direct sur le serveur PostgreSQL qui héberge cette démo."
        else:
            return jsonify(error="étape inconnue"), 404
    return jsonify(out)


# ---------------------------------------------------------------------------
# Tableau de bord en direct (/live) : tables + connexions TLS, rafraîchi par JS
# ---------------------------------------------------------------------------
def _cell(v):
    if isinstance(v, (bytes, bytearray, memoryview)):
        b = bytes(v)
        return {"k": "enc", "v": b.hex()[:36] + "…", "raw": b}
    return {"k": "txt", "v": "" if v is None else str(v)}


def table_view(c, name):
    """Vue « voleur » (brute) et vue « application » (déchiffrée avec DEMO_KEY) d'une table fixe."""
    if not c.execute("SELECT to_regclass(%s)", (name,)).fetchone()[0]:
        return {"exists": False, "name": name}
    cur = c.execute(f"SELECT * FROM {name} ORDER BY 1")      # `name` est une constante du code
    cols = [d.name for d in cur.description]
    thief, app_view = [], []
    for row in cur.fetchall():
        tr, ar = [], []
        for col, v in zip(cols, row):
            x = _cell(v)
            tr.append({"k": x["k"], "v": x["v"]})
            if x["k"] == "enc" and col.endswith("_idx"):
                ar.append({"k": "txt", "v": "(index HMAC)"})
            elif x["k"] == "enc":
                try:
                    dec = c.execute("SELECT pgp_sym_decrypt(%s::bytea, %s::text)", (x["raw"], DEMO_KEY)).fetchone()[0]
                    ar.append({"k": "dec", "v": dec})
                except psycopg.Error:
                    ar.append({"k": "bad", "v": "illisible (mauvaise clé)"})
            else:
                ar.append({"k": "txt", "v": x["v"]})
        thief.append(tr)
        app_view.append(ar)
    return {"exists": True, "name": name, "cols": cols, "thief": thief, "app": app_view}


@app.get("/live")
def live():
    return render_template("live.html")


@app.get("/api/live")
def api_live():
    with db() as c:
        conns = c.execute(
            """SELECT a.pid, coalesce(nullif(a.application_name,''),'-') AS app, coalesce(a.client_addr::text,'socket') AS addr,
                      a.state, coalesce(s.ssl, false), coalesce(s.version,''), coalesce(s.cipher,''), coalesce(s.bits,0),
                      left(coalesce(a.query,''), 220), a.pid = pg_backend_pid() AS me,
                      to_char(a.backend_start, 'HH24:MI:SS')
               FROM pg_stat_activity a LEFT JOIN pg_stat_ssl s ON s.pid = a.pid
               WHERE a.datname = current_database() AND a.backend_type = 'client backend'
               ORDER BY a.backend_start""").fetchall()
        data = {
            "live": table_view(c, "clients_live"),
            "clair": table_view(c, "clients_clair"),
            "secure": table_view(c, "clients_secure"),
            "conns": [dict(pid=r[0], app=r[1], addr=r[2], state=r[3], ssl=r[4], version=r[5], cipher=r[6], bits=r[7],
                           query=r[8], me=r[9], since=r[10]) for r in conns],
            "time": time.strftime("%H:%M:%S"),
        }
    return jsonify(data)


# ---------------------------------------------------------------------------
# Console de présentation (/presentation) : étapes dans une liste déroulante
# ---------------------------------------------------------------------------
STEPS = [
    {"id": "prep", "badge": "0", "titre": "Avant de commencer", "duree": "5 min avant",
     "dire": None,
     "cmds": [("PowerShell : la clé est lue dans l'environnement, elle ne sera jamais tapée à l'écran",
               '$env:DEMO_KEY = "cle_demo_2026"\nrender psql dpg-dc4m5jbl550s739scqdg-a'),
              ("Si la table d'une répétition précédente existe, la supprimer", "DROP TABLE IF EXISTS clients_live;")],
     "attendu": "Invite psql : demo_mx93=>\nNe montre jamais l'URL de connexion complète (elle contient le mot de passe).",
     "notes": ["Mets PowerShell en gros caractères, à gauche. La page /live s'affiche à droite.",
               "Wireshark ouvert sur ta carte Wi-Fi ou Ethernet, capture non lancée.",
               "Ouvre la page /live quelques minutes avant : le service gratuit s'endort et met ~1 min à se réveiller."]},
    {"id": "intro", "badge": "i", "titre": "Introduction", "duree": "1 min",
     "dire": "Une base de données contient des téléphones, des mots de passe. Si elle fuit, que voit le voleur ? Je vous montre trois protections dans PostgreSQL : le chiffrement du réseau (TLS), le hachage, et le chiffrement des données. Tout sur une vraie base hébergée sur Render.",
     "cmds": [], "attendu": "Page /live : les deux tables de référence (non protégée à gauche, protégée à droite).", "notes": []},
    {"id": "tls", "badge": "1", "titre": "Étape 1 : la connexion est chiffrée (TLS)", "duree": "3 min",
     "dire": "Ma connexion à la base passe par TLS. Je le prouve côté serveur, puis côté réseau avec Wireshark : même quelqu'un qui écoute le réseau ne voit pas ma requête.",
     "cmds": [("Contexte de connexion", "\\conninfo"),
              ("Ce que le serveur dit de cette connexion", "SELECT ssl, version, cipher, bits FROM pg_stat_ssl WHERE pid = pg_backend_pid();"),
              ("Démarre la capture Wireshark, puis tape cette requête", "SELECT 'MonNumero+22670123456';")],
     "attendu": "SSL connection (protocol: TLSv1.3, cipher: TLS_AES_128_GCM_SHA256, …)\n ssl | version | cipher                 | bits\n t   | TLSv1.3 | TLS_AES_128_GCM_SHA256 | 128\n\nSur la page /live, panneau « Réseau et TLS » : ta connexion « psql » avec ssl = oui.\nWireshark (filtre « tls ») : paquets « Application Data » illisibles. Edit → Find Packet → String : 22670123456 → introuvable.",
     "notes": ["Capture : dans PowerShell `nslookup <hôte de ta base Render>` pour l'adresse IP, puis dans Wireshark filtre de capture `host <IP>`.",
              "Arrête la capture après la requête, applique le filtre d'affichage `tls`, puis Edit → Find Packet → String avec la valeur 22670123456.",
              "Alternative rapide sans Wireshark : `openssl s_client -starttls postgres -connect <hôte>:5432` (certificat, version TLS, chiffrement).",
              "La page ne peut pas capturer ton réseau : la capture se montre dans la fenêtre Wireshark."]},
    {"id": "hash", "badge": "2", "titre": "Étape 2 : hacher", "duree": "2 min",
     "dire": "Un hachage est à sens unique : on ne le déchiffre pas, on compare. Un seul caractère change et tout l'empreinte change. Avec bcrypt, le même mot de passe donne deux résultats différents grâce au sel.",
     "cmds": [("Effet avalanche", "SELECT encode(digest('Bonjour','sha256'),'hex');\nSELECT encode(digest('bonjour','sha256'),'hex');"),
              ("bcrypt : exécute la commande deux fois", "SELECT crypt('MonSecret123', gen_salt('bf'));"),
              ("Un hachage lent, volontairement", "\\timing on\nSELECT crypt('x', gen_salt('bf', 12));\n\\timing off")],
     "attendu": "9172e8eec99f144f72eca9a568759580edadb2cfd154857f07e657569493bc44\n2cb4b1431b84ec15d35ed83bb927e27e8967d75f4bcd9cc4b25c8d879ae23e18\n\n$2a$06$… (deux valeurs différentes : le sel est aléatoire)\nTime : environ 200 ms pour le coût 12 (varie selon le serveur)",
     "notes": []},
    {"id": "chiffrer", "badge": "3", "titre": "Étape 3 : chiffrer une colonne", "duree": "3 min",
     "dire": "Voilà une table de clients avec des téléphones en clair : c'est ce que verrait un voleur. Maintenant je chiffre la colonne avec pgcrypto, et regardez la page à droite.",
     "cmds": [("La clé vient de la variable d'environnement", "\\getenv cle DEMO_KEY"),
              ("Table en clair", "DROP TABLE IF EXISTS clients_live;\nCREATE TABLE clients_live (id serial PRIMARY KEY, nom text, tel text);\nINSERT INTO clients_live (nom, tel) VALUES ('Awa','+22670000001'), ('Issa','+22670000002');\nSELECT * FROM clients_live;"),
              ("On chiffre", "ALTER TABLE clients_live ADD COLUMN tel_chiffre bytea;\nUPDATE clients_live SET tel_chiffre = pgp_sym_encrypt(tel, :'cle', 'cipher-algo=aes256');"),
              ("On supprime le clair, on regarde ce que voit un voleur", "ALTER TABLE clients_live DROP COLUMN tel;\nSELECT id, nom, left(encode(tel_chiffre,'hex'),32) AS vu_par_le_voleur FROM clients_live;")],
     "attendu": "Avant : 1 | Awa | +22670000001  (lisible)\nAprès : 1 | Awa | c30d04090302…  (octets illisibles)\n\nSur /live : « clients_live » passe de lisible à octets (colonne de gauche) ; à droite, la vue application déchiffre avec la clé.",
     "notes": ["La page se rafraîchit toute seule toutes les 2 secondes : laisse-lui un instant."]},
    {"id": "dechiffrer", "badge": "4", "titre": "Étape 4 : déchiffrer", "duree": "2 min",
     "dire": "Avec la bonne clé, le numéro revient. Avec une mauvaise clé, PostgreSQL refuse. La clé est le seul secret : elle ne doit rester ni dans la base ni dans le code.",
     "cmds": [("Bonne clé", "SELECT nom, pgp_sym_decrypt(tel_chiffre, :'cle') AS telephone FROM clients_live;"),
              ("Mauvaise clé", "SELECT nom, pgp_sym_decrypt(tel_chiffre, 'mauvaise_cle') FROM clients_live;")],
     "attendu": "Awa  | +22670000001\nIssa | +22670000002\n\nERROR:  Wrong key or corrupt data\n\nSur /live, panneau « Ce que le serveur voit » : ta requête avec la clé écrite en clair. Avec pgcrypto, le serveur voit la clé.",
     "notes": []},
    {"id": "fin", "badge": "✔", "titre": "Conclusion", "duree": "1 min",
     "dire": "TLS protège le réseau, le hachage protège les mots de passe, le chiffrement protège les données. Limites : avec pgcrypto le serveur voit la clé, donc le mieux est de chiffrer côté application ; et le chiffrement transparent des fichiers (TDE) n'est pas intégré à PostgreSQL de base.",
     "cmds": [("Nettoyer après la présentation", "DROP TABLE IF EXISTS clients_live;")],
     "attendu": "Page /live : la table clients_live disparaît.", "notes": []},
]


@app.get("/presentation")
def presentation():
    return render_template("presentation.html", steps=STEPS)


@app.get("/demo.sql")
def demo_sql():
    path = os.path.join(os.path.dirname(__file__), "demo.sql")
    with open(path, encoding="utf-8") as f:
        return app.response_class(f.read(), mimetype="text/plain; charset=utf-8")


if __name__ == "__main__":
    app.run(debug=True, port=int(os.environ.get("PORT", 5000)))
