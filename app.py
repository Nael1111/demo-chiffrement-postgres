"""Démonstration : chiffrement et hachage dans PostgreSQL (pgcrypto).

Deux tables reçoivent les mêmes données :
  - clients_clair  : tout en clair (mauvaise pratique)
  - clients_secure : téléphone chiffré (PGP/AES-256), mot de passe haché (bcrypt), index aveugle (HMAC)
"""
import os
import time

import psycopg
from flask import Flask, redirect, render_template, request, url_for

app = Flask(__name__)

DATABASE_URL = os.environ["DATABASE_URL"]
DEMO_KEY = os.environ.get("DEMO_KEY", "cle-de-demo-a-changer")     # clé de chiffrement (hors base)
HMAC_KEY = os.environ.get("HMAC_KEY", "cle-index-a-changer")        # clé de l'index aveugle (différente)


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


def init_db():
    with db() as c:
        c.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto")
        c.execute("""CREATE TABLE IF NOT EXISTS clients_clair (
                       id serial PRIMARY KEY, nom text NOT NULL, telephone text NOT NULL, mot_de_passe text NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS clients_secure (
                       id serial PRIMARY KEY, nom text NOT NULL, telephone bytea NOT NULL,
                       tel_idx bytea NOT NULL, mot_de_passe text NOT NULL)""")
        n = c.execute("SELECT count(*) FROM clients_clair").fetchone()[0]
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
        dechiffre = c.execute(
            "SELECT id, nom, pgp_sym_decrypt(telephone, %s::text) FROM clients_secure ORDER BY id", (DEMO_KEY,)).fetchall()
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


if __name__ == "__main__":
    app.run(debug=True, port=int(os.environ.get("PORT", 5000)))
