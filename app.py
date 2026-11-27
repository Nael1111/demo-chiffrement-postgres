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


if __name__ == "__main__":
    app.run(debug=True, port=int(os.environ.get("PORT", 5000)))
