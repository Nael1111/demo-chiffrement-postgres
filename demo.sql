-- Démo : chiffrement et hachage dans PostgreSQL (base Render)
-- Avant : PowerShell  ->  $env:DEMO_KEY = "cle_demo_2026"
--         puis        ->  render psql dpg-dc4m5jbl550s739scqdg-a
-- Tu peux coller bloc par bloc, ou lancer le tout avec :  \i demo.sql

-- ===== Étape 1 : TLS =====
\conninfo
SELECT ssl, version, cipher, bits FROM pg_stat_ssl WHERE pid = pg_backend_pid();
SELECT 'MonNumero+22670123456';      -- à taper pendant la capture Wireshark

-- ===== Étape 2 : hacher =====
SELECT encode(digest('Bonjour','sha256'),'hex');
SELECT encode(digest('bonjour','sha256'),'hex');
SELECT crypt('MonSecret123', gen_salt('bf'));
SELECT crypt('MonSecret123', gen_salt('bf'));
\timing on
SELECT crypt('x', gen_salt('bf', 12));
\timing off

-- ===== Étape 3 : chiffrer une colonne =====
\getenv cle DEMO_KEY
DROP TABLE IF EXISTS clients_live;
CREATE TABLE clients_live (id serial PRIMARY KEY, nom text, tel text);
INSERT INTO clients_live (nom, tel) VALUES ('Awa','+22670000001'), ('Issa','+22670000002');
SELECT * FROM clients_live;

ALTER TABLE clients_live ADD COLUMN tel_chiffre bytea;
UPDATE clients_live SET tel_chiffre = pgp_sym_encrypt(tel, :'cle', 'cipher-algo=aes256');
ALTER TABLE clients_live DROP COLUMN tel;
SELECT id, nom, left(encode(tel_chiffre,'hex'),32) AS vu_par_le_voleur FROM clients_live;

-- ===== Étape 4 : déchiffrer =====
SELECT nom, pgp_sym_decrypt(tel_chiffre, :'cle') AS telephone FROM clients_live;
SELECT nom, pgp_sym_decrypt(tel_chiffre, 'mauvaise_cle') FROM clients_live;   -- ERREUR attendue
-- regarde la page /live : le serveur a vu la clé dans la requête

-- ===== Nettoyage =====
-- DROP TABLE IF EXISTS clients_live;
