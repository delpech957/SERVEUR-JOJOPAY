# JoJoPay – serveur de référence

Serveur qui tient le **registre des comptes** et **vérifie chaque opération**. Le téléphone ne décide plus de rien : il envoie une demande, le serveur contrôle et enregistre.

## Démarrer
```bash
npm install
ADMIN_PASSWORD='mot-de-passe-fort' QR_SECRET="$(openssl rand -hex 32)" npm start   # Node 22.5 ou plus
npm test                                                                              # 5 scénarios
```
Variables : `PORT`, `DB` (fichier SQLite), `ADMIN_PASSWORD`, `QR_SECRET`.

## Ce qui corrige l'audit

| Point | Correction |
|---|---|
| 1. Registre côté serveur | Soldes = somme du registre (double entrée, somme toujours 0). Chaque opération est contrôlée dans le serveur : solde suffisant, montant valide, plafonds, destinataire, QR signé. Clé d'idempotence obligatoire (pas de double paiement), écriture atomique (pas de double dépense). Compteur d'essais de PIN côté serveur. |
| 2. PIN et appareil | PIN stocké en **argon2id**. Les PIN faibles (0000, 1234…) sont refusés. Chaque compte est lié à un **appareil de confiance** (clé publique P-256) : une connexion depuis un autre appareil est refusée. Biométrie : la clé privée reste dans le téléphone, protégée par l'empreinte ou le visage ; le serveur vérifie la **signature d'un défi** (`/auth/challenge` puis `/auth/stepup`). |
| 3. PIN/biométrie et plafonds | À partir de **50 000 F** : PIN ou biométrie à chaque opération (usage unique, valable 60 s). Après **5 min d'inactivité** : nouvelle vérification. Plafonds : particulier 500 000 F par opération et 2 000 000 F par jour ; vendeur 2 000 000 / 10 000 000 ; marchand agréé 5 000 000 / 20 000 000. Tout est réglable dans `createApp()`. |

Règles métier gérées par le serveur : dépôt 1 %, retrait 0 %, portefeuille vers portefeuille 0 %, mobile money vers mobile money 1,5 %, commission vendeur 0,5 % au-delà de 400 000 F (petite surface) ou 2 500 000 F (grande surface), blocage après 3 PIN faux (2 pour un marchand agréé), blocage et réactivation par un administrateur après vérification.

## Principales routes
`POST /auth/register`, `/auth/login`, `/auth/challenge`, `/auth/stepup` · `POST /tx/deposit | transfer | mm | withdraw | pay | v2p` (en-tête `Idempotency-Key`) · `GET /me`, `/me/history` · `POST /vendor/qr` · administration : `/admin/login`, `/admin/accounts`, `/admin/block`, `/admin/unblock`, `/admin/merchant`, `/admin/audit`, `/admin/ledger-check`.

## À faire avant la mise en production
- Code SMS (OTP) à l'inscription et pour ajouter un nouvel appareil : ici l'appareil se lie à l'inscription.
- HTTPS obligatoire (proxy TLS), base PostgreSQL, sauvegardes, secrets dans un coffre.
- Administration : un compte par administrateur, double authentification, validation à deux personnes pour réactiver un compte.
- Connexion aux API des opérateurs, surveillance de la fraude, conformité KYC/AML et protection des données, test d'intrusion.
