# rdgw-rs-poc — Proof of Concept Rust (MS-TSGU)

Ce dossier contient un **Proof of Concept (PoC)** complet en Rust destiné à être testé directement avec **`mstsc.exe`** (Bureau à distance Windows) derrière votre reverse proxy TLS (Nginx Proxy Manager ou BunkerWeb), avant d'engager la réécriture complète du dépôt.

## Ce qui est implémenté dans ce PoC

1. **NTLM pur Rust (`sspi` 0.23.1, Devolutions)** :
   - Remplace la bibliothèque Go `go-ntlm` non maintenue.
   - Vérification cryptographique NTLMv2 (`NTProofStr` + `MIC`), challenge unique à durée de vie de 30s lié à `(client_ip, Rdg-Connection-Id)` et consommé en une seule fois (anti-rejeu).
   - Authentification Basic **désactivée par défaut** (`RDGW_ALLOW_BASIC=false`).
2. **Allowlist de destinations obligatoire (anti-SSRF)** :
   - `RDGW_ALLOW_TARGETS` est **obligatoire** au démarrage (refus de démarrer si vide).
   - Port `TCP/3389` uniquement ; blocage permanent de loopback (`127.0.0.0/8`), link-local / métadonnées cloud (`169.254.0.0/16`), multicast et `0.0.0.0`, même si un large CIDR est saisi.
3. **Protection anti-brute-force** :
   - Limitation de débit par IP et verrouillage temporaire après `RDGW_AUTH_MAX_FAILURES` échecs NTLM Type 3 (le challenge Type 1 normal de `mstsc.exe` n'est pas comptabilisé comme un échec).
   - Vérification de `X-Forwarded-For` / `X-Real-IP` uniquement si la connexion provient de `RDGW_TRUSTED_PROXIES`.
4. **Quotas de sessions et nettoyage RAII** :
   - Plafond global (`RDGW_MAX_GLOBAL_SESSIONS`, défaut `64`) et par utilisateur (`RDGW_MAX_USER_SESSIONS`, défaut `2`).
   - Validation stricte UUID/GUID de `Rdg-Connection-Id`, liaison atomique `ClaimIn` à usage unique liée à l'utilisateur ou à l'IP source, et libération automatique via `SessionGuard` (`Drop`).
5. **Compatibilité `mstsc.exe`** :
   - HTTP/1.1 `RDG_OUT_DATA` / `RDG_IN_DATA` + upgrade WebSocket optionnel avec contrôle d'en-tête `Origin`.

## Lancement rapide (Docker — recommandé)

Rust 1.93+ (édition 2024 requise par `sspi 0.23.1`) est compilé automatiquement dans l'image multi-stage :

```bash
cd poc-rust
cp .env.example .env
# Éditez .env avec un mot de passe fort et l'IP/CIDR de votre machine Windows cible (RDGW_ALLOW_TARGETS)
docker compose up --build -d
docker compose logs -f
```

## Lancement natif avec Cargo (si Rust >= 1.93 installé)

```bash
cd poc-rust
cargo test
RDGW_CREDENTIALS='alice:VOTRE_MOT_DE_PASSE_FORT' \
RDGW_ALLOW_TARGETS='192.168.1.50' \
RDGW_DEBUG='true' \
cargo run --release
```

## Test avec `mstsc.exe`

1. Pointez votre reverse proxy TLS (Nginx Proxy Manager ou BunkerWeb configuré comme dans `../proxy/`) vers `127.0.0.1:13389`.
2. Dans Windows `mstsc.exe` -> **Avancé** -> **Paramètres** -> **Utiliser ces serveurs de passerelle Bureau à distance** -> saisissez votre domaine public HTTPS (ex. `rdgw.exemple.fr`).
3. Dans l'écran d'identification :
   - Utilisateur : `alice` (ou `.\alice` si Windows préfixe le poste local — les deux sont gérés automatiquement par `sspi`)
   - Mot de passe : celui défini dans `.env`
4. Cible distante : l'IP ou le nom DNS autorisé dans `RDGW_ALLOW_TARGETS`.
