# rdgw (Rust)

Serveur **Remote Desktop Gateway** (MS-TSGU) réécrit intégralement en **Rust** avec authentification NTLMv2 pure Rust (`sspi`), conçu pour fonctionner derrière un reverse proxy TLS tiers (Nginx Proxy Manager ou BunkerWeb).

## Sécurité et fiabilité

- **NTLMv2 pur Rust (`sspi` 0.23.1)** : validation cryptographique NTLMv2 (`NTProofStr` + `MIC`), challenge unique (TTL 30 s) lié à `(client_ip, Rdg-Connection-Id)` et consommé une seule fois (anti-rejeu). L'authentification Basic est désactivée par défaut (`RDGW_ALLOW_BASIC=false`).
- **Allowlist de cibles obligatoire (anti-SSRF)** : `RDGW_ALLOW_TARGETS` est requis au démarrage ; port `TCP/3389` uniquement et blocage permanent des plages loopback, link-local (`169.254.0.0/16`), multicast et `0.0.0.0`. Si un nom DNS est autorisé, toutes les adresses `A` retournées doivent appartenir aux CIDRs explicitement autorisés (ou être hors plages privées/réservées si aucun CIDR n'est défini), et la connexion cible uniquement l'IP validée.
- **Protection anti-brute-force et bannissement IP** : vérification non-incrémentante des IP bannies à l'entrée et limitation stricte à 1 unité par requête d'authentification (`60 req/min`), avec verrouillage (`429 Too Many Requests`) dès `RDGW_AUTH_MAX_FAILURES` échecs (défaut `5` dans `RDGW_AUTH_WINDOW_SECS=60`) pour `RDGW_AUTH_LOCKOUT_SECS=300`.
- **Résolution fiable de l'IP client derrière reverse proxy** : extraction sécurisée de `X-Forwarded-For` / `X-Real-IP` uniquement lorsque le pair TCP appartient à `RDGW_TRUSTED_PROXIES`, avec journalisation systématique (`[AUTH]`, `[SECURITY]`, `[TUNNEL]`, `[SESSION]`) affichant `client_ip` et `peer_ip`.
- **Quotas TCP, sessions et nettoyage RAII** : sémaphore global sur les connexions TCP entrantes (`RDGW_MAX_TCP_CONNECTIONS=256`), plafond global (`RDGW_MAX_GLOBAL_SESSIONS=64`), par utilisateur (`RDGW_MAX_USER_SESSIONS=2`) et file d'attente `RDG_IN_DATA` bornée (`2 × max_global`), validation stricte GUID de `Rdg-Connection-Id`, liaison atomique unique `ClaimIn`, et libération automatique via `Drop`.

## Démarrage avec Docker Compose

1. Copier et configurer `.env` :
   ```bash
   cp .env.example .env
   ```
   Renseignez un mot de passe fort pour `RDGW_CREDENTIALS` et les cibles RDP autorisées dans `RDGW_ALLOW_TARGETS` (sans guillemets dans `.env`).
2. Construire et lancer :
   ```bash
   docker compose build --no-cache
   docker compose up -d
   docker compose logs -f rdgw
   ```

## Reverse proxy : Nginx Proxy Manager & BunkerWeb

- **Nginx Proxy Manager** : utilisez [`proxy/nginx-proxy-manager.conf`](proxy/nginx-proxy-manager.conf) dans l'onglet *Advanced* (`Block Common Exploits = OFF`, `HTTP/2 = OFF`, `Websockets = ON`, transmission explicite de `X-Real-IP` / `X-Forwarded-For`).
- **BunkerWeb** : utilisez [`proxy/bunkerweb.env`](proxy/bunkerweb.env) (`HTTP2=no`, `ALLOWED_METHODS` incluant `RDG_IN_DATA|RDG_OUT_DATA`, `USE_MODSECURITY=no`).

## Test avec `mstsc.exe`

- **Domaine** : aucun domaine requis (`alice` ou `.\alice`).
- **Important lors des tests de mauvais mot de passe** : Windows met en cache les identifiants de la passerelle RD dans le *Gestionnaire d'identification Windows* (et sépare parfois la fenêtre d'identification de la passerelle de celle de la machine cible). Si Windows réutilise un identifiant mémorisé ou votre session Windows courante, supprimez l'entrée mémorisée via `cmdkey /list` puis `cmdkey /delete:<cible>` avant de tester un mauvais mot de passe ; chaque échec NTLM Type 3 apparaîtra alors en clair dans `docker compose logs -f rdgw` (`[AUTH] FAIL ... failures=1/3` puis `[SECURITY] IP_BANNED`).

## Tests unitaires Rust

```bash
cargo test
```
