# rdgw (Hardened)

`rdgw` est un serveur **Remote Desktop Gateway** (MS-TSGU) léger écrit en Go permettant d'encapsuler des connexions RDP via HTTPS / WebSocket.

## Améliorations de sécurité et fiabilité

- **Authentification systématique** : toutes les méthodes (`RDG_IN_DATA`, `RPC_IN_DATA`, `RDG_OUT_DATA`, `RPC_OUT_DATA`) exigent une authentification valide (`NTLMv2`, `Negotiate` ou `Basic`).
- **Validation stricte des comptes** : rejet des utilisateurs inexistants ou mots de passe vides, comparaison en temps constant (`crypto/subtle`), isolation des sessions NTLM par connexion avec mutex.
- **Contrôle des cibles RDP** : blocage par défaut des adresses loopback et link-local (`169.254.0.0/16`), possibilité de restreindre les hôtes/CIDR autorisés via `RDGW_ALLOW_TARGETS` / `-allow`, et timeout de connexion TCP (`10s`).
- **Gestion de sessions thread-safe** : `SessionManager` synchronisé liant chaque `Rdg-Connection-Id` à son utilisateur propriétaire, avec nettoyage systématique et attente bornée.
- **Transport borné et sans panique** : lecture de paquets limitée (`4 MiB`), vérifications de bornes sur les trames RDP/HTTP, mutex d'écriture HTTP et WebSocket, arrêt propre (`SIGINT`/`SIGTERM`).

## Utilisation avec Docker Compose

1. Copier `.env.example` vers `.env` et renseigner `RDGW_CREDENTIALS` et idéalement `RDGW_ALLOW_TARGETS` :
   ```bash
   cp .env.example .env
   ```
2. Construire et démarrer le conteneur :
   ```bash
   docker compose build --no-cache
   docker compose up -d
   ```
3. Configurer votre reverse proxy TLS vers `http://127.0.0.1:13389` en **HTTP/1.1**, sans buffering des requêtes/réponses et avec support WebSocket (`Upgrade`).

## Exécution locale & tests

```bash
export RDGW_CREDENTIALS="utilisateur:mot_de_passe_fort"
export RDGW_ALLOW_TARGETS="192.168.1.0/24"
go run . -listen 127.0.0.1:13389
```

Exécuter la suite de tests avec détection de conditions de concurrence :

```bash
go test -race -v ./...
```
