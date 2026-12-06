# rdgw (Hardened)

`rdgw` est un serveur **Remote Desktop Gateway** (MS-TSGU) léger écrit en Go permettant d'encapsuler des connexions RDP via HTTPS / WebSocket.

## Améliorations de sécurité et fiabilité

- **Authentification compatible `mstsc.exe` et reverse proxy** : authentification obligatoire sur `RDG_OUT_DATA` (`NTLMv2` ou `Basic`, sans `Negotiate`/SPNEGO), et suivi des défis NTLM par `Rdg-Connection-Id` si votre reverse proxy ouvre une nouvelle connexion TCP entre les étapes NTLM.
- **Corrélation sécurisée de `RDG_IN_DATA`** : validation d'un `Rdg-Connection-Id` de type GUID, rattachement unique (`inClaimed`) à une session `RDG_OUT_DATA` déjà authentifiée, et vérification du propriétaire si un en-tête `Authorization` est fourni.
- **Contrôle des cibles RDP** : blocage par défaut des adresses loopback et link-local (`169.254.0.0/16`), liste blanche optionnelle via `RDGW_ALLOW_TARGETS` / `-allow`, et timeout de connexion TCP (`10s`).
- **Transport borné et sans panique** : lecture de paquets limitée (`4 MiB` max), vérifications de bornes sur les trames RDP/HTTP, mutex d'écriture HTTP et WebSocket, arrêt propre (`SIGINT`/`SIGTERM`).

## Utilisation avec Docker Compose (`alice` / `Pa$$w0rd!`)

1. Créer `.env` (utilisez des guillemets simples `'...'` si le mot de passe contient `$`) :
   ```dotenv
   RDGW_CREDENTIALS='alice:Pa$$w0rd!'
   RDGW_ALLOW_TARGETS=192.168.1.0/24
   RDGW_DEBUG=true
   ```
2. Construire et démarrer le conteneur :
   ```bash
   docker compose build --no-cache
   docker compose up -d
   docker compose logs -f rdgw
   ```
3. Configurer votre reverse proxy TLS vers `http://127.0.0.1:13389` en **HTTP/1.1**, sans buffering (`proxy_buffering off`, `proxy_request_buffering off`), avec timeouts longs et support WebSocket (`Upgrade` / `Connection: upgrade`).

## Configuration du client `mstsc.exe`

- **Domaine** : **aucun domaine requis**. Saisissez simplement `alice` (ou `.\alice` si Windows pré-remplit un domaine/compte Microsoft) et `Pa$$w0rd!`.
- Dans `mstsc.exe` → **Avancé** → **Paramètres...** → renseignez le nom d'hôte HTTPS de votre reverse proxy.

## Tests

```bash
go test -race -v ./...
```
