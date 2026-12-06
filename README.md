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
3. Configurer votre reverse proxy TLS vers `rdgw` (voir ci-dessous pour **Nginx Proxy Manager** et **BunkerWeb**).

## Reverse proxy : Nginx Proxy Manager & BunkerWeb

Des configurations prêtes à l'emploi sont fournies dans [`proxy/`](proxy/) :

### Nginx Proxy Manager (`proxy/nginx-proxy-manager.conf`)
- **Réseau** : si NPM tourne en Docker, placez `rdgw` sur le même réseau Docker externe (ou utilisez l'IP de l'hôte) et pointez vers `http://rdgw:13389`.
- **Details** : `Websockets Support = ON`, `Block Common Exploits = OFF`.
- **SSL** : `Force SSL = ON`, `HTTP/2 Support = OFF`.
- **Advanced** : coller le contenu de [`proxy/nginx-proxy-manager.conf`](proxy/nginx-proxy-manager.conf) (`client_max_body_size 0`, `proxy_buffering off`, `proxy_request_buffering off`, timeouts `3600s`).

### BunkerWeb (`proxy/bunkerweb.env`)
- Appliquer les variables de [`proxy/bunkerweb.env`](proxy/bunkerweb.env) (via l'UI ou en labels `bunkerweb.*` sur le conteneur `rdgw`) :
  - `ALLOWED_METHODS=GET|POST|HEAD|RDG_IN_DATA|RDG_OUT_DATA|RPC_IN_DATA|RPC_OUT_DATA`
  - `HTTP2=no`, `HTTP3=no`, `MAX_CLIENT_SIZE=0`, `REVERSE_PROXY_BUFFERING=no`, `REVERSE_PROXY_WS=yes`
  - `USE_MODSECURITY=no` et `BAD_BEHAVIOR_STATUS_CODES` sans `401` (pour ne pas bannir lors du handshake NTLM)
  - `CUSTOM_CONF_SERVER_HTTP_rdgw=proxy_request_buffering off; proxy_read_timeout 3600s; proxy_send_timeout 3600s;`

## Configuration du client `mstsc.exe`

- **Domaine** : **aucun domaine requis**. Saisissez simplement `alice` (ou `.\alice` si Windows pré-remplit un domaine/compte Microsoft) et `Pa$$w0rd!`.
- Dans `mstsc.exe` → **Avancé** → **Paramètres...** → renseignez le nom d'hôte HTTPS de votre reverse proxy.

## Tests

```bash
go test -race -v ./...
```
