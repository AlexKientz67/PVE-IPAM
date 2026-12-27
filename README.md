# PVE IPAM

Un inventaire web en français pour les VM et conteneurs d’un cluster Proxmox VE. Python 3.11 ou supérieur suffit : aucune dépendance à installer.

Comptes nominatifs avec rôles (administrateur / utilisateur / lecture seule), journal d’audit, SSO OpenID Connect optionnel, secrets chiffrés au repos et déploiement Docker sans dépendance externe.

## Démarrage

```sh
cp .env.example .env
chmod 600 .env
```

Renseignez dans `.env` l’adresse HTTPS de Proxmox et un jeton API :

```dotenv
PROXMOX_URL=https://pve.example.net:8006
PROXMOX_TOKEN_ID=ipam@pve!ipam
PROXMOX_TOKEN_SECRET=votre-secret
PROXMOX_CA_FILE=/chemin/vers/pve-root-ca.pem
```

Puis lancez :

```sh
python3 app.py
```

Ouvrez **http://127.0.0.1:8080**, cliquez sur **Synchroniser**, puis sur **Modifier** pour compléter les IP et les notes d’une machine. Une adresse par ligne, IPv4 ou IPv6, avec ou sans préfixe (`192.168.1.25/24`). Pour retirer une IP manuelle, effacez sa ligne et enregistrez. Les adresses découvertes sont actualisées depuis Proxmox.

Sans configuration, l’interface s’ouvre avec les instructions de connexion. Aucun inventaire fictif n’est injecté. Redémarrez le service après chaque modification de `.env`.

## Jeton et permissions Proxmox

Dans l’interface Proxmox :

1. Créez un utilisateur dédié `ipam@pve` dans **Datacenter → Permissions → Users**.
2. Créez son jeton `ipam` dans **API Tokens**, avec séparation des privilèges.
3. Attribuez le rôle `PVEAuditor` à l’utilisateur **et** au jeton, sur `/`, avec propagation, pour lire l’inventaire et les configurations.
4. Pour la découverte dans les VM, vérifiez les permissions de `GET /nodes/{node}/qemu/{vmid}/agent/network-get-interfaces` dans l’API de votre version : `VM.GuestAgent.Audit` sur les versions récentes, `VM.Monitor` sur les anciennes. Ce dernier accorde des capacités plus larges ; vous pouvez conserver uniquement les configurations et la saisie manuelle. Si un rôle complémentaire est nécessaire, attribuez-le à l’utilisateur et au jeton sur les VM concernées.

Le Guest Agent doit être installé et démarré dans la VM, et activé dans ses options Proxmox. Une indisponibilité de l’agent n’empêche pas la synchronisation des autres données.

Références : [authentification par jeton](https://pve.proxmox.com/pve-docs/chapter-pveum.html#pveum_tokens), [référence API Proxmox](https://pve.proxmox.com/pve-docs/api-viewer/), [permissions Guest Agent selon la version](https://docs.datadoghq.com/integrations/proxmox/).

## Découverte des adresses

- **Conteneurs LXC** : champs `ip` / `ip6` des interfaces `netN`.
- **VM QEMU** : champs Cloud-Init `ipconfigN`, complétés par les interfaces du QEMU Guest Agent dont la MAC correspond de façon unique à une carte `netN` configurée dans Proxmox, si la VM est démarrée.
- **Manuelles** : ajoutées séparément, conservées lors des synchronisations, migrations entre nœuds et disparitions de l’inventaire.

Les valeurs `dhcp`, `auto`, les passerelles et les MAC ne sont pas interprétées comme des IP de machine. Les adresses de boucle locale et de lien local retournées par l’agent sont ignorées. Une IP définie uniquement à l’intérieur d’une VM, sans agent, ne peut pas être découverte ici. Les conteneurs utilisant DHCP peuvent aussi nécessiter une saisie manuelle.

Les interfaces internes Docker, veth et autres réseaux virtuels non associés à une carte Proxmox sont exclus des IP découvertes, y compris dans les anciens relevés affichés. Aucun bloc IP privé n’est interdit : une vraie carte Proxmox en `172.24.x.x` reste visible. Une MAC absente ou ambiguë ne permet pas la découverte automatique de cette interface ; les IP de configuration et les saisies manuelles restent disponibles.

L’interface indique la source de chaque adresse. Les configurations déclarées peuvent différer de l’état effectif dans le système invité. Si toute la découverte d’une machine échoue, ses anciennes adresses sont conservées et signalées comme anciennes. Les machines absentes de la dernière liste restent accessibles via le filtre **Absentes du dernier relevé** ; une permission retirée peut également expliquer une absence.

## Fonctions

- Interface compacte, avec thème clair/sombre automatiquement calé sur le système, y compris si le réglage change pendant l’utilisation.
- Recherche par nom, VMID, adresse, nœud, bridge, tag ou notes.
- Filtres combinables par sous-réseau IPv4/IPv6, VLAN, tag Proxmox, nœud, type, machines sans IP, IP partagées et machines absentes.
- Affichage des interfaces, bridges, tags VLAN et trunks déclarés dans les configurations Proxmox.
- État des machines et date du dernier relevé.
- IPv4 / IPv6, plusieurs adresses par machine, notes libres.
- Signalement des IP partagées entre plusieurs machines présentes. Il s’agit de conflits **potentiels** : deux réseaux isolés peuvent légitimement utiliser la même IP.
- Tableau des réseaux découverts : sous-réseau, nœud, bridge, VLAN, association, machines concernées, IP uniques et sources.
- Exports CSV distincts pour les machines et les réseaux, selon les filtres sélectionnés.

Le tableau des réseaux est généré automatiquement à partir des adresses avec préfixe et des interfaces configurées. Il distingue chaque combinaison **sous-réseau / nœud / bridge / VLAN / association** ; le même nom de bridge sur deux nœuds n’est pas supposé désigner le même réseau physique. Cliquer sur un sous-réseau applique son filtre. Si vous combinez sous-réseau et VLAN, ils doivent correspondre à la même interface.

Les interfaces du Guest Agent sont reliées aux cartes Proxmox par leur MAC uniquement si la correspondance est unique. Une IP sur un trunk conserve un VLAN inconnu ; les VLAN autorisés du trunk apparaissent séparément, sans prétendre qu’une IP les utilise. « Sans tag explicite » signifie qu’aucun `tag` n’est défini sur la carte, sans déduire le VLAN natif du switch. La vérification porte sur les configurations des cartes des VM/LXC, pas sur les commutateurs physiques, les bridges de l’hôte ou leur connectivité.

Les IP manuelles n’ont pas d’interface ni de VLAN associés. Sans masque, elles sont classées sous « Préfixe inconnu » : aucun `/24`, `/32` ou `/128` n’est inventé. Les anciennes observations et les machines absentes sont exclues du récapitulatif réseau. Les adresses présentes dans plusieurs sources sont dédupliquées dans les compteurs d’un réseau.

Après une mise à jour, redémarrez `python3 app.py`, puis cliquez sur **Synchroniser** pour charger les nouvelles informations. La migration SQLite s’effectue au démarrage et conserve les adresses manuelles et les notes.

Les synchronisations sont lancées à la demande. L’application consulte uniquement l’API Proxmox en lecture et n’y modifie ni machine ni configuration réseau. Cette première version ne réserve pas de baux DHCP, ne scanne pas le réseau et ne gère pas de pools d’allocation de sous-réseaux.

## Cartographie graphique

La page **Cartographie** (`/map`) présente les machines dans des blocs **VLAN → sous-réseaux**, ou **sous-réseaux → VLAN**. Les adresses de configuration et du Guest Agent sont dédupliquées dans un même bloc. Les nœuds et bridges restent distingués : le même numéro de VLAN sur deux hôtes n’est pas considéré comme une preuve de connectivité physique.

- Recherche par nom, IP ou tag, filtres par nœud, VLAN et sous-réseau.
- Zoom avec les boutons ou la molette, déplacement par glisser, pincement à deux doigts sur écran tactile, bouton **Tout voir** et retour à 100 %.
- Clic sur une machine : détail des IP, interfaces, tags et publications DNS, puis lien vers sa ligne dans l’inventaire.
- Une VM présente dans plusieurs réseaux apparaît dans chaque groupe concerné. La sélection surligne toutes ses occurrences et les relie par un trait pointillé signifiant **même machine**, pas un lien réseau.
- Au clavier : Tab pour sélectionner une carte, Entrée/Espace pour ses détails, flèches pour déplacer la vue, `+`/`-` pour zoomer, `0` pour tout voir et Échap pour désélectionner.

Les machines sans réseau connu restent dans un groupe non déterminé. Les VLAN de trunk sont identifiés comme autorisés, sans supposer qu’une IP les utilise. Les machines absentes du relevé ne sont pas incluses. **Actualiser** recharge le dernier inventaire local ; **Synchroniser** lance un nouveau relevé Proxmox.

Les logos sont suggérés uniquement à partir du nom des machines (Grafana, Jellyfin, Home Assistant/HAOS, Docker, Technitium, GitLab, Portainer, etc.). Ce n’est pas une détection du logiciel installé. Les noms non reconnus utilisent une icône générique. Les 43 logos embarqués sont servis localement, sans appel externe depuis le navigateur ; ils proviennent de [Dashboard Icons](https://github.com/homarr-labs/dashboard-icons). Les attributions et la licence se trouvent dans `static/icons/NOTICE.md` et `static/icons/LICENSE`. Pour ajouter un service, compléter les règles `SERVICES` dans `static/topology.js` et ajouter son PNG dans `static/icons/`.

## Publier une machine dans Technitium DNS

1. Redémarrez l’application après la mise à jour. Cliquez sur **Connecter Technitium** (vue DNS ou Vue d’ensemble) : la page **Administration → Connexion Technitium** s’ouvre. Entrez l’URL de la console, par exemple `http://192.168.1.53:5380` ou votre URL HTTPS, et son jeton API.
2. Cliquez sur **Tester et enregistrer**. L’IPAM vérifie la connexion en lisant les zones visibles. La connexion est enregistrée uniquement si cette lecture réussit.
3. Dans la liste des machines, cliquez sur **DNS**. Choisissez une zone primaire existante, un nom d’hôte et l’adresse de la VM/LXC à publier. Avec plusieurs IP, le choix est explicite. Le type est déterminé automatiquement : **A** pour IPv4, **AAAA** pour IPv6.
4. Vérifiez le nom complet et l’IP dans l’aperçu, puis cliquez sur **Publier dans le DNS**. Exemple : `grafana` + `home.arpa` + `192.168.20.15` crée `grafana.home.arpa → 192.168.20.15`.

La zone doit être créée dans Technitium au préalable. Seules les zones primaires actives, non internes et non inverses sont proposées. Le jeton doit appartenir à un utilisateur ayant **View** sur la section **Zones**, ainsi que **View / Modify** sur les zones à utiliser, et **Delete** pour retirer les publications. Un jeton API dédié est préférable à une session de connexion temporaire. Référence : [API officielle Technitium](https://github.com/TechnitiumSoftware/DnsServer/blob/master/APIDOCS.md).

Le nom peut être relatif (`grafana`, `app.dev`), déjà complet dans la zone choisie, ou `@` pour la racine. Le TTL est configurable entre 30 et 86400 secondes (300 par défaut). Le même nom peut avoir un A et un AAAA, chacun avec son IP choisie.

La section **Enregistrements DNS** affiche le dernier résultat confirmé par l’API et sa date. Elle permet de changer l’adresse choisie ou le TTL, et de retirer une publication. Pour changer le nom, la zone ou la famille IPv4/IPv6, créez un nouvel enregistrement puis retirez l’ancien. Les adresses anciennes, les machines absentes et les IP non présentes dans l’inventaire ne peuvent pas être publiées.

Les enregistrements existants non gérés par cet IPAM et les alias en conflit ne sont pas écrasés. Les publications sont identifiées par un commentaire `pve-ipam:…` dans Technitium ; conservez ce commentaire pour permettre leur gestion. En cas de réponse réseau incertaine, le bouton de publication peut être réutilisé : l’application relit l’enregistrement avant d’agir, pour éviter de le créer en double. Un enregistrement dont le commentaire a été modifié hors de l’IPAM est conservé lors du retrait du lien local.

La synchronisation Proxmox ne modifie pas automatiquement le DNS : l’IP choisie reste fixe jusqu’à une nouvelle action de publication. Les machines supprimées ne provoquent pas de suppression DNS automatique. Aucun transfert de port ou certificat n’est créé. La confirmation signifie que le serveur a bien enregistré la publication ; les clients doivent utiliser ce DNS (ou une délégation adaptée), et leurs caches peuvent conserver l’ancienne réponse jusqu’à expiration du TTL.

### Synchroniser les enregistrements existants

Dans **DNS**, cliquez sur **Synchroniser le DNS**. Les enregistrements des zones accessibles (primaires, secondaires et forwarders, y compris les zones inverses, hors zones internes) sont conservés dans un relevé local. Le bouton ne modifie aucun enregistrement sur Technitium. La recherche porte sur le nom, l’IP, la valeur, la zone et la machine ; un filtre permet de choisir le type DNS. Les PTR sont masqués dans le tableau, mais restent créables via **Reverse DNS**. Le bouton **Liés à une machine** limite la vue aux enregistrements associés à une VM/LXC active de l’inventaire et du serveur courant.

Les A/AAAA sont associés aux machines par leurs IP actuelles. Si plusieurs machines partagent une IP, elles sont toutes affichées : cette correspondance ne garantit pas leur identité sur des réseaux isolés. Les noms associés apparaissent également dans l’inventaire et la cartographie. Dans le tableau global, les A/AAAA importés liés à une machine disposent du bouton **Modifier**. Les autres entrées restent en lecture seule. Depuis le bouton **DNS** d’une machine, les A/AAAA associés peuvent être consultés et leur IP/TTL modifiés explicitement. Les publications créées par cet IPAM gardent leurs boutons de gestion.

Une nouvelle synchronisation actualise le relevé et vérifie les publications gérées. Si une zone devient inaccessible, ses anciennes entrées restent visibles avec la mention **Ancien relevé** et un avertissement. La synchronisation DNS est indépendante de la synchronisation Proxmox.

### Créer un reverse DNS

Le bouton **Reverse DNS** d’un A/AAAA, publié depuis l’IPAM ou synchronisé depuis Technitium, permet de créer un PTR de son IP vers son nom. L’aperçu utilise la zone inverse primaire existante la plus proche. À défaut, il propose une zone IPv4 /24 ou IPv6 /64, modifiable : il s’agit d’une proposition administrative, pas du masque déduit de la VM. Cochez explicitement la création de zone pour continuer ; le jeton doit alors disposer de **Modify** sur la section **Zones**.

Un PTR existant non géré n’est pas remplacé. Le PTR créé est géré séparément : retirer ce PTR conserve le A/AAAA et la zone inverse. Si l’IP directe change ensuite, retirez l’ancien PTR dans Technitium et recréez-le sur la nouvelle IP. Les délégations inverses particulières, notamment RFC 2317, doivent être configurées dans Technitium.

Le jeton Technitium enregistré depuis l’interface est **chiffré au repos** dans la base SQLite locale (voir « Secrets chiffrés au repos ») ; il n’est jamais renvoyé par les API au navigateur. Une sauvegarde de la seule base ne contient donc que la version chiffrée. Utilisez HTTPS pour le transport lorsque disponible. La vérification TLS est active par défaut ; `TECHNITIUM_CA_FILE` permet de charger une autorité privée. La case de vérification peut être désactivée pour un laboratoire avec certificat autosigné.

Alternative : `TECHNITIUM_URL`, `TECHNITIUM_TOKEN` et `TECHNITIUM_VERIFY_TLS` dans `.env`. Une configuration enregistrée dans l’interface prend ensuite priorité sur ces valeurs. Changer de serveur ne déplace ni ne supprime les anciennes publications : elles sont affichées comme appartenant à un autre serveur et nécessitent de reconnecter leur serveur d’origine pour les gérer.

## Stockage et accès

Les données sont dans `data/ipam.sqlite3`, et la clé de chiffrement des secrets dans `data/secret.key` (voir « Secrets chiffrés au repos »). Pour sauvegarder, arrêtez l’application puis copiez ces fichiers — mais **conservez `secret.key` à part de la base**, sinon le chiffrement ne protège plus rien. `.env` contient le secret Proxmox ; il n’est jamais envoyé au navigateur et est ignoré par Git. Une base correspond à **un cluster** : utilisez une autre valeur `IPAM_DB` si vous changez de cluster, car les identifiants des machines pourraient se recouper.

La vérification TLS Proxmox est activée par défaut. Pour le certificat interne d’un cluster, copiez son autorité `/etc/pve/pve-root-ca.pem` sur la machine de l’application et renseignez `PROXMOX_CA_FILE`. L’URL doit correspondre au nom du certificat. `PROXMOX_VERIFY_TLS=false` est disponible pour un laboratoire, mais supprime la vérification de l’identité du serveur.

Par défaut, le service écoute uniquement sur `127.0.0.1:8080`. Pour un accès réseau, définissez `IPAM_HOST=0.0.0.0`. Placez alors le service **derrière un reverse proxy HTTPS** qui conserve l’en-tête `Host`, et définissez `IPAM_COOKIE_SECURE=true` : les cookies de session deviennent `Secure`, l’en-tête HSTS est émis, et identifiants comme données ne transitent plus en clair. L’authentification repose sur des comptes nominatifs et des sessions par cookie (voir « Comptes, rôles et connexion »), avec un journal d’audit des actions.

Variables supplémentaires : `IPAM_PORT` (défaut `8080`), `IPAM_DB` (chemin de la base), `IPAM_COOKIE_SECURE` (`true` derrière HTTPS), `IPAM_PUBLIC_URL` (URL publique, utile pour l’URL de redirection OIDC) et `IPAM_SECRET_KEY` (clé de chiffrement des secrets).

## Comptes, rôles et connexion

L’accès se fait par **comptes nominatifs**, avec mots de passe hachés (scrypt) et sessions par cookie `HttpOnly` / `SameSite=Strict`. Trois rôles :

- **Administrateur** : accès complet, dont la page Administration, la gestion des comptes et le journal.
- **Utilisateur** : lecture + écriture de l’inventaire et du DNS, accès à la connexion Technitium et à la planification ; pas de gestion des comptes ni du journal.
- **Lecture seule** : consultation uniquement, aucun bouton d’écriture, pas d’accès à la page Administration.

Au premier démarrage, un compte administrateur est créé : son mot de passe est affiché **une seule fois** dans la console (ou défini via `IPAM_PASSWORD`, avec changement imposé à la première connexion). Changer le rôle ou désactiver un compte **révoque immédiatement ses sessions** en cours.

Les actions sont enregistrées dans un **journal d’audit** (horodatage, utilisateur, rôle, action, cible, résultat, IP), consultable par un administrateur via le menu du compte → **Journal**. Les tentatives de connexion sont limitées par IP (anti-force brute), sur la connexion locale comme sur le SSO.

## SSO (OpenID Connect)

L’IPAM peut déléguer l’authentification à un fournisseur **OpenID Connect** (Keycloak, Authentik, Authelia…), avec mapping **groupe → rôle**. Le flux est **Authorization Code + PKCE (S256)** ; l’*ID token* est validé par signature **RSA (RS256/384/512)** contre le JWKS du fournisseur, plus les contrôles `iss` / `aud` / `azp` / `exp` / `nonce`, avec protection anti-rejeu par `state` à usage unique. Tout passe en HTTPS.

Configuration dans **Administration → Authentification SSO (OIDC)** (réservée aux administrateurs) :

1. Renseignez l’**émetteur** (issuer), l’**identifiant** et le **secret** client, et les scopes (`openid profile email` suffit en général).
2. Indiquez le **claim des groupes** (souvent `groups`) et associez un nom de groupe à chacun des trois rôles. Le rôle le plus privilégié gagne ; **aucun groupe correspondant ⇒ accès refusé**.
3. Déclarez chez le fournisseur l’**URL de redirection** affichée (`…/oidc/callback`) et, pour la déconnexion SSO, l’URL de post-déconnexion (`…/login`).

Les comptes provisionnés par SSO sont appariés sur l’identité stable `issuer+sub` (jamais sur le nom, donc pas de détournement d’un homonyme local) et leur rôle est resynchronisé à chaque connexion. Ils **ne peuvent pas** se connecter par mot de passe local. La déconnexion termine aussi la session chez le fournisseur. Si l’émetteur est derrière un WAF (ex. Cloudflare), l’IPAM s’annonce avec un User-Agent explicite pour éviter un blocage.

## Administration

Le menu du compte (en bas de la barre latérale, sur toutes les pages) ouvre la page **Administration**, qui regroupe la connexion **Technitium**, les **synchronisations automatiques**, et — pour les administrateurs — la gestion des **comptes** et le **SSO**. Le **Journal** d’audit y est également accessible. La barre latérale est identique sur toutes les vues, carte comprise.

## Secrets chiffrés au repos

Les secrets stockés (jeton Technitium, secret client OIDC) sont **chiffrés** dans la base (chiffrement authentifié HMAC-SHA256, *encrypt-then-MAC*, stdlib uniquement). La clé maître est tenue **hors de la base** : variable `IPAM_SECRET_KEY`, sinon un fichier `data/secret.key` généré automatiquement en `0600`. Une fuite de la seule base ne révèle donc aucun secret. **Sauvegardez la clé séparément** : sans elle, les secrets chiffrés deviennent illisibles (il suffirait alors de ressaisir jeton et secret). L’ancien format en clair est relu de façon transparente puis rechiffré au prochain enregistrement.

Autres protections : en-têtes de sécurité (CSP restrictive, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, COOP, Permissions-Policy, HSTS en mode `Secure`), protection CSRF (vérification de l’origine), et plafonnement de la taille des réponses du fournisseur OIDC.

## Déploiement avec Docker

Une image minimale est fournie (`Dockerfile`, base `python:3.12-slim`, **aucun `pip install`**, utilisateur non-root). Les données persistantes (base chiffrée + `secret.key`) vivent dans le volume `/app/data`.

```sh
docker build -t pveipam .
```

```sh
docker run -d --name pveipam -p 8080:8080 \
  -v pveipam-data:/app/data \
  -e IPAM_COOKIE_SECURE=true \
  -e IPAM_PUBLIC_URL=https://ipam.example.org \
  pveipam
```

Placez le conteneur derrière un reverse proxy HTTPS. Les variables Proxmox et Technitium (`PROXMOX_URL`, jeton, etc.) se passent avec `-e` ou un `--env-file`. Pensez à **sauvegarder le volume** `/app/data`, et à garder `secret.key` hors de la même sauvegarde que la base.

## Validation

```sh
python3 -m unittest discover -s tests -v
node --check static/app.js
node --test tests/inventory.test.cjs
node --test tests/topology.test.cjs
```

Les tests utilisent des API Proxmox et Technitium simulées et des serveurs HTTP locaux : extraction des IP, absence d’agent, conservation des saisies, migration, disparition, échec de synchronisation, validation des adresses, authentification et contrôle de l’origine. Ils couvrent aussi les VLAN, trunks, associations par MAC, calculs IPv4/IPv6, migration de l’ancien schéma et filtres combinés. Les tests DNS vérifient le choix d’IP, les A/AAAA, les conflits, les reprises après erreur réseau, le retrait des seuls enregistrements gérés, les changements de serveur et l’absence de secrets dans les réponses. S’y ajoutent les comptes et rôles (hachage, sessions, révocation au changement de rôle, protection du dernier administrateur), le SSO OIDC (validation de signature contre le JWKS, rejets falsification / audience / nonce / expiration, mapping de rôles, provisioning, flux à usage unique, déconnexion, refus du mot de passe local pour un compte SSO) et le chiffrement des secrets au repos (aller-retour, détection d’altération, relecture de l’ancien format). Node est nécessaire uniquement pour les tests JavaScript, pas pour lancer l’application.

Les logos sont affichés dans l’inventaire et la cartographie. Ils sont déduits du nom ou des tags Proxmox ; à défaut, le type d’OS configuré dans Proxmox peut fournir un logo (Debian, Ubuntu, Alpine, Linux ou Windows). Le type générique Linux ne permet pas de déduire une distribution. Une nouvelle synchronisation Proxmox charge ce champ après redémarrage du serveur.

## Navigation, thème et langue

La barre latérale donne accès aux vues **Vue d’ensemble**, **Machines**, **Réseaux**, **Découverte**, **DNS** et **Cartographie**. Les filtres d’inventaire sont conservés entre Machines et Réseaux. Les grandes listes défilent dans leur tableau avec les en-têtes visibles.

Le **menu du compte**, en bas de la barre latérale, permet de choisir **Système / Clair / Sombre** et **Français / English**, et donne accès à la page Administration, au Journal, au changement de mot de passe et à la déconnexion. Ces préférences sont mémorisées dans le navigateur et partagées entre l’inventaire et la cartographie. Le mode Système suit aussi les changements du système pendant l’utilisation. Les noms, notes et données saisis ne sont pas traduits.

### Menu DNS d’une machine

Le bouton **DNS** ouvre les domaines A/AAAA déjà associés à la machine. **Consulter / modifier** sélectionne une entrée et préremplit son nom, sa zone, son IP et son TTL. **Nouveau domaine** ouvre un formulaire vierge. La zone et la famille IP restent fixes lors d’une modification ; le nom peut être renommé dans la même zone ; l’IP se choisit parmi les adresses actuelles de la machine.

Les enregistrements importés peuvent être modifiés dans une zone primaire accessible, sans changer leur commentaire ni les adopter comme publications IPAM. Une relecture refuse une entrée modifiée depuis le relevé ou un nom possédant plusieurs valeurs du même type. Synchronisez à nouveau après une erreur réseau incertaine.

Le bouton **Créer le PTR** du menu utilise l’enregistrement actuellement sauvegardé, pas les modifications du formulaire qui n’ont pas encore été enregistrées. Il ouvre l’aperçu inverse et permet de créer la zone si nécessaire.

À la création ou modification d’un domaine, cochez **Créer le PTR** pour enchaîner la publication directe et inverse sans revenir au tableau. Si une zone inverse existe, le PTR est créé automatiquement. Sinon, l’aperçu s’ouvre pour confirmer la création de zone. Une erreur ou une annulation du PTR conserve le domaine déjà publié ; le formulaire inverse permet de réessayer.

### État DNS/PTR par machine

L’inventaire affiche un bouton **DNS / PTR conformes**, **DNS à corriger** ou **DNS à vérifier**. Le menu de la machine et le tableau DNS détaillent la correspondance de l’IP et du PTR. Le filtre **À vérifier / corriger** isole les domaines non conformes ou encore inconnus. Les PTR restent masqués comme lignes du tableau.

Les contrôles comparent le relevé Technitium et les publications confirmées aux IP actuelles de l’inventaire ; ils ne testent ni la résolution depuis les clients ni les caches DNS. Une absence de PTR n’est annoncée qu’après un relevé complet des zones visibles. Sans relevé ou en cas d’échec partiel, elle reste à vérifier. Les entrées importées sont associées par IP : une ancienne IP qui ne correspond plus à aucune machine devient non associée.

Pour corriger une adresse, utilisez **Modifier**. Pour un PTR manquant, utilisez **Créer le PTR / Reverse DNS**. Les PTR incohérents affichent leur cible et un lien **Corriger le PTR dans Technitium**, pour examiner le conflit avant de remplacer un enregistrement existant. Après correction externe, utilisez **Synchroniser le DNS**.

## Synchronisations automatiques

Ouvrez la page **Administration** (menu du compte) → **Synchronisations automatiques**. Proxmox et Technitium ont chacun un intervalle de **1 à 10080 minutes** ; **0** désactive la tâche. Les deux sont désactivés par défaut. Les réglages sont conservés dans SQLite. Une tâche activée sans relevé antérieur démarre rapidement ; après redémarrage, une tâche en retard est relancée. L’application doit rester lancée, le navigateur peut être fermé.

La fenêtre affiche la dernière tentative, le dernier succès complet, la prochaine échéance, les erreurs et les avertissements. Un relevé partiel conserve la date du précédent succès complet. Les synchronisations manuelles utilisent le même suivi. Une même tâche ne s’exécute pas en double ; Proxmox et Technitium peuvent travailler indépendamment. Les tâches automatiques utilisent les connexions configurées et ne publient ni ne modifient de DNS. L’interface vérifie leur état toutes les 10 secondes quand elle est visible et recharge l’inventaire après une exécution terminée, sauf pendant la saisie dans une fenêtre.

## Adresses connues, réservées et non recensées

Dans **Réseaux**, cliquez sur l’**adresse du sous-réseau** dans une ligne, ou sur **Explorer les IP**. Sélectionnez le sous-réseau et son contexte (nœud, bridge, VLAN/association). La vue repose sur tout l’inventaire courant, indépendamment des filtres d’affichage de la liste des machines.

- **Connue** : adresse d’une machine présente dans ce contexte, ou observée dans les DNS A/AAAA actifs. Un nom DNS seul ne permet pas de confirmer son VLAN : ces indices sont signalés séparément.
- **Réservée** : réservation locale avec un libellé, conservée dans SQLite. Elle n’écrit ni configuration Proxmox ni bail DHCP. Les réservations restent accessibles même si le réseau disparaît du dernier relevé.
- **Non recensée** : absente de ces sources et des réservations ; ce n’est pas une garantie qu’elle est libre. Aucun ping ni scan réseau n’est effectué.
- **Adresse réseau / spéciale** : adresses réseau/broadcast IPv4 hors /31-/32, ou adresse subnet-router anycast IPv6 hors /127-/128.

La vue propose des filtres, une pagination de 64 adresses et un accès direct par IP. Les préfixes IPv6 sont parcourus par pages, sans énumérer tout le réseau. Les totaux très grands restent exacts. Les réservations d’un même CIDR sont séparées selon leur contexte ; les préfixes inconnus ne créent pas de plage inventée. Si une IP réservée est découverte ensuite, les deux informations sont affichées et signalées ensemble (les compteurs connue/réservée peuvent donc se recouper).

Pour réserver, choisissez une adresse non recensée, donnez un libellé et cliquez sur **Réserver**. Vous pouvez modifier le libellé ou **Libérer la réservation** ; cela ne supprime aucune adresse de VM ni aucun DNS. Les adresses déjà connues, hors plage ou spéciales ne peuvent pas recevoir une nouvelle réservation.
