/* Shared display preferences and UI translations. Inventory values remain unchanged. */
(() => {
  const read = (key, fallback) => { try { return localStorage.getItem(key) || fallback; } catch { return fallback; } };
  const save = (key, value) => { try { localStorage.setItem(key,value); } catch { /* Private storage may be unavailable. */ } };
  let language = read('ipam-language','fr');
  if (!['fr','en'].includes(language)) language='fr';
  let theme = read('ipam-theme','system');
  if (!['system','light','dark'].includes(theme)) theme='system';
  const media = matchMedia('(prefers-color-scheme: dark)');
  const applyTheme = () => document.documentElement.dataset.theme = theme === 'system' ? media.matches ? 'dark' : 'light' : theme;
  applyTheme(); media.addEventListener('change',applyTheme);
  document.documentElement.lang=language;
  const dictionary = Object.fromEntries(`
Thème|Theme
Langue|Language
Système|System
Clair|Light
Sombre|Dark
Cartographie|Map
Réseaux|Networks
Inventaire réseau|Network inventory
Cartographie réseau|Network map
Aucune synchronisation|Not synced yet
Synchroniser|Sync
Synchronisation…|Syncing…
Adresses IP uniques|Unique IP addresses
Sans adresse IP|No IP address
IP partagées|Shared IPs
Rechercher|Search
Rechercher une machine, une IP, un tag…|Search machines, IPs, tags…
Effacer les filtres|Clear filters
Nœud|Node
Tous les nœuds|All nodes
Toutes les machines|All machines
Conteneurs LXC|LXC containers
Absentes du relevé|Missing from inventory
Sous-réseau|Subnet
Tous les sous-réseaux|All subnets
Tous les VLAN|All VLANs
Tag Proxmox|Proxmox tag
Tous les tags|All tags
Exporter CSV|Export CSV
Adresses IP|IP addresses
État|Status
Aucune machine|No machines
Aucune machine dans cette vue|No machines in this view
Modifiez les filtres pour élargir la recherche.|Change the filters to broaden your search.
Lancez une synchronisation pour charger l’inventaire Proxmox.|Sync to load your Proxmox inventory.
Réseaux découverts|Discovered networks
Récapitulatif des machines présentes, selon les filtres ci-dessus.|Current machines, grouped using the filters above.
Nœud / bridge|Node / bridge
Association|Mapping
IP uniques|Unique IPs
Aucun réseau dans cette vue|No networks in this view
Synchronisez les configurations ou ajoutez une adresse avec son préfixe, par exemple 192.168.10.5/24.|Sync configurations or add an address with its prefix, such as 192.168.10.5/24.
Un trunk indique les VLAN autorisés, pas leur utilisation effective. Une adresse sans masque conserve un préfixe inconnu. Les données anciennes sont exclues de ce tableau.|A trunk lists allowed VLANs, not actual usage. Addresses without a mask retain an unknown prefix. Stale data is excluded.
Enregistrements DNS|DNS records
Technitium DNS · non configuré|Technitium DNS · not configured
Connecter Technitium|Connect Technitium
Paramètres Technitium|Technitium settings
Synchroniser le DNS|Sync DNS
Nom, IP, zone ou machine…|Name, IP, zone or machine…
Tous les types|All types
Liés à une machine|Linked to a machine
Nom DNS|DNS name
Adresse / valeur|Address / value
Dernier résultat|Last result
Aucun enregistrement affiché|No records to display
Synchronisez Technitium pour récupérer ses enregistrements, ou publiez un nom depuis une machine.|Sync Technitium to retrieve its records, or publish a name from a machine.
Le nom sera résolu par les clients qui utilisent ce serveur DNS. Publier un nom ne crée ni accès Internet, ni redirection de port, ni certificat HTTPS.|Clients using this DNS server can resolve the name. Publishing a name does not create Internet access, port forwarding or an HTTPS certificate.
Les modifications manuelles sont conservées dans l’IPAM. Elles ne changent pas la configuration Proxmox.|Manual changes are saved in the IPAM. They do not change the Proxmox configuration.
Modifier la machine|Edit machine
Modifier|Edit
Fermer|Close
Adresses IP manuelles|Manual IP addresses
Une IP par ligne. Ajoutez le préfixe pour l’inclure dans un sous-réseau. Le VLAN d’une adresse manuelle reste inconnu.|One IP per line. Include its prefix to assign a subnet. The VLAN of a manual address remains unknown.
Usage, réservation DHCP…|Purpose, DHCP reservation…
Annuler|Cancel
Enregistrer|Save
Connexion Technitium|Technitium connection
L’adresse de la console Technitium et un jeton API donnent accès aux zones autorisées.|The Technitium console URL and an API token grant access to authorized zones.
Adresse du serveur|Server URL
Jeton API|API token
Votre jeton Technitium|Your Technitium token
Le jeton est conservé côté serveur.|The token is stored on the server.
Vérifier le certificat HTTPS|Verify HTTPS certificate
Utilisez HTTPS si disponible. La vérification du certificat ne concerne que les adresses HTTPS.|Use HTTPS when available. Certificate verification only applies to HTTPS URLs.
Tester et enregistrer|Test and save
Publier un nom DNS|Publish a DNS name
Nom de l’hôte|Hostname
Zone DNS|DNS zone
Chargement…|Loading…
Exemple : grafana + home.arpa donne grafana.home.arpa. Utilisez @ pour la racine de la zone.|Example: grafana + home.arpa becomes grafana.home.arpa. Use @ for the zone apex.
Adresse de la machine|Machine address
Choisir une adresse IP|Choose an IP address
Seules les adresses actuelles de la machine sont proposées. IPv4 crée un A ; IPv6 crée un AAAA.|Only current machine addresses are listed. IPv4 creates an A record; IPv6 creates an AAAA record.
TTL (secondes)|TTL (seconds)
Choisissez un nom, une zone et une adresse.|Choose a name, zone and address.
Recharger les zones|Reload zones
Publier dans le DNS|Publish DNS record
Créer le reverse DNS|Create reverse DNS
Vérification de la zone inverse…|Checking reverse zone…
Zone inverse|Reverse zone
Créer cette zone inverse dans Technitium|Create this reverse zone in Technitium
Le PTR associe l’IP au nom DNS. Il est indépendant du A/AAAA : si l’IP change ensuite, retirez l’ancien PTR et recréez-le.|The PTR maps an IP to a DNS name. It is independent of the A/AAAA record: if the IP changes, remove the old PTR and create a new one.
Créer le PTR|Create PTR
Actualiser|Refresh
Machine, adresse IP, tag…|Machine, IP address, tag…
Regrouper par|Group by
VLAN → sous-réseaux|VLAN → subnets
Sous-réseaux → VLAN|Subnets → VLAN
Effacer|Clear
Tout voir|Fit all
Lire à 100 %|View at 100%
En marche|Running
Arrêtée|Stopped
Même machine sur plusieurs réseaux|Same machine on multiple networks
Glisser pour déplacer · molette pour zoomer|Drag to pan · scroll to zoom
Machine sélectionnée|Selected machine
Explorez votre infrastructure|Explore your infrastructure
Cliquez sur une machine pour voir ses adresses, ses interfaces et son nom DNS.|Select a machine to see its addresses, interfaces and DNS names.
Vue logique issue des configurations Proxmox. Les regroupements par VLAN n’impliquent pas une connexion physique entre les nœuds. Les logos sont suggérés d’après le nom des machines.|Logical view based on Proxmox configurations. VLAN groups do not imply physical connections between nodes. Logos are suggested from machine names.
Modifiez les filtres ou synchronisez l’inventaire.|Change filters or sync the inventory.
Préfixe inconnu|Unknown prefix
Inconnu|Unknown
Sans tag explicite|No explicit tag
Interface configurée|Configured interface
Trunk déclaré|Configured trunk
IP sur trunk · VLAN inconnu|IP on trunk · unknown VLAN
Interface non associée|Unmapped interface
Non renseigné|Not specified
Aucune adresse|No address
Dernière configuration connue|Last known configuration
Absente|Missing
Non associé|Unmapped
Lecture seule|Read-only
Ancien relevé|Stale snapshot
Désactivé|Disabled
Synchronisé|Synced
Autre serveur|Other server
Publication confirmée|Publication confirmed
À vérifier|Needs verification
Erreur · à vérifier|Error · needs verification
Retirer|Remove
Aucun relevé DNS|No DNS snapshot
Laisser vide pour conserver le jeton|Leave blank to keep the token
Un jeton est déjà enregistré. Laissez ce champ vide pour le conserver sur le même serveur.|A token is already saved. Leave this blank to keep it for the same server.
Le jeton est conservé côté serveur et n’est jamais renvoyé au navigateur.|The token is stored on the server and is never returned to the browser.
Choisir une zone|Choose a zone
Modifier la publication DNS|Edit DNS record
Chargement des zones…|Loading zones…
Mettre à jour le DNS|Update DNS record
Choisissez une zone et une adresse IP.|Choose a zone and IP address.
Zone inverse existante. Le PTR sera ajouté sans remplacer les autres enregistrements.|Existing reverse zone. The PTR will be added without replacing other records.
Connexion Proxmox à configurer|Proxmox connection needs configuration
Adresses et notes enregistrées.|Addresses and notes saved.
Identifiant|Identifier
Dans la vue|In this view
Aucune adresse connue|No known address
Interfaces Proxmox|Proxmox interfaces
Publications DNS|DNS records
Ouvrir dans l’inventaire|Open in inventory
VLAN non déterminé|Unknown VLAN
Sans tag VLAN|No VLAN tag
Sous-réseau non déterminé|Unknown subnet
Trunk autorisé|Allowed trunk
IP sur trunk|IP on trunk
Conteneur LXC|LXC container
Machine virtuelle|Virtual machine
Inventaire indisponible|Inventory unavailable
Dézoomer|Zoom out
Zoomer|Zoom in
Désélectionner la machine|Clear machine selection
`.trim().split('\n').map(line=>line.split('|')));
  Object.assign(dictionary, {
    'Planification':'Schedule',
    'Synchronisations automatiques':'Automatic synchronization',
    'Les tâches s’exécutent tant que l’application est lancée, même sans navigateur ouvert. 0 désactive la synchronisation automatique.':'Tasks run while the application is running, even with no browser open. Set 0 to disable automatic synchronization.',
    'Proxmox — intervalle en minutes':'Proxmox — interval in minutes',
    'Technitium — intervalle en minutes':'Technitium — interval in minutes',
    'La synchronisation DNS est en lecture seule. Les erreurs et relevés partiels ne remplacent pas la date du dernier succès complet.':'DNS synchronization is read-only. Errors and partial results do not replace the last full success date.',
    'Dernier succès complet':'Last full success',
    'Dernière tentative':'Last attempt',
    'Prochaine exécution':'Next run',
    'Dès activation':'When enabled',
    'Désactivée':'Disabled',
    'Synchronisation en cours…':'Synchronization running…',
    'Synchronisation à vérifier — consultez Planification.':'Synchronization needs attention — open Schedule.',
    'Planification enregistrée.':'Schedule saved.',
    'État des synchronisations indisponible.':'Synchronization status unavailable.',
    'Explorer les IP':'Explore IPs',
    'Adresses':'Addresses',
    'Adresses du sous-réseau':'Subnet addresses',
    'Non recensée ne signifie pas libre. Aucun scan réseau n’est effectué. Les indices DNS ne confirment pas le VLAN. Les réservations sont locales à l’IPAM.':'Unrecorded does not mean available. No network scans are performed. DNS hints do not confirm the VLAN. Reservations are local to the IPAM.',
    'Sous-réseau / contexte':'Subnet / context',
    'Afficher':'Show',
    'Toutes les adresses':'All addresses',
    'Connues':'Known',
    'Réservées':'Reserved',
    'Non recensées':'Unrecorded',
    'Aller à l’adresse':'Jump to address',
    'Adresse IP':'IP address',
    'Machine / DNS':'Machine / DNS',
    'Réservation':'Reservation',
    'Précédent':'Previous',
    'Suivant':'Next',
    '64 adresses maximum par page':'Up to 64 addresses per page',
    'Réserver une adresse':'Reserve an address',
    'Libellé':'Label',
    'Réserver':'Reserve',
    'Vérifiez l’utilisation réelle de l’adresse avant de la réserver.':'Check actual address usage before reserving it.',
    'Connue':'Known',
    'Réservée':'Reserved',
    'Non recensée':'Unrecorded',
    'Adresse réseau / spéciale':'Network / special address',
    'Réservation et adresse recensée':'Reserved and observed address',
    'DNS — réseau non confirmé':'DNS — network unconfirmed',
    'Libérer la réservation':'Release reservation',
    'Aucun sous-réseau connu. Synchronisez Proxmox.':'No known subnets. Sync Proxmox.',
    'Intervalle invalide : 0 pour désactiver, ou 1 à 10080 minutes.':'Invalid interval: use 0 to disable, or 1 to 10080 minutes.',
    'Adresse déjà recensée. Choisissez une autre IP.':'Address already recorded. Choose another IP.',
    'Indiquez un libellé de réservation (200 caractères maximum).':'Enter a reservation label (up to 200 characters).',
    'Adresse hors du sous-réseau ou réservée au réseau.':'Address outside the subnet or reserved for network use.',
    'L’adresse de départ est hors du sous-réseau.':'The starting address is outside the subnet.',
    'Sous-réseau absent du relevé. Rechargez les réseaux.':'Subnet not in the snapshot. Reload networks.',
    'Adresse de départ invalide.':'Invalid starting address.',
    'Adresse IP invalide.':'Invalid IP address.',
    'Corriger le PTR dans Technitium':'Fix PTR in Technitium',
    'IP conforme':'IP matches',
    'DNS à vérifier':'DNS needs checking',
    'DNS désactivé':'DNS disabled',
    'Sans machine associée':'No linked machine',
    'IP différente de la machine':'IP does not match machine',
    'IP partagée entre machines':'IP shared across machines',
    'PTR conforme':'PTR matches',
    'PTR à vérifier':'PTR needs checking',
    'PTR manquant':'Missing PTR',
    'PTR incohérent':'PTR mismatch',
    'PTR désactivé':'PTR disabled',
    'DNS / PTR conformes':'DNS / PTR match',
    'DNS à corriger':'DNS needs attention',
    'Aucun DNS associé':'No linked DNS',
    'À vérifier / corriger':'Needs attention',
    'État basé sur le dernier relevé Technitium et les IP actuelles de l’inventaire. Synchronisez le DNS pour actualiser.':'Status based on the last Technitium snapshot and current inventory IPs. Sync DNS to refresh.',
    'Le domaine est enregistré en premier, puis son reverse DNS. Si la zone inverse manque, son aperçu s’ouvre automatiquement.':'The domain is saved first, followed by its reverse DNS. If the reverse zone is missing, its preview opens automatically.',
    'Nouveau domaine':'New domain',
    'Utilise le domaine et l’IP enregistrés dans le DNS, avant les modifications non enregistrées.':'Uses the domain and IP currently saved in DNS, before any unsaved changes.',
    'Consulter / modifier':'View / edit',
    'Enregistrement DNS mis à jour.':'DNS record updated.',
    'Conservez la famille IP et un TTL entre 30 et 86400 secondes.':'Keep the same IP family and a TTL between 30 and 86400 seconds.',
    'Le DNS a changé ou possède plusieurs valeurs. Synchronisez avant de modifier.':'The DNS record changed or has multiple values. Sync before editing.',
    'Retirer la publication DNS gérée par l’IPAM ?':'Remove the DNS record managed by this IPAM?',
    'Connexion enregistrée.':'Connection saved.',
    'Erreur de connexion.':'Connection error.',
    'Aucune zone primaire active accessible. Créez la zone dans Technitium ou vérifiez les permissions du jeton.':'No accessible active primary zone. Create a zone in Technitium or check token permissions.',
    'La zone de cet enregistrement n’est plus disponible.':'The zone for this record is no longer available.',
    'Cette machine n’est plus présente dans l’inventaire.':'This machine is no longer in the inventory.',
    'Aucune IP actuelle disponible. Complétez les adresses de cette machine avant de publier.':'No current IP available. Add an address to this machine before publishing.',
    'Redémarrez l’application pour activer Technitium DNS.':'Restart the application to enable Technitium DNS.',
    'Redémarrez l’application, puis synchronisez pour charger les tags, VLAN et sous-réseaux.':'Restart the application, then sync to load tags, VLANs and subnets.',
    'Redémarrez l’application, puis synchronisez pour renseigner les sous-réseaux et VLAN.':'Restart the application, then sync to load subnets and VLANs.',
    'Impossible de charger l’inventaire.':'Unable to load the inventory.',
    'Chargement de l’inventaire…':'Loading inventory…',
    'Aucune synchronisation · lancez un premier relevé':'Not synced yet · run your first sync',
    'Une IP partagée peut être légitime sur des réseaux isolés.':'Shared IPs can be valid on isolated networks.',
    'Absente du relevé':'Missing from inventory',
    'Partagée':'Shared',
    'Type DNS':'DNS type',
    'Rechercher un enregistrement DNS':'Search DNS records',
    'Tableau des machines':'Machine table',
    'Tableau des réseaux':'Network table',
    'Filtres communs aux tableaux':'Shared table filters',
    'Totaux du cluster':'Cluster totals',
    'Filtres de la cartographie':'Map filters',
    'Vue graphique':'Graphical view',
    'Détails de la machine sélectionnée':'Selected machine details',
    'PVE IPAM, accueil':'PVE IPAM, home',
    'Copiez':'Copy',
    'vers':'to',
    ', renseignez l’URL et le jeton API, puis redémarrez l’application.':', enter the URL and API token, then restart the application.',
    'Carte logique des machines et de leurs réseaux. Glissez pour déplacer la carte. Utilisez les boutons pour zoomer et cliquez sur une machine pour voir ses détails.':'Logical map of machines and networks. Drag to pan, use the buttons to zoom and select a machine to view its details.',
    // Journal d'audit
    'Journal d’audit':'Audit log',
    'Administration':'Administration',
    'Comptes utilisateurs':'User accounts',
    'Nouveau compte':'New account',
    'Mon mot de passe':'My password',
    'Compte SSO : le mot de passe est géré par le fournisseur d’identité.':'SSO account: the password is managed by the identity provider.',
    'Ouvrir les adresses de ce sous-réseau':'Open this subnet’s addresses',
    'à redémarrer':'restart required',
    'Authentification SSO (OIDC)':'SSO authentication (OIDC)',
    'Activer la connexion SSO':'Enable SSO login',
    'Secret client':'Client secret',
    'Identifiant client':'Client ID',
    'Émetteur (issuer)':'Issuer',
    'Groupes → rôles':'Groups → roles',
    'Groupe administrateur':'Administrator group',
    'Groupe utilisateur':'User group',
    'Groupe lecture seule':'Read-only group',
    'Claim des groupes':'Groups claim',
    'Claim de l’identifiant':'Username claim',
    'URL de base de l’IPAM (optionnel)':'IPAM base URL (optional)',
    'désactivé':'disabled',
    'activé':'enabled',
    'incomplet':'incomplete',
    'Connexion SSO':'SSO login',
    'Actions qui modifient l’état (comptes, réservations, DNS, synchronisations, connexions). Les mots de passe et jetons ne sont jamais enregistrés.':'State-changing actions (accounts, reservations, DNS, synchronizations, logins). Passwords and tokens are never stored.',
    'Utilisateur':'User',
    'Cible':'Target',
    'Résultat':'Result',
    'Détail':'Detail',
    'Charger plus':'Load more',
    'Aucune entrée pour le moment.':'No entries yet.',
    'Administrateur':'Administrator',
    'Connexion':'Login',
    'Déconnexion':'Logout',
    'Mot de passe (soi)':'Password (self)',
    'Création de compte':'Account created',
    'Modification de compte':'Account modified',
    'Réinit. mot de passe':'Password reset',
    'Suppression de compte':'Account deleted',
    'Synchronisation Proxmox':'Proxmox sync',
    'Réglages de synchro':'Sync settings',
    'Réservation d’IP':'IP reservation',
    'Libération d’IP':'IP release',
    'Réglages DNS':'DNS settings',
    'Publication DNS':'DNS publish',
    'Suppression DNS':'DNS delete',
    'DNS inverse':'Reverse DNS',
    'Synchronisation DNS':'DNS sync',
    'MàJ DNS externe':'External DNS update',
    'Adresses manuelles':'Manual addresses',
    'Scan réseau':'Network scan',
    'Nommage d’IP':'IP naming',
    'échec':'failed',
    'refusé':'denied',
    'erreur':'error',
    'bloqué':'blocked',
    // Découverte réseau
    'Découverte réseau':'Network discovery',
    'Scan actif d’un sous-réseau : l’IPAM envoie un ping (puis une sonde TCP) à chaque adresse pour repérer les hôtes vivants. À n’utiliser que sur vos propres réseaux. IPv4 uniquement, 512 hôtes maximum par scan. Les hôtes dont le reverse DNS résout sont nommés automatiquement (sans écraser un nom déjà posé).':'Active scan of a subnet: the IPAM pings (then TCP-probes) each address to find live hosts. Use only on your own networks. IPv4 only, up to 512 hosts per scan. Hosts whose reverse DNS resolves are named automatically (without overwriting a name you already set).',
    'Lancer le scan':'Start scan',
    'Vivant via':'Alive via',
    'Statut':'Status',
    'connue':'known',
    'inconnue':'unknown',
    'Aucun hôte vivant détecté dans ce sous-réseau.':'No live hosts found in this subnet.',
    'Lancez un scan pour détecter les hôtes vivants.':'Run a scan to detect live hosts.',
    'Aucun sous-réseau IPv4 détecté':'No IPv4 subnet detected',
    'Le scan ne prend en charge que l’IPv4.':'Scanning only supports IPv4.',
    'Sous-réseau invalide.':'Invalid subnet.',
    'Sous-réseau sans hôte à scanner.':'Subnet has no hosts to scan.',
    'Nommer':'Name',
    'Publie un enregistrement A/AAAA dans Technitium pour cette adresse, sans la rattacher à une machine Proxmox. Pensez à la nommer (réserver) d’abord pour la suivre dans l’IPAM.':'Publishes an A/AAAA record in Technitium for this address, without linking it to a Proxmox machine. Consider naming (reserving) it first to track it in the IPAM.',
    'Créer aussi le reverse DNS (PTR)':'Also create reverse DNS (PTR)',
    'Aucune zone — connectez Technitium':'No zone — connect Technitium',
    'Indiquez un libellé (200 caractères maximum).':'Enter a label (up to 200 characters).',
    // Refonte UI : barre latérale et vue d'ensemble
    'Vue d’ensemble':'Overview',
    'Découverte':'Discovery',
    'Journal':'Log',
    'Machines actives':'Active machines',
    'Sous-réseaux':'Subnets',
    'découverts':'discovered',
    'à vérifier':'to review',
    'Hôtes inconnus':'Unknown hosts',
    'via la découverte':'via discovery',
    'aucun scan effectué':'no scan run yet',
    'DNS Technitium':'Technitium DNS',
    'non configuré':'not configured',
    'enregistrement(s)':'record(s)',
    'à réactiver':'to re-enable',
    'dans l’inventaire':'in the inventory',
    'Afficher les détails':'Show details',
    'Masquer les détails':'Hide details',
    'Actions rapides':'Quick actions',
    'Synchroniser Proxmox':'Sync Proxmox',
    'Lancer une découverte':'Run a discovery',
    'Ouvrir la cartographie':'Open the map',
    'Hôtes vivants d’un sous-réseau, y compris ceux absents de Proxmox.':'Live hosts on a subnet, including those missing from Proxmox.',
    'Actions qui modifient l’état. Les mots de passe et jetons ne sont jamais enregistrés.':'Actions that change state. Passwords and tokens are never recorded.'
  });
  function english(text) {
    const trimmed=text.trim();
    if (dictionary[trimmed]) return text.replace(trimmed,dictionary[trimmed]);
    // Dynamic status messages and counters, not inventory data.
    return text.replace(/Aucune zone inverse visible\. Proposition (\/\d+), modifiable selon ton plan DNS\. La création nécessite le droit Modify sur la section Zones\./g, 'No reverse zone found. Suggested $1 zone; adjust it to your DNS plan. Creating it requires Modify permission on Zones.').replace(/Reverse DNS publié :/g,'Reverse DNS published:').replace(/publié dans Technitium/g,'published in Technitium').replace(/(\d+) enregistrement\(s\) DNS relevé\(s\) dans (\d+) zone\(s\)\./g,'$1 DNS records retrieved from $2 zones.').replace(/Dernier relevé DNS :/g,'Last DNS sync:').replace(/Relevé du /g,'Snapshot: ')
      .replace(/(\d+) réseau(x)?/g,'$1 networks').replace(/(\d+) groupe(s)?/g,'$1 groups')
      .replace(/(\d+) emplacement(s)?/g,'$1 locations').replace(/ · ancienne/g,' · stale')
      .replace(/(\d+) hôte\(s\) vivant\(s\), dont (\d+) inconnu\(s\) de l’inventaire · scan du /g,'$1 live host(s), $2 unknown to the inventory · scan from ')
      .replace(/Scan de (.+?) en cours… \(cela peut prendre quelques secondes\)/g,'Scanning $1… (this may take a few seconds)')
      .replace(/Sous-réseau trop grand \((\d+) hôtes, maximum (\d+)\)\. Choisissez un préfixe plus précis\./g,'Subnet too large ($1 hosts, maximum $2). Choose a more specific prefix.')
      .replace(/^(\d+) au total$/,'$1 total')
      .replace(/^sur (\d+) sous-réseau\(x\) scanné\(s\)$/,'on $1 subnet(s) scanned')
      .replace(/^connecté · /,'connected · ');
  }
  window.IPAMLocale={get language(){return language;}, t:text=>language==='en'?english(String(text)):String(text)};
  const texts = new WeakMap(), attributes = new WeakMap();
  const protectedSelector='script,style,code,textarea,option[value]:not([value=""]):not(#filter option):not(#map-grouping option):not(#theme-choice option):not(#pool-filter option),.machine-identity,.machine-name,.detail-identity h3,.notes,.detail-note,.badge,.member-list,.pool-machine,.reservation-label,.machine-table td:nth-child(2),#edit-title,#dns-machine-name';
  function translate(root) {
    const walker=document.createTreeWalker(root,NodeFilter.SHOW_TEXT);
    while(walker.nextNode()) {
      const node=walker.currentNode;
      if(!node.parentElement || node.parentElement.closest(protectedSelector)) continue;
      const old=texts.get(node);
      const original=old && node.nodeValue===old.rendered ? old.original : node.nodeValue;
      const rendered=language==='en'?english(original):original;
      texts.set(node,{original,rendered});
      if(node.nodeValue!==rendered) node.nodeValue=rendered;
    }
    root.querySelectorAll('[placeholder],[aria-label],[title]').forEach(el=>{
      const cache=attributes.get(el)||{};
      for(const key of ['placeholder','aria-label','title']) {
        if(!el.hasAttribute(key)) continue;
        const value=el.getAttribute(key), old=cache[key];
        const original=old&&old.rendered===value?old.original:value;
        const rendered=language==='en'?english(original):original;
        cache[key]={original,rendered};if(value!==rendered)el.setAttribute(key,rendered);
      }
      attributes.set(el,cache);
    });
  }
  document.addEventListener('DOMContentLoaded',()=>{
    const themeChoice=document.getElementById('theme-choice'),langChoice=document.getElementById('language-choice');
    themeChoice.value=theme;langChoice.value=language;
    themeChoice.onchange=()=>{theme=themeChoice.value;save('ipam-theme',theme);applyTheme();};
    const observer=new MutationObserver(()=>update());
    function update(){observer.disconnect();translate(document.body);observer.observe(document.body,{subtree:true,childList:true,characterData:true,attributes:true,attributeFilter:['placeholder','aria-label','title']});}
    langChoice.onchange=()=>{language=langChoice.value;save('ipam-language',language);document.documentElement.lang=language;update();};
    update();
  });
})();
