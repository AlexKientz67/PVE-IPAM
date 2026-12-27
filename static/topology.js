/* Logical network groups, layout and service-name hints. No inferred physical links. */
(function(root) {
  const core = typeof module !== 'undefined' && module.exports ? require('./inventory.js') : root.IPAM;
  const SERVICES = [
    ['nginx-proxy-manager', 'Nginx Proxy Manager', /(?:^|[\s._-])(?:nginx[\s._-]*proxy[\s._-]*manager|npm)(?:$|[\s._-])/],
    ['grafana', 'Grafana', /grafana/], ['jellyfin', 'Jellyfin', /jellyfin/],
    ['home-assistant', 'Home Assistant', /home[\s._-]*assistant|(?:^|[\s._-])haos(?:$|[\s._-])/],
    ['uptime-kuma', 'Uptime Kuma', /uptime[\s._-]*kuma/],
    ['technitium', 'Technitium DNS', /technitium/], ['portainer', 'Portainer', /portainer/],
    ['gitlab', 'GitLab', /gitlab/], ['vaultwarden', 'Vaultwarden', /vaultwarden/],
    ['wireguard', 'WireGuard', /wireguard/], ['postgresql', 'PostgreSQL', /postgres(?:ql)?/],
    ['prometheus', 'Prometheus', /prometheus/], ['graylog', 'Graylog', /graylog/],
    ['zabbix', 'Zabbix', /zabbix/], ['keycloak', 'Keycloak', /keycloak/],
    ['freepbx', 'FreePBX', /free[\s._-]*pbx/], ['frigate', 'Frigate', /frigate/],
    ['xteve', 'xTeVe', /xteve/],
    ['haproxy', 'HAProxy', /haproxy/], ['paymenter', 'Paymenter', /paymenter/],
    ['pterodactyl', 'Pterodactyl', /pterodactyl|pteroadil/], ['step-ca', 'step-ca', /step[\s._-]*ca/],
    ['affine', 'AFFiNE', /(?:^|[\s._-])affine(?:$|[\s._-])/], ['lldap', 'LLDAP', /lldap/],
    ['minio', 'MinIO', /minio/], ['outline', 'Outline', /(?:^|[\s._-])outline(?:$|[\s._-])/],
    ['plesk', 'Plesk', /plesk/], ['ripe', 'RIPE Atlas', /ripe[\s._-]*atlas/],
    ['traefik', 'Traefik', /traefik/], ['nginx', 'NGINX', /nginx/],
    ['adguard-home', 'AdGuard Home', /adguard/], ['pi-hole', 'Pi-hole', /pi[\s._-]*hole|pihole/],
    ['nextcloud', 'Nextcloud', /nextcloud/], ['redis', 'Redis', /(?:^|[\s._-])redis(?:$|[\s._-])/],
    ['mariadb', 'MariaDB', /mariadb/], ['mysql', 'MySQL', /mysql/], ['mongodb', 'MongoDB', /mongodb/],
    ['opnsense', 'OPNsense', /opnsense/], ['pfsense', 'pfSense', /pfsense/],
    ['proxmox', 'Proxmox', /proxmox/], ['docker', 'Docker', /docker/],
    ['windows-11', 'Windows', /(?:^|[\s._-])(?:windows|win(?:10|11|server))(?:$|[\s._-])/],
    ['alpine-linux', 'Alpine Linux', /alpine/], ['linux', 'Linux', /(?:^|[\s._-])linux(?:$|[\s._-])/],
    ['debian-linux', 'Debian', /debian/], ['ubuntu-linux', 'Ubuntu', /ubuntu/]
  ];
  function serviceFor(machine) {
    const name = (machine.name || '').toLowerCase();
    const tags = (machine.metadata?.tags || []).join(' ').toLowerCase();
    const match = SERVICES.find(([, , pattern]) => pattern.test(name) || pattern.test(tags));
    if (match) return {slug:match[0], name:match[1], logo:`/icons/${match[0]}.png`, inferred:true,
      source:match[2].test(name) ? 'nom' : 'tags'};
    const os = machine.metadata?.stale ? '' : (machine.metadata?.ostype || '').toLowerCase();
    const osSlug = {debian:'debian-linux', ubuntu:'ubuntu-linux', alpine:'alpine-linux', l26:'linux', l24:'linux'}[os]
      || (/^(win|w2k|wxp|wvista)/.test(os) ? 'windows-11' : null);
    if (osSlug) {
      const entry = SERVICES.find(s => s[0] === osSlug);
      return {slug:osSlug,name:entry[1],logo:`/icons/${osSlug}.png`,inferred:false,source:'configuration Proxmox'};
    }
    return {slug:null, name:machine.kind === 'lxc' ? 'Conteneur LXC' : 'Machine virtuelle', logo:null, inferred:false,source:''};
  }

  const vlanLabel = key => key === 'unknown' ? 'VLAN non déterminé' : key === 'untagged' ? 'Sans tag VLAN' : `VLAN ${key}`;
  const modeLabel = mode => ({access:'Interface configurée',trunk:'Trunk autorisé', 'trunk-ip':'IP sur trunk',unknown:'Interface non associée'}[mode] || mode);
  function build(machines, filters={}, grouping='vlan') {
    const groups = new Map(), visible = new Set(), networks = new Set();
    const candidates = core.selectMachines(machines, {...filters,filter:'all',subnet:'',vlan:''});
    for (const machine of candidates) {
      const entries = machine.network_entries.length ? machine.network_entries : [
        {cidr:'',vlan:null,mode:'unknown',bridge:'',address:'',source:'Non renseigné'}];
      for (const entry of entries.filter(e => core.networkMatch(e,filters))) {
        const vlan = core.vlanKey(entry);
        const key = grouping === 'subnet' ? entry.cidr || 'unknown' : vlan;
        if (!groups.has(key)) groups.set(key, {
          key, label:grouping === 'subnet' ? entry.cidr || 'Sous-réseau non déterminé' : vlanLabel(vlan),
          unknown:key === 'unknown' || key === 'untagged', sections:new Map(), machines:new Set()
        });
        const group = groups.get(key);
        // Un sous-réseau est identifié par (CIDR, bridge, VLAN, mode), sans le
        // nœud : un même réseau de cluster fusionne ses nœuds sur une section.
        const sectionKey = JSON.stringify([entry.cidr,entry.bridge,vlan,entry.mode]);
        if (!group.sections.has(sectionKey)) group.sections.set(sectionKey, {
          key:sectionKey, title:grouping === 'subnet' ? vlanLabel(vlan) : entry.cidr || 'Préfixe inconnu',
          cidr:entry.cidr,nodes:new Set(),bridge:entry.bridge,vlan,mode:entry.mode,members:new Map()
        });
        const section = group.sections.get(sectionKey);
        section.nodes.add(machine.node);
        if (!section.members.has(machine.id)) section.members.set(machine.id,{machine,ips:new Set()});
        if (entry.address) section.members.get(machine.id).ips.add(entry.address);
        group.machines.add(machine.id);visible.add(machine.id);
        if (entry.cidr) networks.add(JSON.stringify([entry.cidr,entry.bridge,vlan,entry.mode]));
      }
    }
    const result = [...groups.values()].sort((a,b) => Number(a.unknown)-Number(b.unknown)
      || a.key.localeCompare(b.key,undefined,{numeric:true})).map(group => ({...group,
        sections:[...group.sections.values()].sort((a,b) => Number(!a.cidr)-Number(!b.cidr)
          || a.key.localeCompare(b.key,undefined,{numeric:true})).map(section=>({...section,
            members:[...section.members.values()].sort((a,b)=>a.machine.name.localeCompare(b.machine.name,undefined,{numeric:true}))
          }))
      }));
    return {groups:result,machineCount:visible.size,networkCount:networks.size};
  }
  function layout(model, columns=2) {
    const groupWidth=360,padding=14,sectionPadding=12,gap=20,cardGap=9,cardHeight=74,cardMin=140;
    const sectionWidth=groupWidth-padding*2,innerWidth=sectionWidth-sectionPadding*2;
    // Cartes disposées en grille : autant par ligne que la largeur le permet.
    const perRow=Math.max(1,Math.floor((innerWidth+cardGap)/(cardMin+cardGap)));
    const cardWidth=(innerWidth-cardGap*(perRow-1))/perRow;
    const heights=Array(columns).fill(96), placements=[];
    for (const [index,group] of model.groups.entries()) {
      const col=heights.indexOf(Math.min(...heights)),x=20+col*(groupWidth+gap),y=heights[col];
      let sy=y+56;
      const sections=group.sections.map(section=>{
        const sx=x+padding,rows=Math.ceil(section.members.length/perRow);
        const height=48+rows*(cardHeight+cardGap)+4;
        const members=section.members.map((member,i)=>({...member,x:sx+sectionPadding+(i%perRow)*(cardWidth+cardGap),
          y:sy+44+Math.floor(i/perRow)*(cardHeight+cardGap),width:cardWidth,height:cardHeight}));
        const placed={...section,x:sx,y:sy,width:sectionWidth,height,members};
        sy+=height+12;
        return placed;
      });
      const height=sy-y+4;
      placements.push({...group,index,x,y,width:groupWidth,height,sections});
      heights[col]=y+height+gap;
    }
    return {groups:placements,width:columns*(groupWidth+gap)+20,height:Math.max(...heights)+8,
      cards:placements.flatMap(g=>g.sections.flatMap(s=>s.members.map(m=>({...m,section:s,group:g}))))};
  }
  const api={serviceFor,vlanLabel,modeLabel,build,layout,SERVICES};
  if(typeof module!=='undefined'&&module.exports)module.exports=api;
  else root.Topology=api;
})(globalThis);
