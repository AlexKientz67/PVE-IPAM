const $ = id => document.getElementById(id);
const esc = value => String(value ?? '').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const short = (value,length) => String(value).length > length ? String(value).slice(0,length-1)+'…' : String(value);
let inventory={machines:[]},dnsRecords=[],scene=null,selected=null;
let camera={x:0,y:0,w:1200,h:700},scale=1;
const placeholder=$('map-details').innerHTML;
const svg=$('topology'),canvas=$('map-canvas');
async function api(path,body) {
  const response=await fetch('/api/'+path,body===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const result=await response.json();if(!response.ok)throw new Error(result.error||'Impossible de charger l’inventaire.');return result;
}
function notice(message,error=false){$('map-notice').textContent=message;$('map-notice').className=error?'error':'';$('map-notice').hidden=false;}
function options(id,values,label,display=v=>v){
  const previous=$(id).value,choices=[...new Set(values)].sort((a,b)=>a.localeCompare(b,undefined,{numeric:true}));
  $(id).innerHTML=`<option value="">${label}</option>`+choices.map(v=>`<option value="${esc(v)}">${esc(display(v))}</option>`).join('');
  if(choices.includes(previous))$(id).value=previous;
}
function filters(){return {search:$('map-search').value,node:$('map-node').value,vlan:$('map-vlan').value,subnet:$('map-subnet').value};}
async function refresh(){
  const [data,dns]=await Promise.allSettled([api('inventory'),api('dns/state')]);
  if(data.status==='rejected')throw data.reason;
  inventory=data.value;dnsRecords=dns.status==='fulfilled'?[...dns.value.records,...(dns.value.synced_records||[]).filter(r=>!r.stale&&!r.disabled).flatMap(r=>r.machine_ids.map(id=>({...r,machine_id:id,status:'published',current_server:true})))]:[];
  const old=inventory.machines.some(m=>!m.metadata||!m.network_entries);
  inventory.machines.forEach(m=>{m.metadata||={};m.network_entries||=[];});
  if(old)notice('Redémarrez l’application, puis synchronisez pour renseigner les sous-réseaux et VLAN.');
  const active=inventory.machines.filter(m=>m.active),entries=active.flatMap(m=>m.network_entries);
  options('map-node',active.map(m=>m.node),'Tous les nœuds');
  options('map-vlan',[...entries.map(IPAM.vlanKey),...(active.some(m=>!m.network_entries.length)?['unknown']:[])],'Tous les VLAN',Topology.vlanLabel);
  options('map-subnet',[...entries.map(e=>e.cidr||'unknown'),...(active.some(m=>!m.network_entries.length)?['unknown']:[])],'Tous les sous-réseaux',v=>v==='unknown'?'Préfixe inconnu':v);
  $('map-updated').textContent=inventory.last_sync?`Relevé du ${new Date(inventory.last_sync).toLocaleString('fr-FR')}`:'Aucune synchronisation · lancez un premier relevé';
  draw(true);
}
function machineMarkup(card){
  const m=card.machine,service=Topology.serviceFor(m),x=card.x,y=card.y,w=card.width;
  const ips=[...card.ips],ipLabel=ips.length?ips[0]+(ips.length>1?` +${ips.length-1}`:''):'Adresse non renseignée';
  const logo=service.logo?`<rect class="icon-backplate" x="${x+12}" y="${y+13}" width="32" height="32" rx="8"/><image href="${service.logo}" x="${x+17}" y="${y+18}" width="22" height="22" aria-hidden="true"/>`
    :`<g class="generic-icon" aria-hidden="true"><rect x="${x+16}" y="${y+17}" width="24" height="10" rx="2"/><rect x="${x+16}" y="${y+30}" width="24" height="10" rx="2"/><path d="M${x+20} ${y+22}h2m-2 13h2"/></g>`;
  return `<g class="machine" data-machine="${esc(m.id)}" role="button" tabindex="0" aria-pressed="false" aria-label="${esc(m.name+' · '+card.section.title+' · '+m.node)}"><title>${esc(m.name)}\n${esc(service.inferred?service.name+' · logo déduit des '+service.source:service.name)}\n${esc(ips.join(', ')||'Adresse non renseignée')}</title><rect class="machine-box" x="${x}" y="${y}" width="${w}" height="${card.height}" rx="9"/>${logo}<text class="machine-name" x="${x+53}" y="${y+28}">${esc(short(m.name,14))}</text><text class="machine-meta" x="${x+53}" y="${y+44}">${m.kind==='lxc'?'LXC':'VM'} ${esc(m.id.split('/')[1])}</text><text class="machine-ip" x="${x+13}" y="${y+65}">${esc(short(ipLabel,20))}</text><circle class="status-dot ${m.status!=='running'?'off':''}" cx="${x+w-13}" cy="${y+42}" r="3"/></g>`;
}
function draw(resetCamera=false){
  const model=Topology.build(inventory.machines,filters(),$('map-grouping').value);
  const columns=Math.max(1,Math.min(4,Math.floor(canvas.clientWidth/360)));
  scene=Topology.layout(model,columns);
  $('map-empty').hidden=!!model.groups.length;
  $('map-summary').textContent=`${model.machineCount} machine${model.machineCount>1?'s':''} · ${model.networkCount} réseau${model.networkCount>1?'x':''} · ${model.groups.length} groupe${model.groups.length>1?'s':''}`;
  const rootX=(scene.width-240)/2;
  const root=model.groups.length?`<g aria-hidden="true"><rect class="root-box" x="${rootX}" y="22" width="240" height="52" rx="10"/><text class="root-title" x="${rootX+120}" y="44" text-anchor="middle">Infrastructure Proxmox</text><text class="root-subtitle" x="${rootX+120}" y="61" text-anchor="middle">${model.machineCount} machines · vue logique</text></g>`:'';
  svg.innerHTML=root+scene.groups.map(group=>`<g class="map-color-${group.index%6}" aria-label="${esc(group.label)}"><rect class="group-shell" x="${group.x}" y="${group.y}" width="${group.width}" height="${group.height}" rx="14"/><path class="group-accent" d="M${group.x+20} ${group.y+1}h38"/><circle class="group-dot" cx="${group.x+24}" cy="${group.y+29}" r="4"/><text class="group-title" x="${group.x+37}" y="${group.y+34}">${esc(group.label)}</text><text class="group-meta" x="${group.x+group.width-20}" y="${group.y+34}" text-anchor="end">${group.machines.size} machine${group.machines.size>1?'s':''}</text>${group.sections.map(section=>`<g class="${section.mode==='trunk'||!section.cidr?'unknown-section':''}"><rect class="section-shell" x="${section.x}" y="${section.y}" width="${section.width}" height="${section.height}" rx="10"/><text class="section-title" x="${section.x+15}" y="${section.y+23}">${esc(section.title)}</text><text class="section-context" x="${section.x+15}" y="${section.y+40}">${esc(short((section.nodes.size===1?[...section.nodes][0]+' / ':'')+(section.bridge||'interface inconnue')+' · '+Topology.modeLabel(section.mode),72))}</text>${section.members.map(member=>machineMarkup({...member,section})).join('')}</g>`).join('')}</g>`).join('')+'<g id="map-links" aria-hidden="true"></g>';
  if(selected&&!scene.cards.some(c=>c.machine.id===selected))selected=null;
  highlight();renderDetails();
  if(resetCamera)fitWidth();else applyCamera();
}
function applyCamera(){
  svg.setAttribute('viewBox',`${camera.x} ${camera.y} ${camera.w} ${camera.h}`);
  $('zoom-label').textContent=`${Math.round(scale*100)} %`;
}
function fitWidth(){
  if(!scene)return;
  scale=Math.min(1,canvas.clientWidth/scene.width);
  camera={x:0,y:0,w:canvas.clientWidth/scale,h:canvas.clientHeight/scale};applyCamera();
}
function fitAll(){
  if(!scene)return;
  scale=Math.max(.12,Math.min(1.25,canvas.clientWidth/scene.width,canvas.clientHeight/scene.height));
  // Scène calée en haut à gauche (avec une petite marge) plutôt que centrée :
  // évite un grand vide latéral quand la carte est haute et étroite.
  const slackY=Math.max(0,(canvas.clientHeight/scale-scene.height)/2);
  camera={x:-16,y:-Math.min(16,slackY)-4,w:canvas.clientWidth/scale,h:canvas.clientHeight/scale};applyCamera();
}
function zoom(factor,clientX=null,clientY=null){
  const bounds=svg.getBoundingClientRect();
  const fx=clientX == null ? .5 : (clientX-bounds.left)/bounds.width;
  const fy=clientY == null ? .5 : (clientY-bounds.top)/bounds.height;
  const next=Math.min(2.5,Math.max(.08,scale*factor));
  const w=canvas.clientWidth/next,h=canvas.clientHeight/next;
  camera={x:camera.x+fx*(camera.w-w),y:camera.y+fy*(camera.h-h),w,h};scale=next;applyCamera();
}
function highlight(){
  svg.querySelectorAll('[data-machine]').forEach(node=>{
    const matches=node.dataset.machine===selected;node.classList.toggle('selected',matches);node.classList.toggle('dimmed',!!selected&&!matches);node.setAttribute('aria-pressed',String(matches));
  });
  const matches=scene.cards.filter(card=>card.machine.id===selected);
  const links=$('map-links');if(!links)return;
  links.innerHTML=matches.slice(1).map(card=>{
    const first=matches[0],x1=first.x+first.width,y1=first.y+first.height/2,x2=card.x,y2=card.y+card.height/2;
    return `<path class="same-machine-link" d="M${x1} ${y1}C${x1+50} ${y1} ${x2-50} ${y2} ${x2} ${y2}"/>`;
  }).join('');
}
function selectMachine(ident){selected=ident;highlight();renderDetails();}
function renderDetails(){
  $('clear-selection').hidden=!selected;
  document.querySelector('.map-details').classList.toggle('visible',!!selected);
  const machine=inventory.machines.find(m=>m.id===selected);
  if(!machine){$('map-details').innerHTML=placeholder;return;}
  const service=Topology.serviceFor(machine),cards=scene.cards.filter(c=>c.machine.id===selected);
  const dns=dnsRecords.filter(r=>r.machine_id===selected&&r.status==='published'&&r.current_server&&r.type!=='PTR');
  const logo=service.logo?`<img class="detail-logo" src="${service.logo}" alt="Logo ${esc(service.name)}">`:`<span class="detail-generic">${machine.kind==='lxc'?'LXC':'VM'}</span>`;
  const entries=IPAM.addresses(machine);
  $('map-details').innerHTML=`<div class="detail-body"><div class="detail-identity">${logo}<div><h3>${esc(machine.name)}</h3><p>${esc(service.name)}${service.source?' · '+esc(service.source):''}</p></div></div><span class="state ${machine.status!=='running'?'off':''}">${machine.status==='running'?'En marche':machine.status==='stopped'?'Arrêtée':esc(machine.status)}</span><dl class="detail-dl"><dt>Identifiant</dt><dd>${esc(machine.id)}</dd><dt>Nœud</dt><dd>${esc(machine.node)}</dd><dt>Dans la vue</dt><dd>${cards.length} emplacement${cards.length>1?'s':''}</dd></dl>${machine.metadata.tags?.length?`<div>${machine.metadata.tags.map(tag=>`<span class="badge">${esc(tag)}</span>`).join('')}</div>`:''}<div class="detail-section"><h4>Adresses IP</h4>${entries.map(entry=>`<div class="detail-entry"><code>${esc(entry.address)}</code><small>${esc(entry.source)}${entry.interface?' · '+esc(entry.interface):''}${entry.stale?' · ancienne':''}</small></div>`).join('')||'<p class="muted">Aucune adresse connue</p>'}</div><div class="detail-section"><h4>Interfaces Proxmox</h4>${(machine.metadata.interfaces||[]).map(nic=>`<div class="detail-entry"><code>${esc(nic.id)} · ${esc(nic.bridge||'sans bridge')}</code><small>${esc(Topology.vlanLabel(nic.vlan==null?'untagged':String(nic.vlan)))}${nic.trunks.length?' · trunk '+esc(nic.trunks.join(', ')):''}</small></div>`).join('')||'<p class="muted">Non renseigné</p>'}${machine.metadata.stale?'<p class="warning">Dernière configuration connue</p>':''}</div>${dns.length?`<div class="detail-section"><h4>Publications DNS</h4>${dns.map(r=>`<div class="detail-entry"><code>${esc(r.fqdn)}</code><small>${esc(r.type)} → ${esc(r.ip)}</small></div>`).join('')}</div>`:''}${machine.notes?`<div class="detail-section"><h4>Notes</h4><p class="detail-note">${esc(machine.notes)}</p></div>`:''}${machine.warning?`<p class="warning">${esc(machine.warning)}</p>`:''}<a class="detail-link" href="/?machine=${encodeURIComponent(machine.id)}#machines">Ouvrir dans l’inventaire</a></div>`;
}
$('clear-selection').onclick=()=>selectMachine(null);
$('map-search').oninput=()=>draw(true);
['map-node','map-vlan','map-subnet','map-grouping'].forEach(id=>$(id).onchange=()=>draw(true));
$('map-reset').onclick=()=>{['map-search','map-node','map-vlan','map-subnet'].forEach(id=>$(id).value='');selected=null;draw(true);};
$('zoom-in').onclick=()=>zoom(1.25);$('zoom-out').onclick=()=>zoom(.8);$('map-fit').onclick=fitAll;
$('map-readable').onclick=()=>zoom(1/scale);
$('map-reload').onclick=async()=>{try{await refresh();}catch(error){notice(error.message,true);}};
$('map-sync').onclick=async()=>{
  $('map-sync').disabled=true;$('map-sync').textContent='Synchronisation…';
  try{const result=await api('sync',{});await refresh();notice(result.message||`${result.count} machines synchronisées.${result.warnings?' Certaines découvertes sont partielles.':''}`,result.count===0);}
  catch(error){notice(error.message,true);}finally{$('map-sync').disabled=false;$('map-sync').textContent='Synchroniser';}
};
let moved=false,pressedMachine=null;const pointers=new Map();
svg.addEventListener('pointerdown',event=>{
  if(event.button!==0)return;
  if(!pointers.size){moved=false;pressedMachine=event.target.closest('[data-machine]')?.dataset.machine||null;}
  else moved=true;
  pointers.set(event.pointerId,{x:event.clientX,y:event.clientY,startX:event.clientX,startY:event.clientY});svg.setPointerCapture(event.pointerId);svg.classList.add('dragging');
});
svg.addEventListener('pointermove',event=>{
  if(!pointers.has(event.pointerId))return;
  const previous=pointers.get(event.pointerId),next={...previous,x:event.clientX,y:event.clientY};
  const other=[...pointers].find(([id])=>id!==event.pointerId)?.[1];
  pointers.set(event.pointerId,next);
  if(other){const oldDistance=Math.hypot(previous.x-other.x,previous.y-other.y),newDistance=Math.hypot(next.x-other.x,next.y-other.y);if(oldDistance>0)zoom(newDistance/oldDistance,(next.x+other.x)/2,(next.y+other.y)/2);moved=true;}
  else{const dx=next.x-previous.x,dy=next.y-previous.y;if(Math.hypot(next.x-next.startX,next.y-next.startY)>4)moved=true;camera.x-=dx/scale;camera.y-=dy/scale;applyCamera();}
});
function pointerEnd(event){
  if(pointers.size===1&&!moved&&event.type==='pointerup')selectMachine(pressedMachine);
  pointers.delete(event.pointerId);if(!pointers.size)svg.classList.remove('dragging');
}
svg.addEventListener('pointerup',pointerEnd);svg.addEventListener('pointercancel',pointerEnd);
svg.addEventListener('click',event=>{if(event.detail||moved)return;const card=event.target.closest('[data-machine]');if(card)selectMachine(card.dataset.machine);});
svg.addEventListener('wheel',event=>{event.preventDefault();zoom(Math.exp(-event.deltaY*.0015),event.clientX,event.clientY);},{passive:false});
svg.addEventListener('keydown',event=>{
  const card=event.target.closest('[data-machine]');
  if(card&&(event.key==='Enter'||event.key===' ')){event.preventDefault();selectMachine(card.dataset.machine);return;}
  if(event.key==='Escape'){selectMachine(null);return;}
  if(['+','=','-','0','ArrowLeft','ArrowRight','ArrowUp','ArrowDown'].includes(event.key))event.preventDefault();
  if(event.key==='+'||event.key==='=')zoom(1.25);else if(event.key==='-')zoom(.8);else if(event.key==='0')fitAll();
  else{const steps={ArrowLeft:[-80,0],ArrowRight:[80,0],ArrowUp:[0,-80],ArrowDown:[0,80]};if(steps[event.key]){camera.x+=steps[event.key][0]/scale;camera.y+=steps[event.key][1]/scale;applyCamera();}}
});
let size='';new ResizeObserver(()=>{const next=`${canvas.clientWidth}:${canvas.clientHeight}`;if(scene&&next!==size){size=next;draw(true);}}).observe(canvas);
refresh().catch(error=>{notice(error.message,true);$('map-updated').textContent='Inventaire indisponible';$('map-empty').hidden=false;});
