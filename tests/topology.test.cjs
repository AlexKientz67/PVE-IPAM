const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {build,layout,serviceFor,SERVICES}=require('../static/topology.js');
const entry=(cidr,vlan,address='10.20.0.5',mode='access',bridge='vmbr0')=>({cidr,vlan,address,mode,bridge,source:'Configuration'});
const machine=(id,entries,extra={})=>({id,name:'grafana',node:'pve',kind:'qemu',active:1,status:'running',notes:'',
  metadata:{tags:[],interfaces:[]},discovered:[],manual:[],network_entries:entries,...extra});
const a=machine('qemu/1',[entry('10.20.0.0/24',20),entry('10.30.0.0/24',30)]);
const b=machine('qemu/2',[entry('10.20.0.0/24',20,'10.20.0.6')],{name:'postgres-01'});
test('VLAN groups contain subnet groups and their machines',()=>{
  const model=build([a,b]);
  assert.deepEqual(model.groups.map(g=>g.label),['VLAN 20','VLAN 30']);
  assert.equal(model.groups[0].sections[0].title,'10.20.0.0/24');
  assert.equal(model.groups[0].sections[0].members.length,2);
  assert.equal(model.machineCount,2);
  assert.equal(model.networkCount,2);
});
test('config and guest observations deduplicate within a subnet',()=>{
  const model=build([machine('qemu/1',[a.network_entries[0],{...a.network_entries[0],source:'Guest Agent'}])]);
  assert.equal(model.groups[0].sections[0].members.length,1);
  assert.equal(model.groups[0].sections[0].members[0].ips.size,1);
});
test('same subnet merges across nodes but bridge boundaries stay separate',()=>{
  const model=build([a,machine('qemu/3',[entry('10.20.0.0/24',20)],{node:'pve2'}),machine('qemu/4',[entry('10.20.0.0/24',20,'10.20.0.7','access','vmbr2')])]);
  assert.equal(model.groups[0].sections.length,2);
  const shared=model.groups[0].sections.find(s=>s.bridge==='vmbr0');
  assert.deepEqual(new Set(shared.nodes),new Set(['pve','pve2']));
  assert.equal(shared.members.length,2);
});
test('subnet grouping preserves VLAN partitions',()=>{
  const model=build([a,machine('qemu/3',[entry('10.20.0.0/24',99)])],{},'subnet');
  assert.equal(model.groups[0].label,'10.20.0.0/24');
  assert.deepEqual(new Set(model.groups[0].sections.map(s=>s.title)),new Set(['VLAN 20','VLAN 99']));
});
test('unknown network machines remain visible without invented addresses',()=>{
  const model=build([machine('qemu/5',[])]);
  assert.equal(model.groups[0].label,'VLAN non déterminé');
  assert.equal(model.groups[0].sections[0].title,'Préfixe inconnu');
  assert.equal(model.networkCount,0);
  assert.equal(build([machine('qemu/5',[])],{vlan:'unknown'}).machineCount,1);
});
test('trunk membership is separate from known IP networks',()=>{
  const model=build([machine('qemu/5',[entry('',30,'','trunk'),entry('10.0.0.0/24',null,'10.0.0.5','trunk-ip')])]);
  assert.equal(model.groups.find(g=>g.key==='30').sections[0].mode,'trunk');
  assert.equal(model.groups.find(g=>g.key==='unknown').sections[0].mode,'trunk-ip');
});
test('combined filters match the same network and exclude archived machines',()=>{
  assert.equal(build([a,b],{subnet:'10.20.0.0/24',vlan:'30'}).machineCount,0);
  assert.equal(build([a,b],{vlan:'20',search:'grafana'}).machineCount,1);
  assert.equal(build([{...a,active:0}]).machineCount,0);
});
test('service detection matches local inventory naming and uses generic fallback',()=>{
  for(const [name,slug] of [['haos-17.1','home-assistant'],['Jellyfin-LXC','jellyfin'],['Portainer-Lorelix','portainer'],['UptimeKuma','uptime-kuma'],['technitium-dns','technitium'],['pteroadil','pterodactyl'],['xTeVe','xteve']])
    assert.equal(serviceFor({name,kind:'lxc'}).slug,slug);
  assert.equal(serviceFor({name:'HULK-VM-KVM',kind:'qemu'}).logo,null);
  assert.equal(serviceFor({name:'Reverse-Proxy',kind:'qemu'}).logo,null);
});
test('all detected logos exist locally and are PNGs',()=>{
  for(const [slug] of SERVICES){
    const data=fs.readFileSync(path.join(__dirname,'../static/icons',slug+'.png'));
    assert.equal(data.subarray(0,8).toString('hex'),'89504e470d0a1a0a');
  }
});
test('layout puts every machine card inside its subnet and avoids group overlap',()=>{
  const machines=Array.from({length:35},(_,i)=>machine(`qemu/${i}`,[entry(`10.${i%4}.0.0/24`,i%5)],{name:`machine-${i}`}));
  for(const columns of [1,2]){
    const scene=layout(build(machines),columns);
    for(const card of scene.cards){
      assert.ok(card.x>=card.section.x&&card.y>=card.section.y);
      assert.ok(card.x+card.width<=card.section.x+card.section.width);
      assert.ok(card.y+card.height<=card.section.y+card.section.height);
    }
    for(let i=0;i<scene.groups.length;i++)for(let j=i+1;j<scene.groups.length;j++){
      const a=scene.groups[i],b=scene.groups[j];
      assert.ok(a.x+a.width<=b.x||b.x+b.width<=a.x||a.y+a.height<=b.y||b.y+b.height<=a.y);
    }
  }
});
