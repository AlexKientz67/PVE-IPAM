const test = require('node:test');
const assert = require('node:assert/strict');
const {selectMachines, networkSummary, duplicateIPs} = require('../static/inventory.js');
const entry = (cidr, vlan, address='10.20.0.5', mode='access') => ({cidr, vlan, address, mode, bridge:'vmbr0', source:'Configuration'});
const machine = (id, entries, extra={}) => ({id, name:id, node:'pve', kind:'qemu', active:1, notes:'',
  metadata:{tags:['prod'], interfaces:[]}, discovered:[], manual:[], network_entries:entries, ...extra});
const a = machine('qemu/1', [entry('10.20.0.0/24',20), entry('10.30.0.0/24',30)]);
const b = machine('qemu/2', [entry('10.20.0.0/24',20,'10.20.0.6')], {metadata:{tags:['lab']}});
test('subnet and VLAN must match the same interface', () => {
  assert.equal(selectMachines([a], {subnet:'10.20.0.0/24',vlan:'30'}).length, 0);
  assert.equal(selectMachines([a,b], {subnet:'10.20.0.0/24',vlan:'20',tag:'prod'}).length, 1);
});
test('summary deduplicates machines and IPs from config and agent', () => {
  const duplicate = {...a, network_entries:[a.network_entries[0], {...a.network_entries[0],source:'Guest Agent'}]};
  const result = networkSummary([duplicate,b]);
  assert.equal(result.length, 1);
  assert.equal(result[0].machines.size, 2);
  assert.equal(result[0].ips.size, 2);
  assert.deepEqual([...result[0].sources], ['Configuration','Guest Agent']);
});
test('same subnet on different nodes merges, different VLANs stay separate', () => {
  const result = networkSummary([a, machine('qemu/3',[entry('10.20.0.0/24',50)]),
    machine('qemu/4',[entry('10.20.0.0/24',20)], {node:'pve2'})]);
  // 10.20.0.0/24 vlan20 (pve + pve2 fusionnés), 10.20.0.0/24 vlan50, 10.30.0.0/24 vlan30
  assert.equal(result.length, 3);
  const merged = result.find(r => r.cidr === '10.20.0.0/24' && r.vlan === 20);
  assert.deepEqual([...merged.nodes].sort(), ['pve', 'pve2']);
  assert.equal(merged.machines.size, 2);
  assert.equal(merged.node, null);
});
test('summary follows subnet VLAN and machine filters', () => {
  const filters = {subnet:'10.20.0.0/24', vlan:'20', tag:'prod'};
  const result = networkSummary(selectMachines([a,b], filters), filters);
  assert.equal(result.length, 1);
  assert.equal(result[0].machines.size, 1);
  assert.equal(result[0].cidr, filters.subnet);
});
test('unknown prefixes are filterable without inventing a network', () => {
  const manual = machine('qemu/5', [entry('', null,'10.1.2.3','unknown')]);
  assert.equal(selectMachines([a,manual],{subnet:'unknown',vlan:'unknown'}).length, 1);
  assert.equal(selectMachines([manual],{vlan:'untagged'}).length, 0);
});
test('archive can be viewed but does not count as a discovered network', () => {
  const archived = {...a,active:0};
  assert.equal(selectMachines([archived],{}).length, 0);
  assert.equal(selectMachines([archived],{filter:'archived'}).length, 1);
  assert.equal(networkSummary([archived]).length, 0);
});
test('search includes tags and bridge names', () => {
  assert.equal(selectMachines([a,b],{search:'prod'}).length,1);
  assert.equal(selectMachines([a],{search:'vmbr0'}).length,0);
  const withNIC = {...a,metadata:{tags:[],interfaces:[{bridge:'vmbr1'}]}};
  assert.equal(selectMachines([withNIC],{search:'vmbr1'}).length,1);
});
test('stale addresses do not create duplicate warnings', () => {
  const first = {...a,discovered:[{address:'10.0.0.5/24'}]};
  const second = {...b,discovered:[{address:'10.0.0.5/24',stale:true}]};
  assert.equal(duplicateIPs([first,second]).size, 0);
});
