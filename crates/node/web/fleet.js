'use strict';
// Page rows are not fleet membership. Summary, search and action scopes have
// separate lifetimes; a filter never changes an explicit selection silently.
const fleetFields={q:'inventory-search',package:'fleet-package',os:'fleet-os',mode:'fleet-mode',coverage:'fleet-coverage',status:'fleet-status',connection:'connection'};
const fleetPage={cursors:[''],index:0,next:null,seq:0,key:null,rows:null};
const hostNames=new Map();
function rememberHost(a){
  if(!a?.id)return;
  hostNames.set(a.id,a);
  if(hostNames.size>500)hostNames.delete(hostNames.keys().next().value);
}
const numberOf=n=>n.toLocaleString();
function aggregateFleet(groups){
  const totals={total:0,connected:0,eligible:0,complete:0,partial:0,missing:0,stale:0,active:0,modes:{}};
  for(const g of groups){
    totals.total+=g.total;totals.connected+=g.connected;totals[g.coverage]+=g.total;
    if(g.status==='active'){
      totals.active+=g.total;
      if(g.mode!=='monitor')totals.eligible+=g.total;
      totals.modes[g.mode]=(totals.modes[g.mode]||0)+g.total;
    }
  }
  return totals;
}
state.fleet=aggregateFleet([]);
let globalFleet, fleetLoaded=0;
async function loadFleetSummary(force=false){
  if(!force&&globalFleet&&Date.now()-fleetLoaded<30000)return;
  globalFleet=await api('/api/fleet/groups');fleetLoaded=Date.now();
  state.fleet=aggregateFleet(globalFleet.groups);renderSummary();
}
function pageButtons(offset,size,length,load){
  const box=el('div','tools');if(!offset&&length<=size)return box;
  const prev=intelButton('← Previous',()=>load(Math.max(0,offset-size))),next=intelButton('Next →',()=>load(offset+size));
  prev.disabled=!offset;next.disabled=length<=size;box.append(prev,el('span','hint','Page '+(offset/size+1)),next);return box;
}
function fleetFilters(){return Object.fromEntries(Object.entries(fleetFields).map(([k,id])=>[k,$('#'+id).value.trim()]).filter(([,v])=>v));}
function setFleetFilters(values){for(const [k,id] of Object.entries(fleetFields))$('#'+id).value=values[k]||'';}
function fleetLink(filters){return 'inventory?'+new URLSearchParams(filters);}
function fleetApply(values){
  const hash='#'+fleetLink(values);
  if(location.hash===hash){setFleetFilters(values);refreshFleet(true);}else location.hash=hash;
}
function fleetRoute(){setFleetFilters(Object.fromEntries(new URLSearchParams(location.hash.split('?')[1]||'')));}
function fleetButton(label,action,cls='btn small'){
  const b=el('button',cls,label);b.type='button';b.onclick=action;return b;
}
function renderFleetGroups(data,container,dimension,filters){
  const groups=new Map();
  for(const item of data.groups){const k=item[dimension];if(!groups.has(k))groups.set(k,[]);groups.get(k).push(item);}
  const table=el('table','fleet-table');
  const header=table.createTHead().insertRow();
  for(const label of [dimension,'Hosts','Connected','Offline','Complete inventory','Coverage'])header.append(el('th','',label));
  const body=table.createTBody();
  for(const [name,rows] of [...groups].sort((a,b)=>aggregateFleet(b[1]).total-aggregateFleet(a[1]).total)){
    const t=aggregateFleet(rows),tr=body.insertRow(),group={...filters,[dimension==='platform'?'os':dimension]:name};
    const cell=(label,extra={},style='')=>{
      const td=tr.insertCell();const b=fleetButton(label,()=>fleetApply({...group,...extra}),style);b.disabled=label==='0';b.setAttribute('aria-label',`${name} · ${header.cells[td.cellIndex].textContent} · ${label}`);td.append(b);
    };
    cell(name);cell(numberOf(t.total));cell(numberOf(t.connected),{connection:'Connected'},'fleet-ok');cell(numberOf(t.total-t.connected),{connection:'Offline'},'fleet-warn');
    if((dimension==='coverage'&&name!=='complete')||(filters.coverage&&filters.coverage!=='complete'))tr.insertCell().textContent='0';else cell(numberOf(t.complete),{coverage:'complete'});
    const measure=el('progress');measure.max=t.total;measure.value=t.complete;measure.setAttribute('aria-label',name+' inventory completeness');tr.insertCell().append(measure,' '+Math.round(100*t.complete/t.total)+'%');
  }
  container.replaceChildren(table);
}
function renderFleetStats(){
  const data=fleetPage.stats;if(!data)return;
  const t=aggregateFleet(data.groups),filters=fleetFilters();
  const cards=[['Matching hosts',t.total,{}],['Connected',t.connected,{connection:'Connected'}],['Offline',t.total-t.connected,{connection:'Offline'}],['Stale inventory',t.stale,{coverage:'stale'}],['Missing inventory',t.missing,{coverage:'missing'}]];
  $('#fleet-cards').replaceChildren(...cards.map(([label,count,change])=>{
    const b=fleetButton(label,()=>fleetApply({...filters,...change}),'metric');b.append(el('strong','',numberOf(count)));b.disabled=!count||!Object.keys(change).length;return b;
  }));
  $('#fleet-time').textContent='Counts as of '+new Date(data.as_of).toLocaleTimeString()+' · coverage measures inventory, not protection';
  renderFleetGroups(data,$('#fleet-breakdown'),$('#fleet-dimension').value,filters);
}
async function refreshFleet(reset=false){
  const p=fleetPage,filters=fleetFilters(),key=new URLSearchParams(filters).toString();
  if(reset||key!==p.key){p.cursors=[''];p.index=0;p.next=null;p.key=key;p.stats=null;p.rows=null;state.agents=[];$('#inventory-list').replaceChildren();$('#fleet-cards').replaceChildren();$('#fleet-breakdown').replaceChildren();$('#fleet-time').textContent='';}
  const seq=++p.seq;
  const params=new URLSearchParams(filters);params.set('after',p.cursors[p.index]);
  $('#fleet-prev').disabled=$('#fleet-next').disabled=true;
  $('#fleet-notice').textContent='Loading fleet…';
  try{
    const [page,stats]=await Promise.all([api('/api/fleet?'+params),!key?globalFleet||api('/api/fleet/groups'):p.stats&&Date.now()-p.at<30000?p.stats:api('/api/fleet/groups?'+key)]);
    if(seq!==p.seq||key!==new URLSearchParams(fleetFilters()).toString())return;
    if(stats!==p.stats){p.at=Date.now();p.stats=stats;renderFleetStats();}
    p.next=page.next;state.agents=page.rows;
    const signature=JSON.stringify(page.rows);
    if(signature!==p.rows){p.rows=signature;const top=$('#inventory-list').scrollTop;renderInventory();$('#inventory-list').scrollTop=top;}
    $('#fleet-notice').textContent='';$('#fleet-position').textContent=`Page ${p.index+1} · ${page.rows.length} shown`;
    $('#fleet-prev').disabled=!p.index;$('#fleet-next').disabled=!p.next;
  } catch(e){if(seq===p.seq){$('#fleet-notice').textContent='Not current · '+e.message;$('#fleet-prev').disabled=!p.index;}}
}
function stepFleet(n){const p=fleetPage;if(n>0)p.cursors[p.index+1]=p.next;p.index+=n;p.rows=null;$('#inventory-list').scrollTop=0;refreshFleet();}
$('#fleet-next').onclick=()=>stepFleet(1);$('#fleet-prev').onclick=()=>stepFleet(-1);
$('#fleet-dimension').onchange=renderFleetStats;
let fleetTimer;
function searchFleet(){clearTimeout(fleetTimer);fleetPage.seq++;fleetTimer=setTimeout(()=>{
  history.replaceState(null,'','#'+fleetLink(fleetFilters()));refreshFleet(true);
},280);}
for(const id of Object.values(fleetFields)){
  const field=$('#'+id);if(field.tagName==='SELECT')field.onchange=()=>fleetApply(fleetFilters());else field.oninput=searchFleet;
}
$('#fleet-reset').onclick=()=>fleetApply({});
const savedFleet=new Map(JSON.parse(localStorage.getItem('ainguard.views')||'[]'));
function fleetViewOptions(){const box=$('#fleet-views');box.replaceChildren(new Option('Saved views',''),...Array.from(savedFleet.keys(),k=>new Option(k,k)));}
fleetViewOptions();
$('#fleet-views').onchange=e=>{const view=savedFleet.get(e.target.value);if(view){$('#fleet-dimension').value=view.dimension;fleetApply(view.filters);}};
$('#fleet-save').onclick=()=>{
  const name=prompt('Save filters and grouping in this browser (not the selected host IDs)')?.trim();
  if(!name||(savedFleet.has(name)&&!confirm('Replace this view?')))return;
  savedFleet.set(name,{filters:fleetFilters(),dimension:$('#fleet-dimension').value});localStorage.setItem('ainguard.views',JSON.stringify([...savedFleet]));fleetViewOptions();$('#fleet-views').value=name;
};
$('#fleet-forget').onclick=()=>{const name=$('#fleet-views').value;if(name&&confirm('Forget '+name+'?')){savedFleet.delete(name);localStorage.setItem('ainguard.views',JSON.stringify([...savedFleet]));fleetViewOptions();}};
async function resolveAgents(ids){
  if(!ids.length)return [];
  const rows=await api('/api/fleet/resolve',{method:'POST',body:JSON.stringify({ids})});rows.forEach(rememberHost);return rows;
}
// Remote pickers keep their selected IDs independently of the visible results.
function remoteTargets(parent,ids=[],platform='',canary=null){
  const query=el('input');query.type='search';query.placeholder='Find hostname, IP or UUID';query.setAttribute('aria-label','Find target');
  const note=el('div','hint'),list=el('div','target-list'),selected=el('div','target-list');
  const chosen=new Map();let seq=0,timer,rows=[],more=null;
  parent.replaceChildren(query,note,selected,list);parent.chosen=chosen;
  const next=fleetButton('More hosts',()=>search(more)),first=fleetButton('First page',()=>search());parent.append(first,next);next.hidden=first.hidden=true;
  const label=a=>`${a.hostname} · ${a.last_ip||a.os||'unknown'} · ${a.id.slice(0,8)}`;
  function draw(){
    selected.replaceChildren();list.replaceChildren();note.textContent=`${chosen.size} selected · ${rows.length} results on page`;
    if(canary){const old=canary.value;canary.replaceChildren(...Array.from(chosen.values(),a=>new Option(label(a),a.id)));if(chosen.has(old))canary.value=old;}
    for(const a of [...chosen.values(),...rows.filter(a=>!chosen.has(a.id))]){
      const input=el('input'),line=el('label','check');input.type='checkbox';input.checked=chosen.has(a.id);input.value=a.id;
      input.onchange=()=>{
        if(input.checked&&chosen.size>=(canary?50:100)){input.checked=false;return toast('Selection limit reached.','bad');}
        if(input.checked){chosen.set(a.id,a);rememberHost(a);}else chosen.delete(a.id);
        draw();
      };line.append(input,label(a));(chosen.has(a.id)?selected:list).append(line);
    }
    next.hidden=!more;
  }
  async function search(after=''){
    const token=++seq;try{
      const data=await api('/api/fleet?'+new URLSearchParams({q:query.value,eligible:true,os:platform,limit:25,after}));
      if(token!==seq||!query.isConnected)return;rows=data.rows;more=data.next;first.hidden=!after;draw();
    }catch(e){note.textContent=e.message;}
  }
  query.oninput=()=>{seq++;clearTimeout(timer);timer=setTimeout(()=>search(),250);};
  query.onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();search();}};
  parent.ready=false;
  resolveAgents(ids).then(existing=>{
    if(!query.isConnected)return;
    if(existing.length!==ids.length||existing.some(a=>!eligibleAgent(a))){note.textContent='Saved targets are unavailable. Review the selection before editing.';return;}
    existing.forEach(a=>chosen.set(a.id,a));parent.ready=true;draw();search();
  }).catch(e=>{note.textContent=e.message;});
}
let lookupSeq=0,lookupTimer;
function searchPalette(){
  const q=$('#jump-search').value.trim(),seq=++lookupSeq;clearTimeout(lookupTimer);if(!q)return;
  const results=$('#destinations');
  const host=link('Find hosts · '+q,fleetLink({q})),adv=link('Search advisories · '+q,'advisories?q='+encodeURIComponent(q));
  results.append(...(/^(CVE|EUVD|ADV)-/i.test(q)?[adv,host]:[host,adv]),link('Search installed package · '+q,fleetLink({package:q})),link('Search campaigns · '+q,'mitigations?search='+encodeURIComponent(q)));
  lookupTimer=setTimeout(async()=>{
    try{const data=await api('/api/fleet?'+new URLSearchParams({q,limit:5}));if(seq!==lookupSeq)return;
      results.prepend(...data.rows.map(a=>link(`${a.hostname} · ${a.last_ip||a.os} · ${a.id.slice(0,8)}`,fleetLink({q:a.id}))));
    }catch(e){if(seq===lookupSeq)results.append(el('p','hint',e.message));}
  },250);
}
let historySeq=0,historyTimer;
function populateHistoryFilter(){
  const seq=++historySeq;clearTimeout(historyTimer);historyTimer=setTimeout(async()=>{
    try{const rows=await api('/api/fleet?'+new URLSearchParams({q:$('#history-search').value,limit:25}));if(seq!==historySeq)return;
      const select=$('#history-agent'),id=state.historyAgent;
      select.replaceChildren(new Option('All agents',''),...rows.rows.map(a=>new Option(a.hostname+' · '+a.id.slice(0,8),a.id)));
      if(id&&!rows.rows.some(a=>a.id===id))select.add(new Option(id,id));select.value=id;
    }catch(e){toast(e.message,'bad');}
  },250);
}
$('#history-search').oninput=populateHistoryFilter;
