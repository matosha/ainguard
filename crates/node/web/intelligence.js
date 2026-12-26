'use strict';
let intelOffset=0, intelRun=0, intelDetail=0;
function intelButton(label,action) {
  const b=el('button','btn small',label);
  b.type='button';
  b.onclick=async()=>{b.disabled=true;try {await action();} catch(e){toast(e.message,'bad');} finally {b.disabled=false;}};
  return b;
}
function intelReload(offset=0) {
  intelOffset=Math.max(0,offset);
  loadIntelligence().catch(e=>toast(e.message,'bad'));
}
$('#intel-query').onsubmit=e=>{e.preventDefault();intelReload();};
$('#intel-filter').onchange=()=>intelReload();
$('#intel-prev').onclick=()=>intelReload(intelOffset-50);
$('#intel-next').onclick=()=>intelReload(intelOffset+50);
async function importIntel(source,document) {
  const r=await api('/api/advisories',{method:'POST',body:JSON.stringify({source,document})});
  toast(`${r.records} records processed. No tasks dispatched.`,'ok');
  intelReload();
}
$('#intel-enisa').onclick=async e=>{
  const button=e.currentTarget;
  button.disabled=true;
  try {await importIntel('https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities');}
  catch(err){toast(err.message,'bad');}
  finally {button.disabled=false;}
};
$('#intel-import').onsubmit=async e=>{
  e.preventDefault();const f=e.currentTarget;
  try {await importIntel(f.querySelector('input').value,f.querySelector('textarea').value);f.reset();}
  catch(err){toast(err.message,'bad');}
};
function intelTags(r) {
  return [r.kev?'Known exploited':null,r.cvss!=null?'CVSS '+r.cvss:null,r.epss!=null?`EPSS ${(r.epss*100).toFixed(2)}%`:null,
    r.patch==='unknown'?'Patch status unknown':'Patch '+r.patch,r.guidance?'Guidance available':null].filter(Boolean).join(' · ');
}
async function loadIntelligence() {
  const n=++intelRun;
  const params=new URLSearchParams({search:$('#intel-q').value,filter:$('#intel-filter').value,offset:intelOffset});
  const {rows,sources,configured}=await api('/api/advisories?'+params);
  if(n!==intelRun)return;
  const feeds=$('#intel-sources');feeds.replaceChildren();
  if(!configured.length)feeds.append(el('p','','No automatic sources. Configure intelligence_sources in node.toml to poll trusted HTTPS feeds hourly.'));
  for(const name of new Set([...configured,...sources.map(s=>s.name)])) {
    const s=sources.find(x=>x.name===name);
    const row=el('div','tools');
    row.append(el('span','',`${name} · ${s?.error || (s ? s.records+' records · '+fmtWhen(s.successful_at) : 'Pending')}`));
    if(configured.includes(name))row.append(intelButton('Sync now',()=>importIntel(name)));
    feeds.append(row);
  }
  $('#intel-prev').disabled=!intelOffset;$('#intel-next').disabled=rows.length<=50;
  const box=$('#intel-list');box.replaceChildren();
  if(!rows.length)box.append(el('p','empty','No matching advisories. Check your sources and filters.'));
  for(const a of rows.slice(0,50)) {
    const b=intelButton('',()=>viewAdvisory(a.id));
    b.append(el('strong','',a.id+(a.title===a.id?'':' · '+a.title)),el('small','',intelTags(a)),
      el('small','',`${a.product||'Needs mapping'} · ${a.matched} assets matched · ${a.active} active · ${a.sources} sources · ${fmtWhen(a.updated_at)}`));
    box.append(b);
  }
}
async function viewAdvisory(id, mapping) {
  const seq=++intelDetail;
  const data=await api('/api/advisories/'+encodeURIComponent(id),mapping?{method:'PUT',body:JSON.stringify(mapping)}:{});
  if(seq!==intelDetail)return;
  const {advisory:a,revisions,assets}=data;
  const box=$('#intel-detail');box.classList.remove('hidden');
  const title=el('h2','',id);
  title.append(intelButton('Close',()=>{intelDetail++;box.classList.add('hidden');}));
  box.replaceChildren(title,el('strong','',a.title),el('p','',intelTags(a)));
  const history=el('details');history.open=true;
  history.append(el('summary','','Source history · latest '+revisions.length));
  for (const {source,report:r,received_at:when} of revisions) {
    const entry=el('details');entry.open=revisions.length===1;
    entry.append(el('summary','',`${source} · received ${fmtWhen(when)} · patch ${r.patch}`));
    for (const text of [r.published,r.title,r.description,r.link,r.mitigation && 'Publisher guidance: '+r.mitigation]) if(text)entry.append(el('p','',text));
    history.append(entry);
  }
  const tools=el('div','tools');
  const name=el('input');name.placeholder='Exact inventory name';name.value=a.product||'';name.setAttribute('aria-label',name.placeholder);
  const version=el('input');version.placeholder='Exact version (optional)';version.value=a.version||'';version.setAttribute('aria-label',version.placeholder);
  tools.append(name,version,intelButton('Save mapping',async()=>{await viewAdvisory(id,{product:name.value,version:version.value});intelReload();}),intelButton('Reassess inventory',()=>viewAdvisory(id)));
  box.append(intelButton('Review mitigation plan',()=>{
    $('#mitigation-id').value=id;
    $('#mitigation-start').open=true;
    location.hash='mitigations';
  }));
  box.append(history,el('h3','','Applicability & exposure'),el('p','hint','Local mapping overrides the feed. Review prerequisites, backports and actual use. Other versions and missing evidence are not proof of safety.'),tools);
  for(const asset of assets) {
    const row=el('div','line');
    row.append(el('strong','',asset.hostname),el('span','',asset.assessment),el('span','hint',[asset.name,asset.version,asset.usage,asset.observed&&fmtWhen(asset.observed)].filter(Boolean).join(' · ')),intelButton('Evidence',()=>{const host=agentById(asset.id);if(host)openAgentDetail(host);}));
    box.append(row);
  }
  box.scrollIntoView({block:'start'});
}
