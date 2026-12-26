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
async function importIntel(source,document,archive=false) {
  const r=await api('/api/advisories',{method:'POST',body:JSON.stringify({source,document,archive})});
  toast(`${r.records} records processed. No tasks dispatched.`,'ok');
  intelReload();
}
$('#feed-file').onchange=async e=>{
  const file=e.target.files[0];
  if(!file)return;
  e.target.value='';
  if(file.size>1048576)return toast('Split this file into documents of at most 1 MiB.','bad');
  try {
    $('#intel-import textarea').value=await file.text();
    $('#feed-archive').checked=true;
  }catch(err){toast(err.message,'bad');}
};
$('#intel-import').onsubmit=async e=>{
  e.preventDefault();const f=e.currentTarget;
  try {await importIntel(f.querySelector('input').value,f.querySelector('textarea').value,$('#feed-archive').checked);f.reset();}
  catch(err){toast(err.message,'bad');}
};
function intelTags(r) {
  return [r.review_due?'Version rules need review':r.rule_count?`${r.rule_count} reviewed ranges`:null,r.kev?'Known exploited':null,r.cvss!=null?'CVSS '+r.cvss:null,r.epss!=null?`EPSS ${(r.epss*100).toFixed(2)}%`:null,
    r.patch==='unknown'?'Patch status unknown':'Patch '+r.patch,r.guidance?'Guidance available':null].filter(Boolean).join(' · ');
}
async function loadIntelligence() {
  const n=++intelRun;
  const params=new URLSearchParams({search:$('#intel-q').value,filter:$('#intel-filter').value,offset:intelOffset});
  const [{rows,sources},{feeds:catalog,history}]=await Promise.all([api('/api/advisories?'+params),api('/api/feeds')]);
  if(n!==intelRun)return;
  const feeds=$('#intel-sources');
  const key=JSON.stringify([catalog,sources]);
  if(feeds.lastKey!==key){
    feeds.replaceChildren();feeds.lastKey=key;
    for(const name of new Set([...catalog.map(c=>c.name),...sources.map(s=>s.name)])) {
      const s=sources.find(x=>x.name===name), config=catalog.find(c=>c.name===name);
      const row=el('div','tools');
      row.append(el('strong','',name),el('span','',s?.successful_at?`${s.records} records · ${fmtWhen(s.successful_at)}`:'Never synced'));
      if(s?.error)row.append(el('span','st-failed',s.error));
      if(config){
        const select=el('select');select.setAttribute('aria-label',name+' refresh interval');
        for(const m of new Set([0,15,60,360,1440,10080,config.minutes]))select.add(new Option(m?`Every ${m} min`:'Manual only',m));
        select.value=config.minutes;
        row.append(select,intelButton('Save schedule',async()=>{
          await api('/api/feeds',{method:'PUT',body:JSON.stringify({name,minutes:Number(select.value)})});
          toast('Schedule saved.','ok');intelReload(intelOffset);
        }),intelButton('Sync now',()=>importIntel(name)));
      }
      feeds.append(row);
    }
  }
  $('#feed-history').replaceChildren(...history.map(h=>el('p','hint',`${fmtWhen(h.finished_at)} · ${h.source} · ${h.trigger_kind} · ${h.error||h.records+' records'}`)));
  $('#intel-prev').disabled=!intelOffset;$('#intel-next').disabled=rows.length<=50;
  const box=$('#intel-list');box.replaceChildren();
  if(!rows.length)box.append(el('p','empty','No matching advisories. Check your sources and filters.'));
  for(const a of rows.slice(0,50)) {
    const b=intelButton('',()=>viewAdvisory(a.id));
    b.append(el('strong','',a.id+(a.title===a.id?'':' · '+a.title)),el('small','',intelTags(a)),
      el('small','',`${(a.labels||[]).map(l=>'#'+l+' ').join('')}${a.product||'Needs mapping'} · ${a.matched} assets matched · ${a.active} active · ${a.sources} sources · ${fmtWhen(a.updated_at)}`));
    box.append(b);
  }
}
async function openReview(id){
  $('#intel-q').value=id;
  $('#intel-filter').value='';
  intelOffset=0;
  location.hash='advisories?'+new URLSearchParams({q:id});
  await viewAdvisory(id);
}

function contextEditor(a,name,version){
  const section=el('section'),actions=el('div','tools');
  const note=el('textarea','context-note');
  note.setAttribute('aria-label','Additional context');
  note.placeholder='Package: php8.1-cli\nAffected builds and vendor references…\nChecks to review…';
  note.maxLength=12000;
  note.value=a.additional_context||'';
  const status=el('p','hint');
  status.setAttribute('role','status');
  const save=intelButton('Save context',async()=>{
    const context=note.value;
    const result=await api('/api/advisories/'+encodeURIComponent(a.id)+'/context',{
      method:'PUT',body:JSON.stringify({context,generation:a.generation})
    });
    a.generation=result.generation;
    a.additional_context=context;
    status.textContent=note.value===context?'Saved to this advisory. No changes were sent to assets.':'Saved previous draft. You have newer edits.';
  });
  const research=intelButton('Research',async()=>{
    if(!await confirmDialog('Research public advisory?', 'Send only '+a.id+' to Parallel for a web search. This may incur API charges. Your notes and inventory stay local. Review sources before using any version claims.',{okLabel:'Research'}))return;
    status.textContent='Researching vendor bulletins…';
    try{
      const data=await api('/api/advisories/'+encodeURIComponent(a.id)+'/research',{method:'POST'});
      const next=[note.value.trimEnd(),'Parallel research · unverified\n'+data.draft].filter(Boolean).join('\n\n');
      if(next.length>note.maxLength)throw new Error('Not enough room for research. Shorten your notes and try again.');
      note.value=next;
      status.textContent='Draft added. Verify the sources, then save context and review the inventory comparison below.';
    }catch(e){status.textContent=e.message;}
  });
  const prepare=intelButton('Use package in inventory check',()=>{
    const pkg=note.value.match(/^Package:\s*([^\r\n]{1,256})$/im)?.[1]?.trim();
    if(!pkg)return toast('Include a line such as “Package: php8.1-cli” in your context.','bad');
    name.value=pkg;
    if(!version.disabled)version.value='';
    name.focus();
    status.textContent='Draft package only. Check the name and version rules before comparing.';
  });
  note.oninput=()=>{status.textContent='Unsaved draft';};
  actions.append(save,research,prepare);
  section.append(el('h3','','Additional context'),el('p','hint','Write your own assessment or research vendor guidance. Save before leaving. Drafts cannot run commands or certify protection.'),note,actions,status);
  return {section,clean:()=>{if(note.value===(a.additional_context||''))return true;toast('Save your context before changing the assessment.','bad');return false;}};
}

function versionEditor(a,version) {
  const box=el('details','version-rules'),rows=el('div');
  box.open=a.rules.length>0;
  box.append(el('summary','','Vendor version ranges'),el('p','hint','Use the vendor’s binary package build for this exact release, including epoch and security backports. Introduced is inclusive; fixed is exclusive. No version rule proves runtime protection.'));
  if(a.rules.length&&!a.current)box.append(el('strong','st-failed','Expired or revised · check the bulletin again before saving.'));
  const entries=new Map();
  const add=(r={})=>{
    const row=el('div','tools'),platform=el('select');
    platform.setAttribute('aria-label','Version scheme');
    for(const [key,text] of [['ubuntu','Ubuntu · dpkg'],['debian','Debian · dpkg'],['windows-semver','Windows · SemVer']])platform.add(new Option(text,key));
    platform.value=r.platform||'ubuntu';
    const fields={platform};row.append(platform);
    for(const [key,label] of [['release','OS release'],['introduced','Introduced (optional)'],['fixed','First fixed build'],['reference','HTTPS vendor bulletin']]){
      const input=el('input');input.placeholder=label;input.setAttribute('aria-label',label);input.value=r[key]||'';fields[key]=input;row.append(input);
    }
    platform.onchange=()=>{fields.release.disabled=platform.value==='windows-semver';if(fields.release.disabled)fields.release.value='';};platform.onchange();
    entries.set(row,fields);
    row.append(intelButton('Remove',()=>{row.remove();entries.delete(row);version.disabled=entries.size>0;}));
    rows.append(row);version.disabled=true;
  };
  for(const r of a.rules)add(r);
  box.append(rows,intelButton('Add release rule',()=>{if(entries.size<16)add();else toast('Maximum 16 release rules.','bad');}));
  return {box,values:()=>[...entries.values()].map(fields=>Object.fromEntries(Object.entries(fields).map(([k,v])=>[k,v.value.trim()])))};
}
async function viewAdvisory(id, mapping,offset=0,search='',filter='') {
  const seq=++intelDetail;
  const data=await api('/api/advisories/'+encodeURIComponent(id)+'?'+new URLSearchParams({offset,search,filter}),mapping?{method:'PUT',body:JSON.stringify(mapping)}:{});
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
  const editor=versionEditor(a,version);
  const context=contextEditor(a,name,version);
  tools.append(name,version,intelButton('Save & compare inventory',async()=>{
    if(!context.clean())return;
    const rules=editor.values();
    if((rules.length||a.rules.length)&&!await confirmDialog('Confirm vendor review',`Save ${rules.length} reviewed ranges for ${name.value} on ${id}? This replaces the previous mapping. Verify the release, package and vendor bulletin before continuing.`))return;
    await viewAdvisory(id,{product:name.value,version:rules.length?'':version.value,rules,generation:a.generation});intelReload();
  }),intelButton('Reassess inventory',()=>context.clean()&&viewAdvisory(id)));
  box.append(labelTools('advisory',id,a.labels),history,context.section);
  box.append(el('h3','','Compare installed versions'),el('p','hint','Use the exact package name seen in Software usage. For distribution backports, review the vendor release rules. A version match alone does not establish exposure or protection.'),tools,editor.box);
  box.append(intelButton('Review approved checks',()=>{
    if(!context.clean())return;
    $('#mitigation-id').value=id;
    $('#mitigation-start').open=true;
    location.hash='mitigations';
  }));
  const scope=el('form','tools'),query=el('input'),matched=el('select');query.placeholder='Hostname prefix, IP or UUID';query.value=search;query.setAttribute('aria-label','Filter assessed assets');
  matched.add(new Option('All active hosts',''));matched.add(new Option('Product matches only','matched'));matched.value=filter;
  scope.append(query,matched,el('button','btn small','Find hosts'));scope.onsubmit=e=>{e.preventDefault();if(!context.clean())return;viewAdvisory(id,null,0,query.value,matched.value).catch(err=>toast(err.message,'bad'));};
  if(a.product)scope.append(link('Explore package →',fleetLink({package:a.product}),'btn small'));
  box.append(scope,pageButtons(offset,50,assets.length,n=>context.clean()&&viewAdvisory(id,null,n,search,filter)));
  if(!assets.length)box.append(el('p','hint','No matching assessments on this page.'));
  for(const asset of assets.slice(0,50)) {
    const row=el('div','line');
    row.append(el('strong','',asset.hostname),el('span','',asset.assessment),el('span','hint',[asset.name,asset.version,asset.source,asset.distribution?.id,asset.distribution?.release,asset.usage,asset.rule&&`Fixed from ${asset.rule.fixed}`,asset.observed&&fmtWhen(asset.observed)].filter(Boolean).join(' · ')),intelButton('Evidence',()=>openAgentDetail(asset)));
    box.append(row);
  }
  box.scrollIntoView({block:'start'});
}
