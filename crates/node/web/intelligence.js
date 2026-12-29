'use strict';
let intelOffset=0, intelRun=0, intelDetail=0, intelAssetsRun=0;
let intelSelected='', intelPending=false, intelDirty=()=>false;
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
  return [r.review_due?'Version rules need review':r.rule_count?`${r.rule_count} reviewed range${r.rule_count===1?'':'s'}`:null,r.kev?'Known exploited':null,r.cvss!=null?'CVSS '+r.cvss:null,r.epss!=null?`EPSS ${(r.epss*100).toFixed(2)}%`:null,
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
  const box=$('#intel-list'),page=rows.slice(0,50);
  $('#intel-count').textContent=page.length ? (intelOffset+1)+'–'+(intelOffset+page.length)+(rows.length>50?' +':'') : '0 results';
  const pageKey=JSON.stringify([intelOffset,page]);
  if(box.lastKey!==pageKey){
    box.lastKey=pageKey;
    box.replaceChildren();
    if(!page.length)box.append(el('p','empty','No matching advisories. Check sources and filters.'));
    for(const a of page) {
      const b=intelButton('',()=>viewAdvisory(a.id));
      b.dataset.id=a.id;
      const heading=el('span','intel-row-head');
      heading.append(el('strong','',a.id));
      if(a.kev)heading.append(el('span','intel-badge','KEV'));
      else if(a.cvss!=null)heading.append(el('small','','CVSS '+a.cvss));
      const info=[a.product||'Unmapped',a.matched+' matched',a.review_due?'Review due':'',...(a.labels||[]).map(l=>'#'+l)];
      b.append(heading);
      if(a.title&&a.title!==a.id)b.append(el('span','intel-feed-title',a.title));
      b.append(el('small','',info.filter(Boolean).join(' · ')));
      box.append(b);
    }
    markSelected();
  }
  if(!intelPending&&!intelDirty()&&!page.some(a=>a.id===intelSelected)){
    if(page.length)await viewAdvisory(page[0].id,null,false);
    else if(intelSelected){
      intelSelected='';
      intelAssetsRun++;
      for(const [sel,title] of [['#intel-detail','Parameters'],['#intel-assets','Assets']]){
        $(sel).replaceChildren(el('h2','',title),el('p','hint','Select an advisory in the feed.'));
      }
    }
  }
}
function markSelected(){
  for(const item of document.querySelectorAll('#intel-list button')){
    item.setAttribute('aria-pressed',String(item.dataset.id===intelSelected));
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
  const results=el('div','intel-results');
  const research=intelButton('Research',async()=>{
    status.textContent='Searching Parallel for '+a.id+'…';
    research.textContent='Researching…';
    results.replaceChildren();
    try{
      const data=await api('/api/advisories/'+encodeURIComponent(a.id)+'/research',{method:'POST'});
      if(!data.sources.length){
        status.textContent='No matching public sources found for '+a.id+'. Check the ID or retry later.';
        return;
      }
      status.textContent=data.sources.length+' public sources · verify the excerpts before using version information.';
      for(const source of data.sources){
        const row=el('details'),title=el('summary','',source.title||source.url);
        const url=el('a','','Open '+new URL(source.url).hostname+' ↗');
        url.href=source.url;url.target='_blank';url.rel='noopener noreferrer';
        row.append(title,el('p','',source.excerpt),url,intelButton('Add to context',()=>{
          const next=[note.value.trimEnd(),'Parallel · unverified\n'+source.title+'\n'+source.excerpt+'\n'+source.url].filter(Boolean).join('\n\n');
          if(next.length>note.maxLength)return toast('Not enough room. Shorten the context first.','bad');
          note.value=next;
          note.oninput();
        }));
        results.append(row);
      }
      results.firstChild.open=true;
    }catch(e){status.textContent=e.message;}
    finally{research.textContent='Research';}
  });
  const publicId=/^(CVE-\d{4}-\d{4,19}|EUVD-\d{4}-\d{1,19})$/.test(a.id);
  research.disabled=!publicId;
  research.classList.add('primary');
  const heading=el('h3','intel-row-head','Additional context');
  heading.append(research);
  const prepare=intelButton('Use package in inventory check',()=>{
    const pkg=note.value.match(/^Package:\s*([^\r\n]{1,256})$/im)?.[1]?.trim();
    if(!pkg)return toast('Include a line such as “Package: php8.1-cli” in your context.','bad');
    name.value=pkg;
    if(!version.disabled)version.value='';
    name.focus();
    status.textContent='Draft package only. Check the name and version rules before comparing.';
  });
  note.oninput=()=>{status.textContent='Unsaved draft';};
  actions.append(save,prepare);
  section.append(heading,el('p','hint',publicId?'Research sends only the public ID to Parallel. Notes and assets stay local.':'Web research is available for public CVE and EUVD IDs only.'),status,results,note,actions);
  return {section,dirty:()=>note.value!==(a.additional_context||'')};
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
function advisoryTaskButton(id) {
  const button=intelButton('Convert Entry to Task',async()=>{
    if(intelDirty() && !await confirmDialog('Use saved advisory details?', 'Unsaved edits will stay here. The local model will use the saved context and mapping only.',{okLabel:'Use saved details'}))return;
    button.textContent='Drafting question locally…';
    try {
      const proposal=await api('/api/advisories/'+encodeURIComponent(id)+'/task-question',{method:'POST'});
      if(!button.isConnected || state.currentView!=='advisories' || intelSelected!==id ||
         !$('#ask-modal-overlay').classList.contains('hidden'))return;
      openAskModal(proposal);
    } finally {button.textContent='Convert Entry to Task';}
  });
  button.classList.add('primary');
  button.title='Draft a read-only question using the local model. Nothing runs until you confirm.';
  return button;
}

function advisoryData(id,offset=0,search='',filter='',mapping=null){
  return api('/api/advisories/'+encodeURIComponent(id)+'?'+new URLSearchParams({offset,search,filter}),
    mapping?{method:'PUT',body:JSON.stringify(mapping)}:{});
}

async function viewAdvisory(id,mapping,focus=true){
  if(!mapping && id===intelSelected){
    if(focus && matchMedia('(max-width: 899px)').matches)$('#intel-detail').scrollIntoView({block:'start'});
    return;
  }
  if(!mapping && intelDirty() && !await confirmDialog('Discard unsaved edits?', 'Your context or comparison parameters have not been saved.',{okLabel:'Discard'}))return;
  const seq=++intelDetail;
  intelPending=true;
  let data;
  try {data=await advisoryData(id,0,'','',mapping);}
  finally {if(seq===intelDetail)intelPending=false;}
  if(seq!==intelDetail)return;
  const {advisory:a,revisions,assets}=data;
  intelAssetsRun++;
  intelSelected=id;
  markSelected();
  const box=$('#intel-detail');
  const title=el('h2','','Parameters');
  title.append(el('span','intel-id',id));
  box.replaceChildren(title);
  if(a.title&&a.title!==id)box.append(el('strong','',a.title));
  box.append(el('p','hint',intelTags(a)),advisoryTaskButton(id));
  const history=el('details');
  history.append(el('summary','','Source history · '+revisions.length));
  for (const {source,report:r,received_at:when} of revisions) {
    const entry=el('details');entry.open=revisions.length===1;
    entry.append(el('summary','',source+' · '+fmtWhen(when)+' · patch '+r.patch));
    for (const text of [r.published,r.title,r.description,r.link,r.mitigation && 'Publisher guidance: '+r.mitigation]) if(text)entry.append(el('p','',text));
    history.append(entry);
  }
  const tools=el('div','tools intel-fields');
  const name=el('input');name.placeholder='Exact inventory name';name.value=a.product||'';
  const version=el('input');version.placeholder='Optional';version.value=a.version||'';
  for(const [text,input] of [['Package name',name],['Exact version',version]]){
    const label=el('label','',text);label.append(input);tools.append(label);
  }
  const editor=versionEditor(a,version);
  const context=contextEditor(a,name,version);
  const params=()=>JSON.stringify([name.value,version.value,editor.values()]);
  const initial=params();
  intelDirty=()=>context.dirty()||params()!==initial;
  const compare=intelButton('Save & compare inventory',async()=>{
    if(context.dirty())return toast('Save your context before changing the assessment.','bad');
    const rules=editor.values();
    if((rules.length||a.rules.length)&&!await confirmDialog('Confirm vendor review','Save '+rules.length+' reviewed range'+(rules.length===1?'':'s')+' for '+name.value+' on '+id+'? This replaces the previous mapping. Verify the release, package and vendor bulletin before continuing.'))return;
    await viewAdvisory(id,{product:name.value,version:rules.length?'':version.value,rules,generation:a.generation});
    intelReload(intelOffset);
    if(matchMedia('(max-width: 899px)').matches)$('#intel-assets').scrollIntoView({block:'start'});
  });
  compare.classList.add('primary');
  const metadata=el('div','tools intel-meta');
  metadata.append(history,labelTools('advisory',id,a.labels));
  box.append(metadata,context.section,el('h3','','Compare installed versions'),tools,editor.box,compare,
    intelButton('Review approved checks',()=>{
      if(intelDirty())return toast('Save your edits first.','bad');
      $('#mitigation-id').value=id;
      $('#mitigation-start').open=true;
      location.hash='mitigations';
    }));
  box.scrollTop=0;
  renderAssessments(a,assets);
  if(focus && !mapping && matchMedia('(max-width: 899px)').matches)box.scrollIntoView({block:'start'});
}

function renderAssessments(a,assets,offset=0,search='',filter=''){
  const box=$('#intel-assets'),heading=el('h2','','Assets');
  heading.append(el('small','',a.id));
  const scope=el('form','tools intel-filter'),query=el('input'),matched=el('select');
  query.placeholder='Hostname, IP or UUID';query.value=search;query.setAttribute('aria-label','Filter assessed assets');
  matched.setAttribute('aria-label','Asset scope');
  matched.add(new Option('All active hosts',''));matched.add(new Option('Product matches only','matched'));matched.value=filter;
  const load=async(n,q=search,f=filter)=>{
    const seq=++intelAssetsRun;
    const updated=await advisoryData(a.id,n,q,f);
    if(seq!==intelAssetsRun||a.id!==intelSelected)return;
    if(updated.advisory.generation!==a.generation)return toast('Advisory changed. Reload before comparing.','bad');
    renderAssessments(a,updated.assets,n,q,f);
  };
  scope.append(query,matched,el('button','btn small','Find hosts'));
  scope.onsubmit=e=>{e.preventDefault();load(0,query.value,matched.value).catch(err=>toast(err.message,'bad'));};
  const description=a.product?'Saved mapping: '+a.product+(a.version?' · '+a.version:''):'Enter a package name and save the comparison to assess these hosts.';
  box.replaceChildren(heading,el('p','hint',description),scope);
  const actions=el('div','tools');
  actions.append(intelButton('Reassess inventory',()=>load(0,query.value,matched.value)));
  if(a.product)actions.append(link('Explore package →',fleetLink({package:a.product}),'btn small'));
  box.append(actions,pageButtons(offset,50,assets.length,n=>load(n)));
  if(!assets.length)box.append(el('p','empty','No matching assessments on this page.'));
  for(const asset of assets.slice(0,50)) {
    const row=el('div','intel-asset'),head=el('div','intel-row-head');
    const tone=asset.assessment==='In affected version range'?'bad':
      /^(Potential|Exact|Other|Review)/.test(asset.assessment)?'warn':
      /^(Before reviewed|At or above)/.test(asset.assessment)?'ok':'neutral';
    head.append(el('strong','',asset.hostname),intelButton('Evidence',()=>openAgentDetail(asset)));
    const evidence=[asset.name,asset.version,asset.source,asset.distribution?.id||asset.os,asset.distribution?.release,asset.usage,asset.rule&&'Fixed from '+asset.rule.fixed,asset.observed&&fmtWhen(asset.observed)];
    row.append(head,el('span','intel-verdict '+tone,asset.assessment),el('small','',evidence.filter(Boolean).join(' · ')));
    box.append(row);
  }
  box.append(el('p','hint','Inventory matches do not prove vulnerability. Missing evidence does not establish safety.'));
  box.scrollTop=0;
}
