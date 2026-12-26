"use strict";

// Keep inventory and model-generated context separate. All agent values are text.
let activeProfile;

function openAgentDetail(agent) {
  const box = $('#asset-modal');
  const title = el('h2','asset-host',agent.hostname);
  title.id = 'profile-title';
  const head = el('div','asset-head');
  const badges = el('div','tools');
  const refresh=el('button','btn small','Refresh Context');
  refresh.disabled=true;
  refresh.title='Request fresh system and software data at check-in. Agent opt-ins still apply.';
  head.append(title,badges,refresh);
  const navigation = el('div','tools profile-navigation');
  const notice = el('p','profile-notice','Loading asset…');
  const body = el('div','profile-body');
  const view = {id:agent.id,agent,tab:'Summary',body,title,badges,notice};
  activeProfile = view;
  view.refresh=refresh;
  refresh.onclick=async()=>{
    refresh.disabled=true;
    try {
      await api('/api/agents/'+view.id+'/refresh',{method:'POST'});
      view.pending=true;
      view.notice.textContent='Refresh queued · waiting for the agent to check in.';
      setTimeout(()=>{if(activeProfile===view)refreshAssetProfile();},1500);
    } catch(e){refresh.disabled=false;toast(e.message,'bad');}
  };
  for (const tab of ['Summary','Software & ports','Activity','Commands','Planner context']) {
    const button = el('button','btn small',tab);
    button.type = 'button';
    button.setAttribute('aria-pressed',String(tab === view.tab));
    button.onclick = () => {
      for (const other of navigation.children) other.setAttribute('aria-pressed',String(button===other));
      view.tab = tab;
      body.replaceChildren();
      body.scrollTop = 0;
      if (tab === 'Commands') loadAssetCommands(view);
      else if (tab === 'Planner context') renderAssetContext(view);
      else renderAssetProfile(view);
    };
    navigation.append(button);
  }
  box.replaceChildren(head,navigation,notice,body);
  $('#asset-overlay').classList.remove('hidden');
  $('#asset-close').focus();
  refreshAssetProfile();
}

async function refreshAssetProfile() {
  const view = activeProfile;
  if (!view || view.loading) return;
  view.loading = true;
  try {
    const agent = await api('/api/agents/' + view.id, {cache:'no-store'});
    if (activeProfile !== view || $('#asset-overlay').classList.contains('hidden')) return;
    view.agent = agent;
    view.title.textContent = agent.hostname;
    view.badges.replaceChildren(el('span','dot '+(agent.connected?'dot-ok':'dot-dim')),
      el('span','',agent.connected?'Connected':'Offline'),el('span','mode '+agent.mode,agent.mode),
      el('span','agent-status st-'+agent.status,agent.status));
    view.notice.textContent = agent.last_seen_at ? 'Last check-in · ' + new Date(agent.last_seen_at).toLocaleString() : 'No check-ins recorded';
    clearTimeout(view.timer);
    const pending=agent.facts.refreshing;
    view.refresh.disabled=pending||agent.status!=='active';
    view.refresh.textContent=pending?'Refresh queued…':'Refresh Context';
    if(pending){
      view.notice.textContent+=' · Waiting for fresh inventory. Older agents may need an upgrade.';
      view.timer=setTimeout(()=>{if(activeProfile===view&&!$('#asset-overlay').classList.contains('hidden'))refreshAssetProfile();},3500);
    }else if(view.pending){
      const disabled=[!agent.facts.system_profile&&'system profile',!agent.facts.software_inventory&&'software'].filter(Boolean);
      view.notice.textContent+=disabled.length?' · Not reported: '+disabled.join(', ')+'. Check local opt-ins.':' · Context refreshed';
    }
    view.pending=pending;
    view.badges.append(labelTools('asset',agent.id,agent.facts.labels));
    if(view.tab==='Planner context')renderAssetContext(view);
    else renderAssetProfile(view);
  } catch (e) {
    view.notice.textContent = 'Could not refresh this profile: ' + e.message;
  } finally { view.loading = false; }
}

function profileFacts(title,pairs) {
  const section = el('div','asset-section');
  const list = el('dl','asset-facts');
  for (const [label,value] of pairs) list.append(el('dt','',label),el('dd','',value ?? 'Not reported'));
  section.append(el('h3','',title),list);
  return section;
}

function profileCapacity(label,total,available) {
  const card = el('div','profile-capacity');
  card.append(el('span','',label));
  if (!total || available == null) {
    card.append(el('strong','',total ? (total / 2**30).toFixed(1)+' GiB total' : 'Not reported'));
    return card;
  }
  const used = Math.max(0,Math.min(100,(1-available/total)*100));
  const meter = el('progress');
  meter.max = 100;
  meter.value = used;
  meter.setAttribute('aria-label',label+' used');
  if (used >= 90) card.classList.add('pressure');
  card.append(el('strong','',used.toFixed(1)+'% used'),meter,
    el('small','',(available/2**30).toFixed(1)+' GiB available of '+(total/2**30).toFixed(1)+' GiB'));
  return card;
}

function renderAssetProfile(view) {
  const a = view.agent;
  const f = a.facts;
  const date = value => value ? new Date(value).toLocaleString() : null;
  const duration = s => s == null ? null : `${Math.floor(s/86400)}d ${Math.floor(s/3600)%24}h ${Math.floor(s/60)%60}m ${s%60}s`;
  if (view.tab === 'Software & ports') return renderSoftware(view, f?.software_inventory);
  if (view.tab === 'Activity') {
    const events = (a.activity || []).map(event => {
      const row = el('div','profile-event');
      const fields = Array.isArray(event.fields) ? ' · '+event.fields.map(k=>k.replaceAll('_',' ')).join(', ') : '';
      row.append(el('time','',date(event.ts)),el('span','',event.event.replaceAll(/[._]/g,' ') + fields));
      return row;
    });
    view.body.replaceChildren(el('p','','Latest 25 recorded events. Routine check-ins are not logged.'),
      ...(events.length ? events : [el('p','','No activity recorded.')]));
    return;
  }
  if (view.tab !== 'Summary' || !f) return;
  const p = f.system_profile;
  const nodes = [];
  if (p) {
    const capacities = el('div','profile-capacities');
    capacities.append(profileCapacity('Physical memory',p.memory_bytes,p.available_memory_bytes),
      profileCapacity('System volume',p.storage_bytes,p.free_storage_bytes));
    nodes.push(capacities);
  } else {
    nodes.push(el('p','profile-hint','Extended inventory is not reported. To opt in on an updated agent, create system-profile.enabled in its state directory and restart it.'));
  }
  const reboot = p?.reboot_hint == null ? null : p.reboot_hint ? 'Reboot marker present' : 'No reboot marker observed';
  nodes.push(profileFacts('System · last check-in',[
    ['Operating system',p?.os_version || a.os || null],['Architecture',p?.architecture],
    ['Processor',p?.processor],['Logical CPUs',p?.logical_cpus],['Host uptime',duration(f.host_uptime_secs)],['Update signal',reboot]
  ]));
  nodes.push(profileFacts('Agent & identity',[
    ['Agent version',a.agent_version || null],['Agent uptime',duration(f.agent_uptime_secs)],
    ['Last IP',a.last_ip],['Enrolled',date(f.enrolled_at)],['Certificate expires',date(a.cert_not_after)],['Agent ID',a.id]
  ]));
  if (a.traffic) {
    const pair = el('div','traffic-pair');
    pair.append(...trafficPair(a.traffic));
    nodes.push(el('h3','profile-heading','Traffic · since node start'),pair);
  }
  nodes.push(profileFacts('Operations · retained instructions',[
    ['Current session',a.session?.phase || 'None'],['Completed',f.completed],['Failed',f.failed],['Awaiting approval',f.awaiting_approval]
  ]));
  view.body.replaceChildren(link('View mitigation campaigns for this asset →','mitigations?agent='+a.id,'btn small'),...nodes);
}

function renderSoftware(view, data) {
  const box = view.body;
  if (!data) {
    box.replaceChildren(el('p','profile-hint','No software inventory reported. To opt in, create software-inventory.enabled in the agent state directory and restart the agent.'));
    return;
  }
  if (box.querySelector('.software-list') && view.softwareTime === data.collected_at) return;
  view.softwareTime = data.collected_at;
  const search = el('input');
  search.type = 'search';
  search.placeholder = 'Filter by program, publisher or TCP port';
  search.setAttribute('aria-label',search.placeholder);
  search.value = view.softwareFilter || '';
  const download = el('button','btn small','Download programs.csv');
  download.type = 'button';
  download.disabled = !data.programs.length;
  download.onclick = () => {
    // Do not let spreadsheet apps evaluate formulas from agent-reported fields.
    const quote = value => '"' + String(value).replace(/^\s*[=+@-]/,m=>"'"+m).replaceAll('"','""') + '"';
    const rows = data.programs.map(p=>[p.name,p.version,p.publisher,p.source].map(quote).join(','));
    const a = el('a');
    a.href = URL.createObjectURL(new Blob(['\uFEFFDisplayName,DisplayVersion,Publisher,Source\r\n'+rows.join('\r\n')],{type:'text/csv;charset=utf-8'}));
    a.download = 'programs.csv';
    a.click();
    setTimeout(()=>URL.revokeObjectURL(a.href),1000);
  };
  const tools = el('div','tools software-tools');
  tools.append(search,download);
  const list = el('div','software-list');
  const notice = el('p','profile-hint','Measured '+new Date(data.collected_at).toLocaleString()+(data.partial ? ' · Partial inventory — some entries unavailable or omitted.' : ''));
  box.replaceChildren(notice,tools,list);
  const origins = {system_package:'System package',non_os:'Non-OS',unknown:'Unknown'};
  const listeners = data.listeners.map(l=>[l.process,'TCP '+l.tcp_port,origins[l.origin] || 'Unknown',l.package || '—']);
  const programs = data.programs.map(p=>[p.name,p.version || '—',p.publisher || '—',p.source]);
  function section(title,headers,rows,query) {
    const matches = rows.filter(row=>row.join(' ').toLowerCase().includes(query));
    list.append(el('h3','profile-heading',`${title} · ${matches.length} of ${rows.length}`));
    if (!matches.length) return list.append(el('p','profile-hint',query ? 'No matches.' : 'None reported.'));
    const table = el('table');
    const head = table.createTHead().insertRow();
    headers.forEach(h=>head.append(el('th','',h)));
    const body = table.createTBody();
    let index = 0;
    const more = el('button','btn small','Show more');
    more.type = 'button';
    more.onclick = () => {
      for (const fields of matches.slice(index,index+100)) {
        const row = body.insertRow();
        fields.forEach(v=>row.append(el('td','',v)));
      }
      index += 100;
      more.hidden = index >= matches.length;
    };
    list.append(table,more);
    more.onclick();
  }
  search.oninput = () => {
    view.softwareFilter = search.value;
    const q = search.value.trim().toLowerCase();
    list.replaceChildren();
    section('Listening processes',['Process','Port','Origin','Package'],listeners,q);
    section('Installed programs',['Name','Version','Publisher','Source'],programs,q);
  };
  search.oninput();
}

function renderAssetContext(view) {
  const a = view.agent;
  const facts = profileFacts('Planner assessment · not verified inventory',[
    ['Context',a.context_statement || null],['Version',a.context_version],['Last planner summary',a.latest_findings || null]
  ]);
  view.body.replaceChildren(facts);
  const snapshot = a.facts?.software_inventory;
  if (snapshot) view.body.append(el('p','profile-hint',`Measured separately: ${snapshot.programs.length} programs and ${snapshot.listeners.length} TCP listeners. See Software & ports. The model receives a bounded sample, prioritizing task matches.`));
  if (!a.context_frame || !Object.keys(a.context_frame).length) return;
  const raw = JSON.stringify(a.context_frame,null,2);
  const copy = el('button','btn small','Copy context JSON');
  copy.onclick = () => copyText(raw,copy);
  view.body.append(copy,el('pre','asset-frame',raw));
}

async function loadAssetCommands(view) {
  const list = el('div','asset-hist','Loading history…');
  view.body.replaceChildren(el('p','','Command & output history · latest 40'),list);
  try {
    const rows = await api('/api/history?agent='+view.id+'&limit=40');
    list.replaceChildren(...rows.map(row=>historyEntry(row,false)));
    if (!rows.length) list.textContent = 'No commands have run on this host yet.';
  } catch (e) { list.textContent = 'History unavailable: '+e.message; }
}
