"use strict";

const approvalNotes = new Map();
const pages = [...document.querySelectorAll('#rail a:not(.wordmark)')];
for (const page of pages) page.dataset.title = page.textContent.trim();
const stages = ['Detected', 'Reviewed', 'Remediation pending', 'Verified', 'Resolved'];
let polling = false, queued = false, lastReport;

function navigate() {
  clearTimeout(fleetTimer);
  const route = location.hash.slice(1).split('?')[0];
  if(route==='inventory')fleetRoute();
  if(route==='mitigations')planRoute();
  if(route==='history')populateHistoryFilter();
  if(route==='advisories'&&location.hash.includes('?')){$('#intel-q').value=new URLSearchParams(location.hash.split('?')[1]).get('q')||'';$('#intel-filter').value='';intelOffset=0;}
  const task = /^task\/([0-9a-f-]{36})$/i.exec(route);
  const page = pages.find(a => a.hash === '#' + (task ? 'asks' : route)) || pages[0];
  for (const a of pages) {
    if (a === page) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
  state.tab = page.hash.slice(1);
  state.taskId = task?.[1];
  state.currentView = task ? 'task' : ['asks','approvals','history'].includes(state.tab) ? 'main' : state.tab;
  for (const view of document.querySelectorAll('main > section')) view.classList.toggle('hidden', view.id !== state.currentView + '-view');
  for (const pane of document.querySelectorAll('.tab-pane')) pane.classList.toggle('active', pane.id === 'tab-' + state.tab);
  $('#page-title').textContent = task ? 'Task details' : page.dataset.title;
  document.title = 'AInguard · ' + $('#page-title').textContent;
  $('#asset-overlay').classList.add('hidden');
  if (task) $('#run').textContent = 'Loading execution…';
  window.scrollTo(0,0);
  refreshAll();
}

async function refreshAll() {
  if (polling) { queued = true; return; }
  polling = true;
  try {
    await loadFleetSummary();
    const status = loadStatus();
    const work = [status, state.tab==='approvals'?loadApprovals():loadApprovalCount()];
    if (!$('#asset-overlay').classList.contains('hidden')) work.push(refreshAssetProfile());
    switch (state.currentView) {
      case 'overview': work.push(overview()); break;
      case 'task': work.push(taskDetail(state.taskId)); break;
      case 'inventory': work.push(refreshFleet(),loadProbes().then(loadProbeDetail)); break;
      case 'procedures': work.push(loadProcedures()); break;
      case 'health': work.push(health(),status.then(loadMonitoring)); break;
      case 'usage': work.push(loadUsage()); break;
      case 'advisories': work.push(loadIntelligence()); break;
      case 'mitigations': work.push(loadMitigations()); break;
      case 'findings': work.push(loadFindings()); break;
      case 'main':
        if (state.tab === 'asks') work.push(loadAsks());
        if (state.tab === 'history') work.push(loadHistory());
    }
    const failed = (await Promise.allSettled(work)).find(r => r.status === 'rejected');
    if (failed) throw failed.reason;
    if (!queued && state.currentView === 'overview') renderOverview();
    if (!queued && state.currentView === 'health') renderHealth();
    $('#refresh-error').classList.add('hidden');
    $('#fresh').textContent = 'Updated ' + new Date().toLocaleTimeString();
  } catch (e) {
    $('#fresh').textContent = 'Not current';
    if (e.message !== 'unauthorized') {
      $('#refresh-error').textContent = 'Refresh failed: ' + e.message;
      $('#refresh-error').classList.remove('hidden');
    }
  } finally {
    polling = false;
    if (queued) { queued = false; refreshAll(); }
  }
}

function link(label, dest, cls = 'line') {
  const a = el('a', cls, label);
  a.href = '#' + dest;
  return a;
}
function line(label, value, dest) {
  const row = dest ? link('', dest) : el('div','line');
  row.append(el('span','',label),el('strong','',value));
  return row;
}
function connected() { return state.fleet.connected; }
async function overview() {
  state.overview = await api('/api/overview');
}
function renderOverview() {
  const online = connected(), total = state.fleet.total, pending = state.pendingCount||0;
  const {open,critical,resolved,recent} = state.overview;
  const failures = recent.filter(failureReason).length;
  const stats = [
    ['Connected',online + ' / ' + total,'inventory','Fleet inventory'],
    ['Open findings',open,'findings',critical + ' critical'],
    ['Resolved',resolved,'findings','Operator recorded'],
    ['Pending decisions',pending,'approvals','Review approvals']
  ];
  $('#metrics').replaceChildren(...stats.map(([name,value,dest,desc]) => {
    const card = link(name,dest,'metric');
    card.append(el('strong','',value),el('span','',desc + ' →'));
    return card;
  }));
  renderFleetGroups(globalFleet,$('#fleet-overview'),'platform',{});
  $('#legend').textContent = total ? `Software inventory · as of ${new Date(globalFleet.as_of).toLocaleTimeString()} · not a protection verdict` : 'No agents yet. Enroll your first agent using the node CLI.';
  $('#sessions').replaceChildren(...['missing','partial','stale'].map(key=>line('Inventory · '+key,state.fleet[key],fleetLink({coverage:key}))));
  $('#attention').replaceChildren(line('Awaiting approval',pending,'approvals'),line('Offline agents',total-online,fleetLink({connection:'Offline'})),link('Investigate control drift →','mitigations?posture=drift'),line('Failures in last ' + recent.length + ' steps',failures,'history'));
  $('#feed').replaceChildren(...recent.slice(0,7).map(r => {
    const row = link('',r.ask_id ? 'task/' + r.ask_id : 'history','event');
    const time = el('time','',fmtWhen(r.created_at));
    time.title = new Date(r.created_at).toLocaleString();
    row.append(time,el('span','chip-status st-' + r.status,r.status.replaceAll('_',' ')),el('span','',r.origin || r.purpose || 'Session instruction'),el('code','',r.hostname));
    return row;
  }));
  if (!recent.length) $('#feed').append(link('No activity yet. View schedules →','procedures'));
}

async function taskDetail(id) {
  const ask = await api('/api/asks/' + id);
  if (state.taskId !== id) return;
  const box = $('#run');
  const snapshot = JSON.stringify(ask);
  if (state.taskSnapshot === snapshot && box.querySelector('progress')) return;
  state.taskSnapshot = snapshot;
  const steps = ask.targets.length;
  const waiting = ask.targets.filter(t => t.verification === 'pending' || ['pending','approved','dispatched','awaiting_approval'].includes(t.status)).length;
  const failed = ask.targets.filter(t => t.verification ? ['failed','unverified'].includes(t.verification) : failureReason(t)).length;
  const bar = el('progress');
  bar.max = steps || 1;
  bar.value = steps - waiting;
  bar.setAttribute('aria-label','Finished steps');
  box.replaceChildren(el('h2','',`${steps - waiting} of ${steps} steps finished · ${failed} unsuccessful`),bar);
  renderAskDetailInto(box, ask);
}

async function health() {
  [state.outcomes,state.procedures] = await Promise.all([api('/api/outcomes'),api('/api/procedures')]);
}
function trafficPair(sample) {
  return ['received','sent'].map((key,i) => {
    const item = el('div', 'traffic-direction');
    const rate = sample[key + '_per_second'] / 1e6;
    const total = sample[key + '_bytes'] / 1e6;
    const speed = rate > 0 && rate < 0.00001 ? '<0.00001' : rate.toFixed(5);
    item.append(el('span','',i ? '↑ Outbound' : '↓ Inbound'),
      el('strong','',speed + ' MB/s'),
      el('span','',total.toLocaleString(undefined,{minimumFractionDigits:3,maximumFractionDigits:5}) + ' MB total'));
    return item;
  });
}

function renderTraffic(t) {
  for (const id of ['traffic-summary','traffic-detail']) $('#' + id).classList.remove('hidden');
  for (const id of ['traffic-overview','traffic-health']) {
    const box = $('#' + id);
    if (t) box.replaceChildren(...trafficPair(t.total));
    else box.textContent = 'Collecting the first 5-second sample…';
  }
  $('#traffic-channels').replaceChildren();
  $('#traffic-period').textContent = '';
  if (!t) return;
  const seconds = t.uptime_secs;
  $('#traffic-period').textContent = 'Since start · ' + Math.floor(seconds/3600) + 'h ' + Math.floor(seconds/60)%60 + 'm ' + seconds%60 + 's';
  for (const [label,key] of [['Agents & enrollment','fleet'],['Operator console','console'],['AI provider · HTTP bodies','ai']]) {
    const row = el('div','traffic-channel');
    const pair = el('div','traffic-pair');
    pair.append(...trafficPair(t[key]));
    row.append(el('span','',label),pair);
    $('#traffic-channels').append(row);
  }
}

function renderDiagnostics(d) {
  const result = item => item ? [item.ok ? 'Success' : item.message, item.latency_ms + ' ms', new Date(item.at).toLocaleString()].join(' · ') : 'Not observed yet';
  for (const id of ['health-ai','ai-live']) $('#' + id).classList.remove('hidden');
  for (const id of ['health-diagnostics','settings-diagnostics']) {
    $('#' + id).replaceChildren(
      line('Planner cooldown',d.cooldown_secs ? d.cooldown_secs + ' s remaining' : 'Not in cooldown'),
      line('Last inference request',result(d.last_request)),
      line('Last manual test',result(d.last_test)));
  }
}

function renderDefaults(s) {
  if ('traffic' in s) renderTraffic(s.traffic);
  if (s.diagnostics) renderDiagnostics(s.diagnostics);
  state.hasMonitoring = s.monitoring;
  state.traffic = s.traffic;
  state.diagnostics = s.diagnostics;
  if (state.currentView === 'settings' && s.provider_settings) loadProviderSettings();
  const counts = Object.entries(state.fleet.modes);
  const summary = counts.filter(([,n]) => n).map(([mode,n]) => numberOf(n) + ' ' + mode).join(' · ');
  const processing = s.external_processing ? 'External provider configured' : 'Loopback endpoint configured';
  $('#mode-summary').textContent = (state.fleet.active ? numberOf(state.fleet.active)+' active' : 'No active agents') + ' · ' + (s.external_processing ? 'External AI' : 'Loopback AI');
  $('#mode-summary').title=summary;
  const r = s.retention;
  if (!r) return;
  const retention = days => !r.enabled ? 'Pruning disabled' : days ? days + ' days' : 'No expiry';
  $('#defaults').replaceChildren(
    line('Active agent modes', summary || 'None'),
    line('Concurrent changes', s.max_concurrent_change === 0 ? 'Unlimited' : s.max_concurrent_change),
    line('AI processing', processing),
    el('p','',s.external_processing ? 'Provider processing may send host context, tasks and output outside your network.' : 'A loopback endpoint can still forward data. Verify the provider configuration.'),
    line('Instruction results', retention(r.results_days)),
    line('Terminal instructions', retention(r.instructions_days)),
    line('Audit records', retention(r.audit_days)),
    line('Operator findings', 'No automatic expiry'),
    el('p','','Deleting an instruction also removes its result. Monitor agents report inventory and connectivity only. Passive mode permits package changes.')
  );
}
function renderHealth() {
  renderMonitoring();
  const enabled = state.procedures.filter(p => p.enabled).length;
  $('#components').replaceChildren(line('Node API','Responding'),line('Database','Read successful'),line('Planner configuration',state.planner + ' · configured'),line('Enabled schedules',enabled,'procedures'),line('Connected agents',connected() + ' / ' + state.fleet.total,'inventory'),line('Change dispatch',state.blastPaused ? 'Paused' : 'Subject to policy'));
  const days = new Map();
  for (const r of state.outcomes) {
    if (!days.has(r.day)) days.set(r.day,[]);
    days.get(r.day).push(r.total + ' ' + r.status.replaceAll('_',' '));
  }
  $('#trend').replaceChildren(...Array.from(days,([day,items]) => line(day,items.join(' · '))));
  if (!days.size) $('#trend').textContent = 'No instruction records in this period.';
  const monitoring = state.monitoring ? {...state.monitoring, agents:undefined} : undefined;
  lastReport = {monitoring,traffic:state.traffic,diagnostics:state.diagnostics,asOf:new Date().toISOString(),connected:connected(),agents:state.fleet.total,enabledSchedules:enabled,paused:state.blastPaused,outcomes:state.outcomes};
}
$('#report').onclick = () => {
  if (!lastReport) return;
  const a = el('a');
  a.download = 'ainguard-report.json';
  a.href = URL.createObjectURL(new Blob([JSON.stringify(lastReport,null,2)],{type:'application/json'}));
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href),1000);
};

let findingOffset=0,findingSeq=0,findingTimer;
async function loadFindings() {
  const seq=++findingSeq;
  const params=new URLSearchParams({offset:findingOffset,q:$('#find-search').value,resolved:$('#include-resolved').checked});
  const [findings,summaries] = await Promise.all([api('/api/findings?'+params),api('/api/fleet/summaries')]);
  if(seq!==findingSeq)return;
  const snapshot = JSON.stringify([findingOffset,findings,summaries]);
  if (snapshot === state.findingsSnapshot) return;
  state.findingsSnapshot = snapshot;
  state.findings = findings;
  const expanded = new Set(Array.from(document.querySelectorAll('#summaries details[open]'), d => d.dataset.agent));
  $('#summaries').replaceChildren(...summaries.map(a => {
    const section = el('details');
    section.dataset.agent = a.id;
    section.open = expanded.has(a.id);
    section.append(el('summary','',a.hostname + ' · ' + a.id.slice(0,8)),el('p','',a.latest_findings));
    return section;
  }));
  if (!summaries.length) $('#summaries').textContent = 'No planner summaries recorded.';
  renderFindings();
}
async function saveFinding(path,body) {
  await api('/api/findings' + path,{method:'POST',body:JSON.stringify(body)});
  refreshAll();
}
$('#record').onsubmit = async e => {
  e.preventDefault();
  const form = e.currentTarget;
  e.submitter.disabled = true;
  try {
    await saveFinding('',{title:$('#issue').value,severity:$('#severity').value,evidence:$('#evidence').value});
    form.reset();
  } catch (err) { toast(err.message,'bad'); }
  finally { e.submitter.disabled = false; }
};
function renderFindings() {
  const rows = state.findings.slice(0,50);
  $('#issues').replaceChildren(...rows.map(f => {
    const card = el('article');
    card.append(line(f.severity + ' · ' + f.title,stages[f.stage]),el('p','',f.evidence),el('small','',new Date(f.created_at).toLocaleString()));
    f.notes.forEach((n,i) => card.append(el('p','',stages[i+1] + ' · ' + n)));
    if (f.stage < 4) {
      const next = el('button','btn','Move to ' + stages[f.stage+1]);
      next.onclick = async () => {
        const note = window.prompt('Record evidence for ' + stages[f.stage+1] + ' (required)');
        if (note === null) return;
        try { await saveFinding('/' + f.id,{stage:f.stage,note}); }
        catch (err) { toast(err.message,'bad'); }
      };
      card.append(next);
    }
    return card;
  }));
  if (!rows.length) $('#issues').textContent = 'No matching findings.';
  $('#issues').append(pageButtons(findingOffset,50,state.findings.length,n=>{findingOffset=n;return loadFindings();}));
}
$('#find-search').oninput = $('#include-resolved').onchange = ()=>{findingOffset=0;clearTimeout(findingTimer);findingTimer=setTimeout(()=>loadFindings().catch(e=>toast(e.message,'bad')),250);};

$('#compose').onsubmit = e => {
  e.preventDefault();
  openAskModal();
  $('#ask-input').value = $('#prompt').value;
};
$('#suggestions').onclick = e => {
  if (e.target.tagName !== 'BUTTON') return;
  $('#prompt').value = e.target.textContent;
  $('#prompt').focus();
};
$('#task-filter').oninput = e => { state.askFilter = e.target.value.toLowerCase().trim(); renderAsks(); };
const groups = new Map(JSON.parse(localStorage.getItem('ainguard.groups') || '[]'));
function groupOptions() {
  $('#groups').replaceChildren(new Option('Saved selections',''),...Array.from(groups.keys(),name => new Option(name,name)));
  localStorage.setItem('ainguard.groups',JSON.stringify([...groups]));
}
groupOptions();
$('#save-group').onclick = () => {
  if (!state.selectedTargets.size) return toast('Select at least one agent first.');
  const name = window.prompt('Name this selection')?.trim();
  if (!name || (groups.has(name) && !window.confirm('Replace existing selection?'))) return;
  groups.set(name,[...state.selectedTargets]);
  groupOptions();
  $('#groups').value = name;
};
$('#groups').onchange = async e => {
  const ids = groups.get(e.target.value);
  if (!ids) return;
  const hosts=await resolveAgents(ids).catch(()=>[]);
  if (ids!==groups.get(e.target.value))return;
  if (hosts.length!==ids.length||hosts.some(a=>!eligibleAgent(a))) {
    e.target.value = '';
    return toast('Some saved agents are unavailable. Current selection unchanged.','bad');
  }
  state.selectedTargets = new Set(ids);
  renderInventory();
};
$('#reset-groups').onclick = () => { if (window.confirm('Remove all browser-saved selections?')) { groups.clear(); groupOptions(); } };
$('#compact').checked = localStorage.getItem('ainguard.compact') === 'true';
$('#compact').onchange = () => {
  document.body.classList.toggle('compact',$('#compact').checked);
  localStorage.setItem('ainguard.compact',$('#compact').checked);
};
$('#compact').onchange();

function readSchedule() {
  const m = /^(\d{1,2}) (\d{1,2}) \* \* (\*|1-5)$/.exec($('#proc-cron').value.trim());
  const simple = m && +m[1] < 60 && +m[2] < 24;
  $('#frequency').value = simple ? (m[3] === '*' ? 'Daily' : 'Weekdays') : 'Custom';
  $('#clock').disabled = !simple;
  $('#preview').textContent = '';
  if (!simple) return;
  $('#clock').value = m[2].padStart(2,'0') + ':' + m[1].padStart(2,'0');
  const next = new Date();
  next.setUTCHours(+m[2],+m[1],0,0);
  while (next <= Date.now() || (m[3] !== '*' && [0,6].includes(next.getUTCDay()))) next.setUTCDate(next.getUTCDate()+1);
  $('#preview').textContent = 'Next: ' + next.toUTCString();
}
$('#proc-cron').oninput = readSchedule;
$('#frequency').onchange = $('#clock').onchange = () => {
  const frequency = $('#frequency').value;
  $('#clock').disabled = frequency === 'Custom';
  if ($('#clock').disabled) { $('#preview').textContent = ''; return $('#proc-cron').focus(); }
  const [hour,min] = ($('#clock').value || '02:00').split(':');
  $('#proc-cron').value = `${+min} ${+hour} * * ${frequency === 'Daily' ? '*' : '1-5'}`;
  readSchedule();
};
function filterPages() {
  const matches = pages.filter(a => a.textContent.toLowerCase().includes($('#jump-search').value.toLowerCase()));
  $('#destinations').replaceChildren(...matches.map(a => link(a.textContent,a.hash.slice(1))));
  searchPalette();
}
$('#jump').onclick = () => {
  $('#jump-search').value = '';
  filterPages();
  $('#palette').showModal();
  $('#jump-search').focus();
};
$('#jump-search').oninput = filterPages;
$('#jump-search').onkeydown = e => {
  if(e.key==='Escape'){e.preventDefault();$('#palette').close();}
  if(e.key==='Enter'){e.preventDefault();$('#destinations a')?.click();}
};
$('#destinations').onclick = () => $('#palette').close();
document.addEventListener('keydown',e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    if (!$('.overlay:not(.hidden),.ask-modal-overlay:not(.hidden)')) $('#jump').click();
  }
});
// Keep filter choices per browser tab. Never persist task text or evidence here.
for (const id of ['history-failures','include-resolved']) {
  const input = $('#' + id);
  const key = 'ainguard.filter.' + id;
  const checked = input.type === 'checkbox';
  if (checked) input.checked = sessionStorage.getItem(key) === 'true';
  else input.value = sessionStorage.getItem(key) || '';
  input.addEventListener('change', () => sessionStorage.setItem(key,checked ? input.checked : input.value));
}
window.addEventListener('hashchange',navigate);
navigate();
setInterval(() => { if (!document.hidden && !polling && $('#token-overlay').classList.contains('hidden') && !$('#asset-overlay:not(.hidden)')) refreshAll(); },15000);
