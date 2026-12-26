'use strict';
let usageOffset = 0, usageRequest = 0;
for (const value of ['reactivated','active','scheduled','dependency','enabled','disabled','observing','dormant candidate','unknown','removed']) {
  $('#usage-state').add(new Option(value[0].toUpperCase()+value.slice(1),value));
}
function changeUsage(offset) {
  usageOffset = Math.max(0,offset);
  loadUsage().catch(e=>toast(e.message,'bad'));
}
$('#usage-search').onsubmit = e=>{e.preventDefault();changeUsage(0);};
$('#usage-state').onchange = ()=>changeUsage(0);
$('#usage-prev').onclick = ()=>changeUsage(usageOffset-100);
$('#usage-next').onclick = ()=>changeUsage(usageOffset+100);
async function loadUsage() {
  const request = ++usageRequest;
  const query = new URLSearchParams({offset:usageOffset,search:$('#usage-q').value,state:$('#usage-state').value});
  const {days,rows} = await api('/api/usage?'+query);
  if (request !== usageRequest) return;
  $('#usage-info').textContent = `Removal review after ${days} quiet days. Reactivations from the past week appear first. No software is automatically removed.`;
  const box = $('#usage-list');
  const open = new Set([...box.querySelectorAll('details[open]')].map(d=>d.dataset.key));
  box.replaceChildren();
  if (!rows.length) box.append(el('p','empty','No matching observations.'));
  $('#usage-prev').disabled = usageOffset === 0;
  $('#usage-next').disabled = rows.length <= 100;
  for (const r of rows.slice(0,100)) {
    const row = el('details','usage-row');
    row.dataset.key = JSON.stringify([r.agent_id,r.name,r.source,r.version]);
    row.open = open.has(row.dataset.key);
    const summary = el('summary','line');
    summary.append(el('strong','',r.name+' '+r.version),el('span','hint',r.hostname),el('span','chip-status '+(r.alert?'st-failed':'st-pending'),(r.alert?'Reactivated · ':'')+r.usage));
    row.append(summary,el('p','',`Source: ${r.source} · ${r.signals.join(', ') || 'No reliable usage association'} · ${r.sample_count} reports`));
    for (const [label,key] of [['First reported','first_seen'],['Last observed','observed'],['Last active','last_active'],['Quiet since','quiet_since'],['Reactivated','reactivated']]) {
      if (r[key]) row.append(el('div','hint',label+' · '+new Date(r[key]).toLocaleString()));
    }
    if (r.usage==='dormant candidate') row.append(el('p','','Review application dependencies, occasional jobs and business ownership before considering removal.'));
    const inspect = el('button','btn small','Asset details');
    inspect.onclick = ()=>openAgentDetail({id:r.agent_id,hostname:r.hostname});
    row.append(inspect,link('Explore package →',fleetLink({package:r.name}),'btn small'));box.append(row);
  }
}
