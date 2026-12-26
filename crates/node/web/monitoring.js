"use strict";

$('#monitor-range').onchange = () => refreshAll();

async function loadMonitoring() {
  if (!state.hasMonitoring) return;
  const hours = $('#monitor-range').value;
  state.monitoring = await api('/api/monitoring?hours=' + hours, {cache:'no-store'});
}

function renderMonitoring() {
  const data = state.monitoring;
  if (!data) return;
  for (const id of ['traffic-history','monitor-resources','monitor-agents']) $('#' + id).classList.remove('hidden');
  const {totals:t,inference:ai,agents,history,minutes} = data;
  const r = data.resources || {};
  const mb = n => n == null ? 'Unavailable' : (n/1e6).toLocaleString(undefined,{maximumFractionDigits:5}) + ' MB';
  const percent = n => n == null ? 'Unavailable' : n.toFixed(2) + '%';
  const tokens = n => n == null ? 'Not reported' : n.toLocaleString();
  const duration = s => s == null ? 'Not reported' : [Math.floor(s/86400)+'d',Math.floor(s/3600)%24+'h',Math.floor(s/60)%60+'m',s%60+'s'].join(' ');
  const stamp = date => new Date(date).toLocaleString(undefined,{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'});
  const volume = (rx,tx) => '↓ ' + mb(rx) + ' · ↑ ' + mb(tx);
  $('#monitor-totals').replaceChildren(...[['Today · UTC','day'],['This month · UTC','month']].map(([label,key]) => {
    const card = el('div');
    card.append(el('small','',label),el('strong','',t.first_sample ? volume(t[key+'_received'],t[key+'_sent']) : 'Waiting for first sample'));
    return card;
  }));
  $('#history-note').textContent = t.first_sample ? 'Recorded since ' + stamp(t.first_sample) + ' · 35-day retention. Shaded intervals have no observations. Latest interval is partial.' : 'Waiting for the first recorded interval.';
  const peak = Math.max(0,...history.flatMap(p => [p.received,p.sent]));
  $('#chart-scale').textContent = 'Peak ' + mb(peak) + ' · ' + (minutes < 60 ? minutes + ' min' : minutes/60 + ' h') + ' intervals';
  const chart = $('#monitor-chart');
  const describe = p => stamp(p.at) + ' · ' + (p.received == null ? 'No data' : volume(p.received,p.sent));
  const point = i => { $('#chart-value').textContent = describe(history[i]); };
  // Reuse bars between refreshes so keyboard focus survives live updates.
  if (chart.childElementCount !== history.length) {
    chart.replaceChildren(...history.map(() => {
      const button = el('button');
      button.type = 'button';
      button.append(el('i'),el('i'));
      return button;
    }));
  }
  for (const [i,p] of history.entries()) {
    const bar = chart.children[i];
    bar.classList.toggle('missing',p.received == null);
    bar.setAttribute('aria-label',describe(p));
    bar.tabIndex = i === history.length-1 ? 0 : -1;
    bar.onmouseenter = bar.onfocus = bar.onclick = () => point(i);
    bar.onkeydown = e => {
      if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
        e.preventDefault();
        chart.children[i + (e.key === 'ArrowLeft' ? -1 : 1)]?.focus();
      }
    };
    [p.received,p.sent].forEach((value,k) => {
      bar.children[k].style.height = value ? Math.max(1,100*value/peak)+'%' : '0';
    });
  }
  const highlighted = chart.querySelector('button:focus,button:hover');
  point(highlighted ? Array.from(chart.children).indexOf(highlighted) : history.length-1);
  $('#chart-start').textContent = stamp(history[0].at);
  $('#chart-end').textContent = stamp(new Date(history.at(-1).at).getTime() + minutes*60000);
  const delta = t.previous_bytes == null || t.database_bytes == null ? null : t.database_bytes - t.previous_bytes;
  $('#resource-values').replaceChildren(
    line('Node uptime',duration(state.traffic?.uptime_secs)),
    line('Node CPU',percent(r.cpu_percent)),line('Resident memory',mb(r.resident_bytes)),
    line('GPU activity',percent(r.gpu_percent)),line('Dedicated GPU memory',mb(r.dedicated_bytes)),
    line('PostgreSQL database',mb(t.database_bytes)),line('Change over 24 hours',delta == null ? 'No baseline yet' : (delta>0?'+':'')+mb(delta)));
  $('#usage-values').replaceChildren(
    line('Completed requests',ai.calls),line('Manual tests',ai.tests),line('Failed requests',ai.failures),
    line('Mean duration',ai.calls ? Math.round(ai.latency_ms/ai.calls) + ' ms' : 'No requests yet'),
    line('Input tokens',tokens(ai.input_tokens)),line('Output tokens',tokens(ai.output_tokens)),
    line('Usage reports',ai.usage_reports+' / '+ai.calls));

  const rows = agents.map(a => {
    const row = el('div','traffic-channel');
    row.append(el('span','',(a.hostname || 'Agent') + ' · Uptime ' + duration(a.agent_uptime_secs) + (a.last_seen_at ? ' at '+stamp(a.last_seen_at) : '')));
    const pair = el('div','traffic-pair');
    if (a.traffic) pair.append(...trafficPair(a.traffic));
    else pair.textContent = 'Waiting for authenticated traffic';
    row.append(pair);
    return row;
  });
  if(rows.length===100)rows.push(el('p','hint','First 100 active agents. Search Fleet for individual profiles.'));
  $('#agent-usage').replaceChildren(...(rows.length ? rows : [el('p','','No active agents.')]));
}
