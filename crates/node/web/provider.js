"use strict";

// Keep edits in the form, not browser storage. The regular console refresh must
// not overwrite a draft; the backend detects a stale revision on save.
const loadProviderSettings = (() => {
  const field = name => $('#ai-' + name);
  let settings, busy = false;
  const selected = () => settings.profiles.find(p => p.defaults.profile === field('profile').value);

  function message(text, error = false) {
    field('feedback').textContent = text;
    field('feedback').classList.toggle('error', error);
  }

  async function perform(work) {
    if (busy) return;
    busy = true;
    field('controls').disabled = true;
    message('');
    try { await work(); }
    catch (err) { message(err.message, true); }
    finally {
      field('controls').disabled = !settings;
      busy = false;
    }
  }

  let measuredRate=null;
  function capacity(){
    const inputs=['rate','cost','period','share'].map(k=>$('#capacity-'+k));
    const out=$('#capacity-result');
    if(inputs.some(i=>!i.value||!i.validity.valid)){out.textContent='Test the saved model or enter a throughput and valid workload assumptions.';return;}
    const [rate,tokens,period,share]=inputs.map(i=>i.valueAsNumber);
    const budget=rate*share/100,perAsset=tokens/(period*60);
    const hosts=Math.floor(budget/perAsset);
    out.replaceChildren(el('strong','',`Estimated capacity: ${hosts.toLocaleString()} ${hosts===1?'asset':'assets'} at ${rate.toLocaleString()} output tokens/s`),
      el('p','hint',`${rate===measuredRate?'Measured short test':'Manual scenario'} · ${perAsset.toPrecision(3)} output tokens/s per asset · ${share}% of throughput · one review every ${period} min.`));
    const active=state.fleet?.active;
    if(active)out.append(el('p','hint',`Active fleet (${active.toLocaleString()} ${active===1?'asset':'assets'}): ${(active*perAsset*100/share).toLocaleString(undefined,{maximumSignificantDigits:4})} output tokens/s required at this allocation.`));
  }
  function applyMeasurement(result){
    const rate=result?.ok?result.output_tps:null;
    measuredRate=rate?Math.floor(rate*100)/100:null;
    $('#capacity-rate').value=measuredRate||'';
    capacity();
  }
  $('#model-capacity').oninput=capacity;
  function populate(p) {
    const profile = selected();
    field('model').value = p.model;
    field('model').required = profile.http;
    field('model').placeholder = profile.http ? 'Enter the served model ID' : 'CLI default';
    field('timeout').value = p.timeout_secs;
    field('temp').value = p.temperature;
    field('tokens').value = p.max_tokens;
    field('cache').checked = p.cache_prompt;
    field('thinking').checked = p.disable_thinking;
    field('models').replaceChildren();
    field('models').classList.add('hidden');
    field('http').classList.toggle('hidden', !profile.http);
    field('temp').disabled = field('tokens').disabled = !profile.http;
    field('consent').classList.toggle('hidden', !profile.external);
    field('confirm').checked = false;
    const destination = profile.http ? (profile.origin || 'Invalid endpoint') + (profile.has_key ? ' · API key configured' : ' · No API key') : 'Claude CLI · Node-managed sign-in';
    field('endpoint').textContent = (profile.external ? 'External' : 'Loopback') + ' · ' + destination;
    message('');
  }

  function render(data) {
    settings = data;
    field('test').disabled = false;
    field('test-result').textContent = '';
    applyMeasurement(data.last_test);
    field('profile').replaceChildren(...data.profiles.map(p => new Option(
      p.defaults.profile + ' · ' + (p.http ? 'OpenAI-compatible' : 'Claude CLI'), p.defaults.profile)));
    field('profile').value = data.active.profile;
    field('source').textContent = data.overridden ? 'Console override' : 'Node defaults';
    field('current').textContent = 'Active: ' + data.active.profile + ' / ' + (data.active.model || 'CLI default');
    populate(data.active);
  }

  function load() {
    field('settings').classList.remove('hidden');
    return perform(async () => render(await api('/api/provider', {cache:'no-store'})));
  }

  field('test').onclick = async () => {
    if (!settings || busy) return;
    const external = settings.profiles.find(p => p.defaults.profile === settings.active.profile).external;
    if (external && !window.confirm('Send a synthetic JSON test to the active external provider? HTTP tests request up to 128 output tokens. Provider usage may apply.')) return;
    const revision = settings.revision;
    field('test').disabled = true;
    applyMeasurement(null);
    field('test-result').textContent = 'Testing saved model…';
    try {
      const result = await api('/api/provider/test', {method:'POST', body:JSON.stringify({revision, confirm_external:external})});
      if (settings.revision === revision) {
        field('test-result').textContent = (result.ok ? 'Test passed' : result.message) + ' · ' + result.latency_ms + ' ms';
        applyMeasurement(result);
        if(result.ok)field('test-result').textContent+=result.output_tps?` · ${result.output_tokens} output tokens · ${measuredRate} tokens/s end to end`:' · No usable token sample. Enter a manual rate below.';
        refreshAll();
      }
    } catch (error) {
      field('test-result').textContent = error.message;
    } finally { field('test').disabled = false; }
  };
  field('reload').onclick = load;
  field('profile').onchange = () => populate(selected().defaults);
  field('models').onchange = () => {
    if (field('models').value) field('model').value = field('models').value;
  };
  field('discover').onclick = () => {
    if (selected().external && !field('confirm').checked) return message('Confirm external processing first.', true);
    perform(async () => {
      message('Requesting available model IDs…');
      const ids = await api('/api/provider/models', {method:'POST', body:JSON.stringify({
        profile:field('profile').value, confirm_external:field('confirm').checked
      })});
      field('models').replaceChildren(new Option('Choose a model…',''), ...ids.map(id => new Option(id,id)));
      field('models').classList.toggle('hidden', !ids.length);
      message(ids.length ? 'Choose a model from the list or enter an ID manually.' : 'No models listed. Enter a model ID manually.');
    });
  };

  function save(reset) {
    const profile = reset ? settings.profiles.find(p => p.defaults.profile === 'default') : selected();
    if (reset && !window.confirm('Restore the node defaults for all future AI requests?' +
        (profile.external ? ' The default provider processes data externally.' : ''))) return;
    if (!reset && profile.external && !field('confirm').checked) return message('Confirm external processing first.', true);
    const preferences = reset ? null : {
      profile:profile.defaults.profile, model:field('model').value.trim(),
      timeout_secs:field('timeout').valueAsNumber, temperature:field('temp').valueAsNumber,
      max_tokens:field('tokens').valueAsNumber, cache_prompt:field('cache').checked,
      disable_thinking:field('thinking').checked
    };
    perform(async () => {
      const body = JSON.stringify({revision:settings.revision, preferences, reset,
        confirm_external:profile.external && (reset || field('confirm').checked)});
      render(await api('/api/provider', {method:'PUT', body}));
      message((reset ? 'Restored node defaults.' : 'Saved. New AI requests will use these settings.') + ' Choose Test active model to estimate review capacity.');
      refreshAll();
    });
  }
  field('form').onsubmit = event => { event.preventDefault(); save(false); };
  field('reset').onclick = () => save(true);
  return () => { if (!settings && !busy) load(); };
})();
