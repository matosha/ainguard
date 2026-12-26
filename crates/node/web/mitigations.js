'use strict';
// Campaign actions carry IDs, never shell text, feed content or model output.
let controlCatalog = {}, controlSeq = 0;
const proofTime = t => t ? new Date(t).toLocaleString() : 'Not checked';
function recipeView(r) {
  const box=el('div','recipe-preview');
  box.append(el('strong','',`Revision ${r.version} · ${r.platform} · checks every ${r.interval_minutes} min · review in ${r.review_days} days`));
  for(const [label,value] of [['Source',r.guidance],['Impact',r.impact],['Rollback',r.rollback_notes]])box.append(el('p','',`${label}: ${value}`));
  for(const [key,title] of [['preflight','Preflight'],['checks','Temporary controls'],['patch_checks','Permanent fix']]) {
    for(const c of r[key])box.append(el('div','hint',`${title} · ${c.label}`),el('code','',`${c.command} → ${c.expected}`));
  }
  if(r.apply)box.append(el('p','','Each change needs separate approval.'),el('code','',`Apply: ${r.apply}`),el('code','',`Rollback: ${r.rollback}`));
  else box.append(el('p','','Verification only. Apply and roll back using your approved manual procedure.'));
  return box;
}
function showRecipe() {
  const r=controlCatalog[$('#recipe').value];
  const scope=$('#mitigation-targets'), canary=$('#mitigation-canary');
  scope.replaceChildren();canary.replaceChildren();
  $('#recipe-info').replaceChildren(r?recipeView(r):el('p','hint','No reviewed recipes. Add a mitigation_catalog entry to node.toml and restart the node.'));
  if(!r)return;
  const available=state.agents.filter(a=>eligibleAgent(a)&&a.os===r.platform);
  scope.append(el('strong','',available.length?'Confirm affected assets':'No eligible agents for this platform.'));
  for(const a of available) {
    const label=el('label','check');const input=el('input');input.type='checkbox';input.value=a.id;
    const name=a.hostname+' · '+a.id.slice(0,8);
    input.onchange=()=>{
      if(input.checked)canary.add(new Option(name,a.id));
      else [...canary.options].find(o=>o.value===a.id)?.remove();
    };
    label.append(input,name);scope.append(label);
  }
}
$('#recipe').onchange=showRecipe;
$('#mitigation-start').ontoggle=()=>{if($('#mitigation-start').open)showRecipe();};
$('#mitigation-form').onsubmit=async e=>{
  e.preventDefault();
  const recipe=$('#recipe').value, r=controlCatalog[recipe];
  const targets=[...$('#mitigation-targets').querySelectorAll('input:checked')].map(i=>i.value);
  const advisory=$('#mitigation-id').value.trim().toUpperCase(),canary=$('#mitigation-canary').value;
  if(!r||!targets.length||!canary)return toast('Select a recipe, targets and a canary.','bad');
  if(!await confirmDialog('Start canary checks?',`${advisory} · ${recipe} v${r.version}\nCanary: ${agentById(canary)?.hostname}\n${targets.length} selected. No automatic changes.`,{okLabel:'Start checks'}))return;
  try {
    await api('/api/mitigations',{method:'POST',body:JSON.stringify({advisory,recipe,version:r.version,targets,canary})});
    $('#mitigation-start').open=false;
    toast('Plan created. Read-only checks start on the next scheduler pass.','ok');
    await loadMitigations();
  }catch(err){toast(err.message,'bad');}
};
async function controlAction(p,action,target) {
  const scope=target?target.hostname+' · '+target.agent_id.slice(0,8):`${p.targets?.length||0} targets`;
  const change=['apply','rollback'].includes(action);
  if(!await confirmDialog(`${action} · ${scope}`,`${p.advisory} · ${p.recipe} v${p.definition.version}\n${change ? p.definition[action]+'\nRequires approval in Approvals.' : action==='promote'?'Enable scheduled checks for the reviewed scope. This does not deploy changes.':action==='pause'?'Stop future work and cancel queued steps. Running commands cannot be recalled.':'Use the reviewed plan for this action.'}`,{okLabel:'Confirm'}))return;
  const result=await api('/api/mitigations/'+p.id,{method:'POST',body:JSON.stringify({action,agent:target?.agent_id})});
  toast(result.approval?'Review the pending change in Approvals.':result.phase?'Plan updated.':'Check queued.','ok');
  await loadMitigations();
}
function renderPlan(p) {
  const card=el('article','control-plan');
  const r=p.definition, targets=p.targets||[];
  const protectedCount=targets.filter(t=>['mitigated','permanent fix verified'].includes(t.posture)).length;
  const heading=el('h2','',`${p.advisory} · ${p.recipe} v${r.version}`);
  heading.append(el('span','chip-status',p.phase));
  const buttons=el('div','tools');
  buttons.append(intelButton('Evidence & timeline',()=>showProof(p.id)),intelButton(p.phase==='paused'?'Resume on canary':'Pause',()=>controlAction(p,p.phase==='paused'?'resume':'pause')));
  if(p.phase==='canary')buttons.append(intelButton('Promote checks',()=>controlAction(p,'promote')));
  const details=el('details');details.dataset.plan=p.id;
  details.append(el('summary','','Reviewed plan & rollback'),recipeView(r));
  card.append(heading,el('p','',`${p.title} · ${protectedCount}/${targets.length} verified · review due ${proofTime(p.review_at)}`),buttons,details);
  if(p.patch==='available')card.append(el('p','control-warning','Permanent fix available. Confirm applicability, verify the patch and review the workaround before removing it.'));
  if(new Date(p.updated_at)>new Date(p.created_at))card.append(el('p','control-warning','Advisory revised since this plan was created. Review guidance.'));
  for(const t of targets) {
    const line=el('div','control-target');
    const ok=['mitigated','permanent fix verified'].includes(t.posture);
    const badge=el('span','chip-status '+(ok?'st-completed':['drift','failed','review due'].includes(t.posture)?'st-failed':'st-pending'),t.posture);
    line.append(el('strong','',t.hostname+(t.canary?' · canary':'')),badge,el('small','',`Last check: ${proofTime(t.last_check)} · ${t.latest_action||'No actions'} ${t.busy?'pending':''}`));
    if(p.phase!=='paused' && !t.busy && (t.canary || p.phase==='rollout')) {
      const actions=el('div','tools');
      for(const [key,label,show] of [['verify','Verify now',true],['preflight','Preflight',r.preflight.length],['apply','Request change',r.apply],['rollback','Request rollback',r.rollback],['permanent','Verify permanent fix',r.patch_checks.length]]) {
        if(show)actions.append(intelButton(label,()=>controlAction(p,key,t)));
      }
      line.append(actions);
    }
    card.append(line);
  }
  return card;
}
async function loadMitigations() {
  const seq=++controlSeq;
  const {catalog,plans}=await api('/api/mitigations');
  if(seq!==controlSeq)return;
  if(!$('#recipe').options.length||JSON.stringify(catalog)!==JSON.stringify(controlCatalog)){
    controlCatalog=catalog;
    $('#recipe').replaceChildren(...Object.keys(catalog).map(k=>new Option(k,k)));
    showRecipe();
  }
  const box=$('#plans');
  const snapshot=JSON.stringify(plans);
  if(box.snapshot===snapshot)return;
  box.snapshot=snapshot;
  const opened=new Set([...box.querySelectorAll('details[open]')].map(d=>d.dataset.plan));
  box.replaceChildren(...plans.map(renderPlan));
  for(const d of box.querySelectorAll('details'))d.open=opened.has(d.dataset.plan);
  if(!plans.length)box.append(el('article','empty','No active plans. Choose an advisory in Threat intelligence to start a review.'));
}
async function showProof(id) {
  const data=await api('/api/mitigations/'+id);
  const proof=$('#proof');proof.classList.remove('hidden');
  const head=el('h2','',`${data.plan.advisory} · Evidence at ${proofTime(data.exported_at)}`);
  head.append(intelButton('Close',()=>proof.classList.add('hidden')));
  proof.replaceChildren(head,el('p','hint','Snapshot · latest 500 steps, output previews only. Reopen to refresh. A successful change is not proof of protection.'),intelButton('Export JSON',()=>{
    const a=el('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:'application/json'}));a.download=`evidence-${id}.json`;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);
  }));
  let last;
  for(const step of data.steps) {
    if(last!==step.run) {
      last=step.run;
      const header=el('h3','',`${step.hostname} · ${step.kind} · ${step.busy?'Pending':step.passed?'Passed':'Failed or incomplete'} · ${proofTime(step.created_at)}`);
      const note=el('p');
      if(!step.busy)header.append(intelButton('Explain',async()=>{
        if(!await confirmDialog('Explain evidence?','Send bounded results from this run to the configured model provider. Its explanation cannot change compliance.'))return;
        const result=await api(`/api/mitigations/${id}/explain/${step.run}`,{method:'POST'});
        note.textContent='Model explanation · '+result.explanation;
      }));
      proof.append(header,note);
    }
    proof.append(el('strong','',step.purpose||'Evidence no longer retained'),el('pre','asset-frame',`Status: ${step.status||'missing'} · exit ${step.exit_code??'—'}${step.timed_out?' · timeout':''}${step.truncated?' · truncated':''}\nExpected: ${step.expected_output??'Change step'}\nObserved: ${step.observed??'—'}\n${step.stderr||step.policy_rejected||''}`));
  }
  proof.scrollIntoView({block:'start'});
}
