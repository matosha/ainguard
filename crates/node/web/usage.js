'use strict';
// A search is an explicit action. Neither entering the page nor the console
// poller queries software_usage. The cursor stack belongs to the submitted filters.
let usageRequest=0, usageCursors=[''], usageNext=null;
const usageField=$('#usage-field'), usageText=$('#usage-q'), usageState=$('#usage-state');
for (const value of ['reactivated','active','scheduled','dependency','enabled','disabled','observing','dormant candidate','unknown','removed']) {
  usageState.add(new Option(value[0].toUpperCase()+value.slice(1),value));
}
function resetUsage(){
  ++usageRequest;
  usageCursors=[''];
  usageNext=null;
  $('#usage-results').classList.add('hidden');
  $('#usage-list').replaceChildren();
  $('#usage-info').textContent='';
}
function usagePlaceholder(){
  usageText.placeholder={package:'Package starts with… e.g. apt',asset:'Asset name starts with…',version:'Version starts with…'}[usageField.value];
}
usageText.oninput=resetUsage;
usageField.onchange=()=>{resetUsage();usagePlaceholder();usageText.focus();};
usageState.onchange=resetUsage;
$('#usage-search').onreset=()=>{resetUsage();queueMicrotask(usagePlaceholder);};
$('#usage-search').onsubmit=e=>{e.preventDefault();resetUsage();searchUsage(['']);};
$('#usage-prev').onclick=()=>{if(usageCursors.length>1)searchUsage(usageCursors.slice(0,-1));};
$('#usage-next').onclick=()=>{if(usageNext)searchUsage([...usageCursors,usageNext]);};

async function searchUsage(cursors){
  const search=usageText.value.trim();
  if(!search){resetUsage();usageText.focus();return;}
  const seq=++usageRequest;
  const query=new URLSearchParams({search,field:usageField.value,state:usageState.value,after:cursors.at(-1)});
  $('#usage-info').textContent='Searching…';
  $('#usage-prev').disabled=$('#usage-next').disabled=true;
  try {
    const {rows,next}=await api('/api/usage?'+query);
    if(seq!==usageRequest)return;
    usageCursors=cursors;
    usageNext=next;
    const start=(cursors.length-1)*100;
    $('#usage-info').textContent=rows.length
      ? `Showing ${start+1}–${start+rows.length} for “${search}” · Times are local. A missing path does not mean a package is absent.`
      : 'No matching observations. Check the prefix, filters and inventory settings.';
    $('#usage-list').replaceChildren(...rows.map(usageRow));
    $('#usage-results').classList.toggle('hidden',!rows.length&&cursors.length===1);
    $('#usage-page').textContent='Page '+cursors.length;
    $('.usage-scroll').scrollTop=0;
  }catch(e){
    if(seq===usageRequest)$('#usage-info').textContent='Search failed: '+e.message;
  }finally{
    if(seq===usageRequest){
      $('#usage-prev').disabled=usageCursors.length===1;
      $('#usage-next').disabled=!usageNext;
    }
  }
}

function usageRow(r){
  const row=el('tr');
  const cell=(...children)=>{const td=el('td');td.append(...children);row.append(td);return td;};
  const asset=el('button','',r.hostname||r.agent_id.slice(0,8));
  asset.title=r.agent_id;
  asset.onclick=()=>openAgentDetail({id:r.agent_id,hostname:r.hostname});
  cell(asset,el('small','',r.os));
  cell(link(r.name,fleetLink({package:r.name}),'usage-package'),el('small','',r.source));
  cell(el('code','',r.version||'—'));
  cell(r.install_path?el('code','',r.install_path):el('span','hint','Not reported'));
  for(const stamp of [r.first_seen,r.observed]){
    const d=new Date(stamp),time=el('time','',d.toLocaleDateString());
    time.dateTime=stamp;
    time.title=d.toISOString();
    time.append(el('small','',d.toLocaleTimeString()));
    cell(time);
  }
  const state=el('span','chip-status '+(r.alert?'st-failed':r.usage==='active'?'st-completed':'st-pending'),r.usage);
  const evidence=[r.signals.join(', ')||'No reliable usage association',r.sample_count+' reports'];
  for(const [label,key] of [['Last active','last_active'],['Quiet since','quiet_since'],['Reactivated','reactivated']]){
    if(r[key])evidence.push(label+': '+new Date(r[key]).toLocaleString());
  }
  if(r.usage==='dormant candidate')evidence.push('Review dependencies, occasional jobs and ownership before removal.');
  const usage=cell(state,el('small','',r.alert?'Reactivated':r.sample_count+' reports'));
  usage.title=evidence.join('\n');
  usage.setAttribute('aria-label',[r.usage,...evidence].join('. '));
  return row;
}
