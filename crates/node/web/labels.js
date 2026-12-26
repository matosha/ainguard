'use strict';
let labelOffset=0,labelSequence=0,labelParams=new URLSearchParams();

function labelShortcut(kind,id){
  return intelButton('Labels',()=>showLabels(kind,id,''));
}
function showLabels(kind,q,label){
  $('#label-kind').value=kind;
  $('#label-search').value=q;
  $('#label-exact').value=label;
  labelParams=new URLSearchParams({kind,q,label});
  labelOffset=0;
  if(location.hash!=='#labels')location.hash='labels';
  else return loadLabels();
}

function labelTools(kind,id,labels=[]){
  const row=el('div','tools label-tools');
  const render=()=>{
    row.replaceChildren(...labels.map(label=>{
      const chip=intelButton('#'+label,()=>showLabels('','',label));
      chip.classList.add('label-chip');
      return chip;
    }),intelButton(labels.length?'Edit labels':'Add labels',async()=>{
      const text=window.prompt('Comma-separated labels · up to 20. Use letters, numbers, -_.: · clear to remove all.',labels.join(', '));
      if(text===null)return;
      const next=text.split(',').map(s=>s.trim()).filter(Boolean);
      const data=await api('/api/labels/'+kind+'/'+encodeURIComponent(id),{
        method:'PUT',body:JSON.stringify({labels:next,previous:labels})
      });
      labels=data.labels;
      render();
      toast('Labels saved.','ok');
      refreshAll();
    }));
  };
  render();
  return row;
}

$('#label-filter').onsubmit=e=>{
  e.preventDefault();
  showLabels($('#label-kind').value,$('#label-search').value.trim(),$('#label-exact').value.trim()).catch(err=>toast(err.message,'bad'));
};

async function loadLabels(){
  const seq=++labelSequence;
  const params=new URLSearchParams(labelParams);
  params.set('offset',labelOffset);
  const rows=await api('/api/labels?'+params);
  if(seq!==labelSequence)return;
  const box=$('#label-results');
  const snapshot=JSON.stringify([params.toString(),rows]);
  if(box.snapshot===snapshot)return;
  box.snapshot=snapshot;
  box.replaceChildren();
  for(const item of rows.slice(0,50)){
    const row=el('div','line'),title=el('div');
    const {kind,id}=item;
    title.append(el('strong','',item.title||id),el('small','hint',kind+' · '+id));
    row.append(title,labelTools(kind,id,item.labels));
    if(kind==='asset')row.append(intelButton('Details',()=>openAgentDetail({id,hostname:item.title})));
    if(kind==='advisory')row.append(intelButton('Review',()=>openReview(id)));
    if(kind==='task')row.append(link('Task','task/'+id,'btn small'));
    if(kind==='plan')row.append(intelButton('Evidence',async()=>{location.hash='mitigations';await showProof(id);}));
    box.append(row);
  }
  if(!rows.length)box.append(el('p','hint','No matching objects.'));
  box.append(pageButtons(labelOffset,50,rows.length,n=>{labelOffset=n;return loadLabels();}));
}
