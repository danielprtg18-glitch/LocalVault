"use strict";
const $=id=>document.getElementById(id);
const invoke=window.__TAURI__.core.invoke;
const dialog=window.__TAURI__.dialog;
const actions={create:"Create vault",list:"Open vault",verify:"Verify",extract:"Extract file",backup:"Backup",restore:"Restore"};
let action="create", files=[], busy=false;
function clearSecrets(){ $("password").value=""; $("confirmation").value=""; }
function mode(a){if(busy)return;action=a;clearSecrets();$("title").textContent=actions[a];$("run").textContent=actions[a];$("sources").hidden=a!=="create";$("confirm").hidden=a!=="create";$("dest").hidden=!["extract","backup","restore"].includes(a);$("entry").hidden=a!=="extract";$("destination").value="";$("status").textContent="";for(const b of $("nav").children)b.classList.toggle("active",b.dataset.action===a);}
for(const [a,label] of Object.entries(actions)){const b=document.createElement("button");b.textContent=label;b.dataset.action=a;b.onclick=()=>mode(a);$("nav").append(b);}
async function pick(fn){try{await fn();}catch(e){$("status").textContent=String(e);}}
$("pickVault").onclick=()=>pick(async()=>{const p=action==="create"?await dialog.save({filters:[{name:"LocalVault",extensions:["lv"]}]}):await dialog.open({multiple:false,filters:[{name:"LocalVault",extensions:["lv"]}]});if(p){$("vault").value=p;$("rows").replaceChildren();}});
$("pickDest").onclick=()=>pick(async()=>{const p=await dialog.save({});if(p)$("destination").value=p;});
$("pickFiles").onclick=()=>pick(async()=>{const p=await dialog.open({multiple:true});if(p){files=Array.isArray(p)?p:[p];$("files").replaceChildren();for(const f of files){const li=document.createElement("li");li.textContent=f;$("files").append(li);}}});
$("run").onclick=async()=>{if(busy)return;busy=true;for(const b of document.querySelectorAll("button"))b.disabled=true;$("status").textContent="Working…";$("rows").replaceChildren();try{const args={action,vault:$("vault").value,files,destination:$("destination").value,index:Number($("index").value),password:$("password").value,confirmation:$("confirmation").value};clearSecrets();if(!args.vault)throw Error("Choose a vault path.");const rows=await invoke("operate",args);for(const [i,[size,name]] of rows.entries()){const tr=document.createElement("tr");for(const v of [i+1,name,size]){const td=document.createElement("td");td.textContent=String(v);tr.append(td);} $("rows").append(tr);}$("status").textContent="Completed successfully.";}catch(e){$("status").textContent="Error: "+String(e);}finally{clearSecrets();busy=false;for(const b of document.querySelectorAll("button"))b.disabled=false;}};
mode("create");