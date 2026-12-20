import { Icon } from "./icons.js";
import { AppShell, Badge, Button, Card, CodeWell, EmptyState, Modal, Skeleton, Snackbar, Tabs } from "./kit.js";
import { renderProjects } from "./screens/projects.js";
import { renderGlobal } from "./screens/global.js";
import { renderStore } from "./screens/store.js";
import { renderUpdates } from "./screens/updates.js";

const TI={skill:"file-text",guard:"lock",preset:"layers",reviewer:"eye",forge:"shield",tracker:"activity",workspace:"terminal",hooks:"sliders",hook:"sliders",harness:"check-circle"};
const ti=(k)=>TI[String(k||"").toLowerCase()]||"layers",enc=encodeURIComponent;

function el(t,p,...ch){
  const n=document.createElement(t);
  for(const [k,v] of Object.entries(p||{})){
    if(v==null||v===false)continue;
    if(k==="className")n.className=v;else if(k==="value")n.value=String(v);
    else if(k.startsWith("on")&&typeof v==="function")n.addEventListener(k.slice(2).toLowerCase(),v);
    else n.setAttribute(k,v===true?"":String(v));
  }
  const add=(c)=>{if(c!=null&&c!==false)Array.isArray(c)?c.forEach(add):n.appendChild(typeof c==="string"||typeof c==="number"?document.createTextNode(String(c)):c);};
  ch.forEach(add);return n;
}

const div=(c,...ch)=>el("div",{className:c},...ch),row=(...c)=>div("dg-r",...c),stk=(...c)=>div("dg-s",...c);
const h1=(t)=>el("h1",{className:"dg-t"},t),sub=(t)=>el("p",{className:"dg-card-sub"},t);
const fld=(id,l,i)=>div("dg-f",el("label",{className:"dg-lb",for:id},l),i);
const btn=(l,f,i,v="secondary")=>Button({label:l,variant:v,icon:i,onClick:f});
const bdg=(l,t="neutral",i)=>Badge({label:l,tone:t,icon:i});
const crd=(t,b,o={})=>Card({title:t,body:b,...o});
const Err=(m)=>el("div",{className:"dg-eb",role:"alert"},Icon("alert-triangle",{size:18}),el("span",{},String(m||"Error")));
const resetScroll=()=>{window.scrollTo(0, 0);const m=document.querySelector(".dg-main");if(m)m.scrollTop=0;};
const tabs=(a,id,ps,fn)=>Tabs({ariaLabel:a,activeId:id,items:ps.map(([i,l])=>({id:i,label:l})),onChange:(x)=>{resetScroll();fn(x);}});

function crumb(items,back){
  const nav=el("nav",{className:"dg-breadcrumb","aria-label":"Breadcrumb"});
  if(back)nav.appendChild(btn("Back",()=>navTo(back),"chevron-right","ghost"));
  items.forEach(([l,h],i)=>{if(i)nav.appendChild(el("span",{"aria-hidden":"true"},"/"));nav.appendChild(h&&i<items.length-1?el("button",{type:"button",className:"dg-cb",onClick:()=>navTo(h)},l):el("span",{className:"dg-cc"},l));});
  return nav;
}

function listState(loading,settling,items,empty,fn){
  if(loading||settling)return Skeleton({lines:4});
  const count=Array.isArray(items)?items.length:0;
  if(!loading && !settling && count===0)return EmptyState(empty||{icon:"info",title:"Nothing here"});
  return div("dg-l",items.map(fn));
}

const itemRow=(i,t,s,bs,fn)=>el("button",{type:"button",className:"dg-ib",onClick:fn},
  div("dg-il",el("span",{className:"dg-ii"},Icon(i||"layers",{size:18})),el("div",{},div("dg-in",t),s?div("dg-im",s):null)),
  row(bs.map(([l,tn])=>bdg(l,tn)),Icon("chevron-right",{size:16})));

function configPage(ctx,hdr,main,{crumbs,back,title,subtitle,getUrl,rawKey,saveUrl,valUrl,renderResolved}){
  hdr.replaceChildren(crumb(crumbs,back));main.replaceChildren(Skeleton({lines:5}));
  ctx.api(getUrl).then((d)=>{
    let mode="form",draft=JSON.stringify(d[rawKey]||{},null,2),res=d.resolved,msg="",err="",saving=false;
    const host=div("dg-stack"),parse=()=>{try{return{ok:1,obj:JSON.parse(draft)};}catch(e){return{ok:0,err:e.message};}};
    const draw=()=>{
      const p=parse(),diff=draft===JSON.stringify(d[rawKey]||{},null,2)?"No changes.":`--- current\n+++ draft\n${draft}`;
      const body=div("dg-stack",tabs("Mode",mode,[["form","Form"],["json","Raw JSON"],["resolved","Resolved"]],(id)=>{mode=id;draw();}),err?Err(err):null,msg?div("dg-hb",Icon("check-circle",{size:16}),msg):null);
      if(mode==="form"){const o=p.ok?p.obj:(d[rawKey]||{});body.appendChild(crd("Presets",fld("dg-cp","Presets",el("input",{id:"dg-cp",className:"dg-i",type:"text",value:(o.presets||[]).join(", "),onInput:(e)=>{draft=JSON.stringify({...o,presets:e.target.value.split(",").map((s)=>s.trim()).filter(Boolean)},null,2);}}))));}
      else if(mode==="json")body.appendChild(crd("Raw JSON",fld("dg-cr","JSON",el("textarea",{id:"dg-cr",className:"dg-ta",value:draft,onInput:(e)=>{draft=e.target.value;}}))));
      else body.appendChild(crd("Resolved",renderResolved?renderResolved(res||{}):CodeWell({code:JSON.stringify(res||{},null,2),language:"json"})));
      body.appendChild(crd("Diff",CodeWell({code:diff,language:"diff"}),{tone:"low"}));
      const acts=row(
        valUrl?btn("Validate",async()=>{const c=parse();if(!c.ok){err=c.err;msg="";draw();return;}err=msg="";try{res=(await ctx.api(valUrl,{method:"POST",body:{config:c.obj}})).resolved||res;msg="Valid.";}catch(e){err=e.message;}draw();},"check"):null,
        Button({label:saving?"Saving...":"Save",variant:"primary",icon:"check-circle",disabled:saving,onClick:()=>{const c=parse();if(!c.ok){err=c.err;draw();return;}ctx.confirmOwner({title:"Save config",subtitle:"Confirm write.",confirmLabel:"Save",onConfirm:async()=>{saving=true;draw();try{await ctx.api(saveUrl,{method:"PUT",body:{config:c.obj,confirm_owner:true}});ctx.toast("Saved.");navTo(back);}catch(e){err=e.message;saving=false;draw();}}});}}));
      host.replaceChildren(div("dg-rb",el("div",{},el("h2",{className:"dg-t"},title),subtitle?sub(subtitle):null),acts),body);
    };
    draw();main.replaceChildren(host);
  }).catch((e)=>main.replaceChildren(Err(e.message)));
}

export const U={el,div,row,stk,h1,sub,fld,btn,bdg,crd,Err,ti,enc,resetScroll,tabs,crumb,listState,itemRow,configPage};

const st={token:"",theme:localStorage.getItem("dg-theme")||"light",modal:null,snack:null};
const applyTheme=()=>{document.documentElement.setAttribute("data-theme",st.theme);localStorage.setItem("dg-theme",st.theme);};
const tok=async()=>st.token||(st.token=((await(await fetch("/api/v1/health")).json())||{}).session_token||"");

async function api(p,{method="GET",body}={}){
  const h={Accept:"application/json"};
  if(method!=="GET"){h["X-DG-Token"]=await tok();h["Content-Type"]="application/json";}
  const r=await fetch(p,{method,headers:h,body:body?JSON.stringify(body):undefined});
  const d=await r.json().catch(()=>({ok:false,error:r.statusText}));
  if(!r.ok||d.ok===false)throw new Error(d.error||`HTTP ${r.status}`);
  return d;
}

const navTo=(h)=>(location.hash===h?(resetScroll(),mount()):(location.hash=h));
const NAV=[["projects","Projects","layers","#/projects"],["global","Global","shield","#/global"],["store","Store","search","#/store"],["updates","Updates","refresh","#/updates"]].map(([id,label,icon,href])=>({id,label,icon,href}));

function ov(){
  const r=document.getElementById("dg-ov");if(!r)return;r.replaceChildren();
  if(st.modal)r.appendChild(Modal({...st.modal,open:true,onClose:()=>{st.modal=null;ov();}}));
  if(st.snack)r.appendChild(Snackbar({message:st.snack,onDismiss:()=>{st.snack=null;ov();}}));
}

const ctx={
  api,navigate:navTo,
  toast(m){st.snack=m;ov();setTimeout(()=>{if(st.snack===m){st.snack=null;ov();}},3500);},
  openModal(o){st.modal=o;ov();},closeModal(){st.modal=null;ov();},
  confirmOwner({title,subtitle,confirmLabel="Confirm",onConfirm}){this.openModal({title,subtitle,body:sub("Sends confirm_owner: true."),footer:[btn("Cancel",()=>this.closeModal(),null,"ghost"),Button({label:confirmLabel,variant:"primary",onClick:async()=>{this.closeModal();await onConfirm();}})]});},
  ownerPost(t,s,p,b,d,after){this.confirmOwner({title:t,subtitle:s,onConfirm:async()=>{try{await api(p,{method:"POST",body:{...b,confirm_owner:true}});this.toast(d);if(after)after();}catch(e){this.toast(e.message);}}});},
};

function mount(){
  applyTheme();resetScroll();
  const parts=(location.hash||"#/projects").replace(/^#\/?/,"").split("/").filter(Boolean).map(decodeURIComponent);
  const route={section:parts[0]||"projects",parts},header=div("dg-rb"),main=div("dg-stack");
  const views={projects:renderProjects,global:renderGlobal,store:renderStore,updates:renderUpdates};
  const active=views[route.section]?route.section:"projects";
  views[active]({ctx,route,header,main});
  const app=document.getElementById("app");
  if(app){app.replaceChildren(AppShell({navItems:NAV,activeId:active,onNavigate:(id)=>navTo(`#/${id}`),theme:st.theme,onToggleTheme:()=>{st.theme=st.theme==="dark"?"light":"dark";applyTheme();mount();},header,main}),el("div",{id:"dg-ov"}));ov();}
}

window.addEventListener("hashchange",mount);
window.addEventListener("DOMContentLoaded",()=>{tok().catch(()=>{});mount();});
