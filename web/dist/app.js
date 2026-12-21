import { Icon } from "./icons.js";
import { AppShell, Badge, Button, Card, CodeWell, EmptyState, FileViewer, Modal, Skeleton, Snackbar, Tabs } from "./kit.js";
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

function nodes(...ch){
  const flat=[];
  const push=(c)=>{if(c!=null&&c!==false)Array.isArray(c)?c.forEach(push):flat.push(typeof c==="string"||typeof c==="number"?document.createTextNode(String(c)):c);};
  ch.forEach(push);
  return flat;
}
const set=(node,...ch)=>node.replaceChildren(...nodes(...ch));

function projName(slug,root){
  const s=String(slug||"").trim();
  if(s){
    const clean=s.replace(/--[0-9a-f]{6,12}$/i,"").replace(/__/g,"/");
    if(clean)return clean;
  }
  const r=String(root||"").replace(/[\\/]+$/,"");
  const parts=r.split(/[\\/]/).filter(Boolean);
  return parts[parts.length-1]||s||r||"Project";
}

const div=(c,...ch)=>el("div",{className:c},...ch),row=(...c)=>div("dg-r",...c),stk=(...c)=>div("dg-s",...c);
const h1=(t)=>el("h1",{className:"dg-t"},t),sub=(t)=>el("p",{className:"dg-card-sub"},t);
const fld=(id,l,i)=>div("dg-f",el("label",{className:"dg-lb",for:id},l),i);
const btn=(l,f,i,v="secondary")=>Button({label:l,variant:v,icon:i,onClick:f});
const extLink=(l,h)=>typeof h==="string"&&h.startsWith("https://")?el("a",{className:"dg-btn dg-btn--ghost dg-ext",href:h,target:"_blank",rel:"noopener noreferrer"},Icon("external-link",{size:16}),l):null;
const bdg=(l,t="neutral",i,title)=>el("span",{className:`dg-badge dg-badge--${t}`,title},i?Icon(i,{size:13}):null,l);
const crd=(t,b,o={})=>Card({title:t,body:b,...o});
const Err=(m)=>el("div",{className:"dg-eb",role:"alert"},Icon("alert-triangle",{size:18}),el("span",{},String(m||"Error")));
const resetScroll=()=>{window.scrollTo(0, 0);const m=document.querySelector(".dg-main");if(m)m.scrollTop=0;};
const tabs=(a,id,ps,fn)=>Tabs({ariaLabel:a,activeId:id,items:ps.map(([i,l])=>({id:i,label:l})),onChange:(x)=>{resetScroll();fn(x);}});

function crumb(items,back){
  const nav=el("nav",{className:"dg-breadcrumb","aria-label":"Breadcrumb"});
  if(back)nav.appendChild(btn("Back",()=>navTo(back),"chevron-left","ghost"));
  items.forEach(([l,h,tip],i)=>{if(i)nav.appendChild(el("span",{"aria-hidden":"true"},"/"));nav.appendChild(h&&i<items.length-1?el("button",{type:"button",className:"dg-cb",title:tip||l,onClick:()=>navTo(h)},l):el("span",{className:"dg-cc",title:tip||l},l));});
  return nav;
}

function listState(loading,settling,items,empty,fn){
  if(loading||settling)return Skeleton({lines:4});
  const count=Array.isArray(items)?items.length:0;
  if(!loading && !settling && count===0)return EmptyState(empty||{icon:"info",title:"Nothing here"});
  return div("dg-l",items.map(fn));
}

const itemRow=(i,t,s,bs,fn,tip,active=false,trailing=null)=>el("button",{type:"button",className:"dg-ib","aria-current":active?"true":null,onClick:fn},
  div("dg-il",
    el("span",{className:"dg-ii"},Icon(i||"layers",{size:18})),
    div("dg-ib-main",
      div("dg-it",el("div",{className:"dg-in",title:tip||t},t),s?el("div",{className:"dg-im",title:s},s):null),
      bs&&bs.length?div("dg-ib-badges",bs.map(([l,tn,btip])=>bdg(l,tn,null,btip))):null)),
  div("dg-ir",trailing,Icon("chevron-right",{size:16})));

function toggleSwitch({checked=false,label="Toggle",onToggle,disabled=false}={}){
  let busy=false;
  const sw=el("span",{
    className:checked?"dg-sw dg-sw--on":"dg-sw",
    role:"switch",
    tabindex:disabled?"-1":"0",
    "aria-checked":checked?"true":"false",
    "aria-label":label,
    "aria-disabled":disabled?"true":null,
    title:label,
    onClick:(ev)=>{ev.stopPropagation();ev.preventDefault();if(disabled||busy||!onToggle)return;busy=true;sw.setAttribute("aria-busy","true");Promise.resolve(onToggle(!checked)).finally(()=>{busy=false;sw.removeAttribute("aria-busy");});},
    onKeydown:(ev)=>{if(ev.key===" "||ev.key==="Enter"){ev.stopPropagation();ev.preventDefault();sw.click();}},
  },el("span",{className:"dg-sw-thumb"}));
  return sw;
}

function configEditor(ctx,{title,subtitle,getUrl,rawKey,saveUrl,valUrl,renderResolved,projectSlug,onSaved,initialData}){
  const host=div("dg-cfg");
  const mountData=(d)=>{
    let base=JSON.stringify(d[rawKey]||{},null,2),mode="form",draft=base,res=d.resolved,msg="",err="",saving=false;
    const parse=()=>{try{return{ok:1,obj:JSON.parse(draft)};}catch(e){return{ok:0,err:e.message};}};
    const fmtP=(x)=>typeof x==="string"?x:x?.app&&x?.name?`${x.app}/${x.name}`:"";
    const draw=()=>{
      const p=parse(),diff=draft===base?"No changes.":`--- current\n+++ draft\n${draft}`;
      const acts=row(
        valUrl?btn("Validate",async()=>{const c=parse();if(!c.ok){err=c.err;msg="";draw();return;}err=msg="";try{res=(await ctx.api(valUrl,{method:"POST",body:{config:c.obj}})).resolved||res;msg="Valid.";}catch(e){err=e.message;}draw();},"check"):null,
        Button({label:saving?"Saving...":"Save",variant:"primary",icon:"check-circle",disabled:saving,onClick:()=>{const c=parse();if(!c.ok){err=c.err;draw();return;}ctx.confirmOwner({title:"Save config",subtitle:"Confirm write.",confirmLabel:"Save",onConfirm:async()=>{saving=true;draw();try{const sv=await ctx.api(saveUrl,{method:"PUT",body:{config:c.obj,confirm_owner:true}});base=draft;res=sv.resolved||res;saving=false;msg="Saved.";ctx.toast("Saved.");draw();if(onSaved)onSaved(sv);}catch(e){err=e.message;saving=false;draw();}}});}}));
      const body=div("dg-cfg-body");
      if(mode==="resolved"){
        body.appendChild(renderResolved?renderResolved(res||{}):FileViewer({filename:"resolved.json",kind:"json",data:res||{},projectSlug:projectSlug||"",onNavigate:ctx.navigate}));
      }else{
        const sc=div("dg-cfg-scroll");
        if(mode==="form"){const o=p.ok?p.obj:(d[rawKey]||{});sc.appendChild(crd("Presets",fld("dg-cp","Presets",el("input",{id:"dg-cp",className:"dg-i",type:"text",value:(o.presets||[]).map(fmtP).filter(Boolean).join(", "),onInput:(e)=>{draft=JSON.stringify({...o,presets:e.target.value.split(",").map((s)=>s.trim()).filter(Boolean)},null,2);}}))));}
        else sc.appendChild(crd("Raw JSON",fld("dg-cr","JSON",el("textarea",{id:"dg-cr",className:"dg-ta",value:draft,onInput:(e)=>{draft=e.target.value;}}))));
        sc.appendChild(crd("Diff",CodeWell({code:diff,language:"diff"}),{tone:"low"}));
        body.appendChild(sc);
      }
      set(host,
        div("dg-rb",el("div",{},el("h2",{className:"dg-t"},title),subtitle?sub(subtitle):null),acts),
        tabs("Mode",mode,[["form","Form"],["json","Raw JSON"],["resolved","Resolved"]],(id)=>{mode=id;draw();}),
        err?Err(err):null,
        msg?div("dg-hb",Icon("check-circle",{size:16}),msg):null,
        body);
    };
    draw();
  };
  if(initialData){mountData(initialData);return host;}
  set(host,Skeleton({lines:5}));
  ctx.api(getUrl).then(mountData).catch((e)=>set(host,Err(e.message)));
  return host;
}

function configPage(ctx,hdr,main,opts){
  set(hdr,crumb(opts.crumbs,opts.back));
  set(main,configEditor(ctx,{...opts,onSaved:(sv)=>{if(opts.onSaved)opts.onSaved(sv);if(opts.back)navTo(opts.back);}}));
}

function buildFileTree(files){
  const root={name:"",path:"",isDir:true,children:new Map()};
  for(const f of files||[]){
    const parts=String(f.path||"").split("/").filter(Boolean);
    let node=root,acc="";
    for(let i=0;i<parts.length;i++){
      const part=parts[i],isLast=i===parts.length-1;
      acc=acc?`${acc}/${part}`:part;
      if(!node.children.has(part))node.children.set(part,{name:part,path:acc,isDir:!isLast,file:isLast?f:null,children:new Map()});
      node=node.children.get(part);
      if(isLast){node.isDir=false;node.file=f;}
    }
  }
  return root;
}

function appFilesView(ctx,appName,{onNavigate}={}){
  const host=div("dg-ide"),treePane=div("dg-ide-tree"),viewerPane=div("dg-ide-pane");
  const langOf=(p)=>{const m=String(p||"").toLowerCase().match(/\.([a-z0-9]+)$/);return({json:"json",md:"markdown",js:"javascript",ts:"typescript",py:"python",sh:"bash",go:"go",yaml:"yaml",yml:"yaml",css:"css",html:"html"})[m?.[1]]||"text";};
  const kindOf=(p,bin)=>{if(bin)return"binary";const l=String(p||"").toLowerCase();if(l.endsWith(".md"))return"markdown";if(l.endsWith(".json"))return"json";return"code";};
  let files=[],cur="",reqId=0;
  const rowEls=new Map(),byPath=new Map();
  const resolveRelMd=(href)=>{
    const clean=String(href||"").split(/[?#]/)[0].trim();
    if(!clean)return;
    const baseParts=cur.includes("/")?cur.split("/").slice(0,-1):[];
    const out=[...baseParts];
    for(const seg of clean.split("/")){
      if(!seg||seg===".")continue;
      if(seg==="..")out.pop();
      else out.push(seg);
    }
    const target=byPath.get(out.join("/"));
    if(target)openFile(target);
  };
  const openFile=(f)=>{
    const prev=rowEls.get(cur);if(prev)prev.removeAttribute("aria-current");
    cur=f.path;
    const next=rowEls.get(cur);if(next)next.setAttribute("aria-current","true");
    if(f.binary){set(viewerPane,FileViewer({filename:f.path,kind:"binary",size:f.size}));return;}
    const myReq=++reqId;
    set(viewerPane,Skeleton({lines:4}));
    ctx.api(`/api/v1/apps/${enc(appName)}/files?path=${enc(f.path)}`).then((res)=>{
      if(myReq!==reqId)return;
      const k=kindOf(res.path,res.binary);
      set(viewerPane,FileViewer({filename:res.path,content:res.content||"",kind:k,language:langOf(res.path),size:res.size,sha256:res.sha256||"",onNavigate:onNavigate||ctx.navigate,onLink:resolveRelMd}));
    }).catch((e)=>{if(myReq===reqId)set(viewerPane,Err(e.message));});
  };
  const renderNode=(node)=>{
    const kids=Array.from(node.children.values()).sort((a,b)=>a.isDir!==b.isDir?(a.isDir?-1:1):a.name.localeCompare(b.name));
    return kids.map((child)=>{
      if(child.isDir){
        let expanded=true;
        const ic=el("span",{},Icon("folder-open",{size:15}));
        const childrenEl=div("dg-tree-children",renderNode(child));
        const btnEl=el("button",{type:"button",className:"dg-tree-node","aria-expanded":"true",onClick:()=>{
          expanded=!expanded;
          btnEl.setAttribute("aria-expanded",String(expanded));
          set(ic,Icon(expanded?"folder-open":"folder",{size:15}));
          childrenEl.hidden=!expanded;
        }},ic,el("span",{className:"dg-tree-label",title:child.path},child.name));
        return div("dg-tree-dir",btnEl,childrenEl);
      }
      const btnEl=el("button",{type:"button",className:"dg-tree-node",onClick:()=>openFile(child.file)},
        Icon("file",{size:15}),el("span",{className:"dg-tree-label",title:child.path},child.name));
      rowEls.set(child.path,btnEl);
      return btnEl;
    });
  };
  set(host,Skeleton({lines:4}));
  ctx.api(`/api/v1/apps/${enc(appName)}/files`).then((d)=>{
    files=d.files||[];
    if(!files.length){set(host,EmptyState({icon:"file-text",title:"No files"}));return;}
    rowEls.clear();byPath.clear();
    for(const f of files)byPath.set(f.path,f);
    set(treePane,renderNode(buildFileTree(files)));
    set(host,treePane,viewerPane);
    const first=files.find((f)=>f.path==="app.json"&&!f.binary)||files.find((f)=>f.path==="README.md"&&!f.binary)||files.find((f)=>!f.binary)||files[0];
    if(first)openFile(first);
  }).catch((e)=>set(host,Err(e.message)));
  return host;
}

function addToProjectModal(ctx,{name,kind="app",onDone}={}){
  ctx.openModal({title:`Add ${name} to project`,subtitle:"Loading projects...",body:Skeleton({lines:2}),footer:[btn("Cancel",()=>ctx.closeModal(),null,"ghost")]});
  ctx.api("/api/v1/projects").then((res)=>{
    const list=(res.projects||[]).slice().sort((a,b)=>String(a.project_slug||"").localeCompare(String(b.project_slug||"")));
    if(!list.length){
      ctx.openModal({title:`Add ${name} to project`,subtitle:"No connected projects.",body:EmptyState({icon:"layers",title:"No projects",description:"Connect a project first."}),footer:[btn("Close",()=>ctx.closeModal(),null,"ghost")]});
      return;
    }
    let slug=list[0].project_slug;
    const sel=el("select",{id:"dg-atp",className:"dg-i",value:slug,onChange:(e)=>{slug=e.target.value;}},list.map((p)=>el("option",{value:p.project_slug},projName(p.project_slug,p.project_root))));
    ctx.openModal({
      title:`Add ${name} to project`,
      subtitle:"Sends confirm_owner: true.",
      body:fld("dg-atp","Project",sel),
      footer:[
        btn("Cancel",()=>ctx.closeModal(),null,"ghost"),
        Button({label:"Add",variant:"primary",icon:"plus",onClick:async()=>{
          ctx.closeModal();
          try{
            await ctx.api(`/api/v1/projects/${enc(slug)}/apps/add`,{method:"POST",body:{name,kind,confirm_owner:true}});
            ctx.toast(`Added ${name}.`);
            if(onDone)onDone(slug);
          }catch(e){ctx.toast(e.message);}
        }}),
      ],
    });
  }).catch((e)=>{
    ctx.openModal({title:`Add ${name} to project`,subtitle:"Failed to load projects.",body:Err(e.message),footer:[btn("Close",()=>ctx.closeModal(),null,"ghost")]});
  });
}

function uninstallAppModal(ctx,name,onDone,removeUrl="/api/v1/store/remove"){
  ctx.openModal({title:`Uninstall ${name}`,subtitle:"Checking usage...",body:Skeleton({lines:2}),footer:[btn("Cancel",()=>ctx.closeModal(),null,"ghost")]});
  const finish=async()=>{
    ctx.closeModal();
    try{
      await ctx.api(removeUrl,{method:"POST",body:{name,confirm_owner:true}});
      ctx.toast("Uninstalled.");
      if(onDone)onDone();
    }catch(e){ctx.toast(e.message);}
  };
  ctx.api(`/api/v1/apps/${enc(name)}/usage`).then((u)=>{
    const deps=[];
    if(u.global)deps.push("Global");
    for(const p of (u.projects||[]))deps.push(projName(p.project_slug,p.project_root));
    const warn=deps.length?div("dg-eb",Icon("alert-triangle",{size:18}),el("span",{},`In use by: ${deps.join(", ")}.`)):sub("Not used by Global or any project.");
    ctx.openModal({
      title:`Uninstall ${name}`,
      subtitle:deps.length?"Active dependencies found.":"Remove local snapshot.",
      body:stk(warn,sub("Sends confirm_owner: true.")),
      footer:[btn("Cancel",()=>ctx.closeModal(),null,"ghost"),Button({label:"Uninstall",variant:"primary",icon:"trash",onClick:finish})],
    });
  }).catch((e)=>{
    ctx.openModal({
      title:`Uninstall ${name}`,
      subtitle:"Usage check failed.",
      body:stk(Err(e.message),sub("Sends confirm_owner: true.")),
      footer:[btn("Cancel",()=>ctx.closeModal(),null,"ghost"),Button({label:"Uninstall",variant:"primary",icon:"trash",onClick:finish})],
    });
  });
}

function splitWorkbench({title,subtitle="",actions=null,pinnedRow=null,groups=null,items=null,selectedKey="",empty=null,footer=null,urlFor=null,onSelect}={}){
  const rowEls=new Map(),itemByKey=new Map();
  let curKey=selectedKey||"";
  const rightPane=div("dg-split-main");
  const setRight=(...ch)=>set(rightPane,...ch);
  const setCurrent=(key,on)=>{for(const el of (rowEls.get(key)||[])){if(on)el.setAttribute("aria-current","true");else el.removeAttribute("aria-current");}};
  const select=(key)=>{
    if(key===curKey)return;
    setCurrent(curKey,false);
    curKey=key;
    setCurrent(curKey,true);
    const item=itemByKey.get(curKey)||null;
    if(typeof urlFor==="function"){const nextUrl=urlFor(curKey,item);if(nextUrl)history.replaceState(null,"",nextUrl);}
    rightPane.scrollTop=0;
    if(onSelect)onSelect(curKey,item);
  };
  const makeRow=(it)=>{
    const r=itemRow(it.icon,it.title,it.subtitle||"",it.badges||[],()=>select(it.key),it.tip||it.title,it.key===curKey,it.trailing||null);
    const list=rowEls.get(it.key)||[];list.push(r);rowEls.set(it.key,list);
    if(!itemByKey.has(it.key))itemByKey.set(it.key,it);
    return r;
  };
  const pinEl=pinnedRow?div("dg-side-pin",makeRow(pinnedRow)):null;
  let listBody;
  if(Array.isArray(groups)){
    const nonEmpty=groups.filter((g)=>g.items&&g.items.length);
    listBody=nonEmpty.length
      ?nonEmpty.map((g)=>div("dg-s",el("div",{className:"dg-grp-h"},g.label),div("dg-l",g.items.map(makeRow))))
      :EmptyState(empty||{icon:"layers",title:"No items"});
  }else{
    const list=Array.isArray(items)?items:[];
    listBody=list.length?div("dg-l",list.map(makeRow)):EmptyState(empty||{icon:"layers",title:"No items"});
  }
  const leftCol=div("dg-side-col",crd(title,nodes(pinEl,div("dg-side-list",listBody)),{subtitle,actions}),footer);
  const root=div("dg-split",leftCol,rightPane);
  return{root,rightPane,select,setRight};
}

export const U={el,set,nodes,projName,div,row,stk,h1,sub,fld,btn,extLink,bdg,crd,Err,ti,enc,resetScroll,tabs,crumb,listState,itemRow,toggleSwitch,configEditor,configPage,appFilesView,addToProjectModal,uninstallAppModal,splitWorkbench};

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
const NAV=[["global","Global","shield","#/global"],["projects","Projects","layers","#/projects"],["store","Store","search","#/store"],["updates","Updates","refresh","#/updates"]].map(([id,label,icon,href])=>({id,label,icon,href}));

function ov(){
  const r=document.getElementById("dg-ov");if(!r)return;set(r);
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
  const parts=(location.hash||"#/global").replace(/^#\/?/,"").split("/").filter(Boolean).map(decodeURIComponent);
  const route={section:parts[0]||"global",parts},header=div("dg-rb"),main=div("dg-stack");
  const views={projects:renderProjects,global:renderGlobal,store:renderStore,updates:renderUpdates};
  const active=views[route.section]?route.section:"global";
  views[active]({ctx,route,header,main});
  const app=document.getElementById("app");
  if(app){set(app,AppShell({navItems:NAV,activeId:active,onNavigate:(id)=>navTo(`#/${id}`),theme:st.theme,onToggleTheme:()=>{st.theme=st.theme==="dark"?"light":"dark";applyTheme();mount();},header,main}),el("div",{id:"dg-ov"}));ov();}
}

window.addEventListener("hashchange",mount);
window.addEventListener("DOMContentLoaded",()=>{tok().catch(()=>{});mount();});
