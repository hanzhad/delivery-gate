import { Icon } from "./icons.js";
import { AppShell, Badge, Button, Card, EmptyState, FileViewer, Modal, Skeleton, Snackbar, Tabs } from "./kit.js";
import { renderProjects } from "./screens/projects.js";
import { renderGlobal } from "./screens/global.js";
import { renderStore } from "./screens/store.js";
import { renderUpdates } from "./screens/updates.js";
import { renderUpgrade } from "./screens/upgrade.js";
import { renderPreset } from "./screens/preset.js";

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
    let base=JSON.stringify(d[rawKey]||{},null,2),mode="json",draft=base,res=d.resolved,msg="",err="",saving=false;
    const parse=()=>{try{return{ok:1,obj:JSON.parse(draft)};}catch(e){return{ok:0,err:e.message};}};
    const draw=()=>{
      const acts=row(
        valUrl?btn("Validate",async()=>{const c=parse();if(!c.ok){err=c.err;msg="";draw();return;}err=msg="";try{res=(await ctx.api(valUrl,{method:"POST",body:{config:c.obj}})).resolved||res;msg="Valid.";}catch(e){err=e.message;}draw();},"check"):null,
        Button({label:saving?"Saving...":"Save",variant:"primary",icon:"check-circle",disabled:saving,onClick:()=>{const c=parse();if(!c.ok){err=c.err;draw();return;}ctx.confirmOwner({title:"Save config",subtitle:"Confirm write.",confirmLabel:"Save",onConfirm:async()=>{saving=true;draw();try{const sv=await ctx.api(saveUrl,{method:"PUT",body:{config:c.obj,confirm_owner:true}});base=draft;res=sv.resolved||res;saving=false;msg="Saved.";ctx.toast("Saved.");draw();if(onSaved)onSaved(sv);}catch(e){err=e.message;saving=false;draw();}}});}}));
      const body=div("dg-cfg-body");
      if(mode==="resolved"){
        body.appendChild(renderResolved?div("dg-cfg-scroll",renderResolved(res||{})):FileViewer({filename:"resolved.json",kind:"json",data:res||{},projectSlug:projectSlug||"",onNavigate:ctx.navigate}));
      }else{
        body.appendChild(FileViewer({filename:"config.json",kind:"code",language:"json",content:draft,editable:true,initialContent:base,onChange:(v)=>{draft=v;}}));
      }
      set(host,
        div("dg-rb",el("div",{},el("h2",{className:"dg-t"},title),subtitle?sub(subtitle):null),acts),
        tabs("Mode",mode,[["json","Raw JSON"],["resolved","Resolved"]],(id)=>{mode=id;draw();}),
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

const matchesPresetRef=(entry,ref)=>entry===ref||Boolean(entry&&typeof entry==="object"&&`${entry.app}/${entry.name}`===ref);
const removePresetRef=(list,ref)=>(Array.isArray(list)?list.filter((x)=>!matchesPresetRef(x,ref)):[]);

function addToProjectModal(ctx,{name,kind="app",onDone}={}){
  const loadingBody=div("dg-modal-pick-loading",Skeleton({lines:4}));
  let active=true;
  const close=()=>{active=false;ctx.closeModal();};
  const isActive=()=>active&&loadingBody.isConnected;
  ctx.openModal({title:`Add / Remove ${name}`,subtitle:"Loading targets...",body:loadingBody,footer:[btn("Cancel",close,null,"ghost")]});
  const normKey=(p)=>String(p.project_root||p.project_slug||"").replace(/[\\/]+$/,"").toLowerCase();
  Promise.all([
    ctx.api("/api/v1/projects"),
    ctx.api(`/api/v1/apps/${enc(name)}/usage`).catch(()=>({global:false,projects:[]})),
  ]).then(([res,usage])=>{
    if(!isActive())return;
    const byKey=new Map();
    for(const p of (res.projects||[])){
      const k=normKey(p);
      if(!k)continue;
      const prev=byKey.get(k);
      if(!prev||String(p.synced_at||"")>String(prev.synced_at||""))byKey.set(k,p);
    }
    const list=Array.from(byKey.values()).sort((a,b)=>projName(a.project_slug,a.project_root).localeCompare(projName(b.project_slug,b.project_root)));
    const usedSlugs=new Set();
    const usedRoots=new Set();
    for(const u of ((usage&&usage.projects)||[])){
      if(u.project_slug)usedSlugs.add(String(u.project_slug).toLowerCase());
      if(u.project_root)usedRoots.add(String(u.project_root).replace(/[\\/]+$/,"").toLowerCase());
    }
    const isAdded=(p)=>{
      const sl=String(p.project_slug||"").toLowerCase();
      const rt=String(p.project_root||"").replace(/[\\/]+$/,"").toLowerCase();
      return Boolean((sl&&usedSlugs.has(sl))||(rt&&usedRoots.has(rt)));
    };
    const targets=[
      {id:"__global__",isGlobal:true,label:"Global",subtitle:"Global config",added:Boolean(usage&&usage.global)},
      ...list.map((p)=>({
        id:p.project_slug,
        isGlobal:false,
        slug:p.project_slug,
        label:projName(p.project_slug,p.project_root),
        subtitle:p.project_root||p.project_slug||"",
        added:isAdded(p),
      })),
    ];
    const checked=new Set(targets.filter((t)=>t.added).map((t)=>t.id));
    const getDiff=()=>({
      toAdd:targets.filter((t)=>!t.added&&checked.has(t.id)),
      toRemove:targets.filter((t)=>t.added&&!checked.has(t.id)),
    });
    const removeFromConfig=(base)=>{
      if(kind==="preset"){
        // removePresetRef matches string and entry.app/entry.name preset objects.
        return Object.assign({},base,{presets:removePresetRef(base.presets,name)});
      }
      const nextApps=Object.assign({},base.apps||{});
      const cfg=Object.assign({},base,{apps:nextApps});
      if(Object.prototype.hasOwnProperty.call(cfg.apps,name))delete cfg.apps[name];
      else cfg.apps[name]={enabled:false};
      return cfg;
    };
    const applyChanges=async(toAdd,toRemove)=>{
      const ops=[
        ...toAdd.map((t)=>({t,op:"add"})),
        ...toRemove.map((t)=>({t,op:"remove"})),
      ];
      const results=await Promise.allSettled(ops.map(async({t,op})=>{
        if(t.isGlobal){
          if(op==="remove"&&kind!=="preset"){
            await ctx.api(`/api/v1/global/apps/${enc(name)}/remove`,{method:"POST",body:{confirm_owner:true}});
            return t.label;
          }
          const g=await ctx.api("/api/v1/global");
          const base=(g&&(g.config||g.raw))||{};
          let cfg;
          if(op==="remove"){
            cfg=removeFromConfig(base);
          }else if(kind==="preset"){
            const cur=Array.isArray(base.presets)?base.presets.slice():[];
            if(!cur.some((x)=>matchesPresetRef(x,name)))cur.push(name);
            cfg=Object.assign({},base,{presets:cur});
          }else{
            cfg=Object.assign({},base,{
              apps:Object.assign({},base.apps||{},{
                [name]:Object.assign({},(base.apps&&base.apps[name])||{},{enabled:true}),
              }),
            });
          }
          await ctx.api("/api/v1/global/config",{method:"PUT",body:{config:cfg,confirm_owner:true}});
          return t.label;
        }
        if(op==="remove"){
          if(kind!=="preset"){
            await ctx.api(`/api/v1/projects/${enc(t.slug)}/apps/${enc(name)}/remove`,{method:"POST",body:{confirm_owner:true}});
            return t.label;
          }
          const pCfg=await ctx.api(`/api/v1/projects/${enc(t.slug)}/config`);
          const base=(pCfg&&(pCfg.raw||pCfg.config))||{};
          const cfg=removeFromConfig(base);
          await ctx.api(`/api/v1/projects/${enc(t.slug)}/config`,{method:"PUT",body:{config:cfg,confirm_owner:true}});
          return t.label;
        }
        await ctx.api(`/api/v1/projects/${enc(t.slug)}/apps/add`,{method:"POST",body:{name,kind,confirm_owner:true}});
        return t.label;
      }));
      const addedOk=[];
      const removedOk=[];
      const failed=[];
      results.forEach((r,i)=>{
        const item=ops[i];
        if(r.status==="fulfilled"){
          if(item.op==="add")addedOk.push(item.t.label);
          else removedOk.push(item.t.label);
        }else{
          failed.push(`${item.t.label}: ${r.reason?.message||String(r.reason||"failed")}`);
        }
      });
      const parts=[];
      if(addedOk.length)parts.push(`Added ${name} to ${addedOk.join(", ")}`);
      if(removedOk.length)parts.push(`Removed ${name} from ${removedOk.join(", ")}`);
      if(failed.length)parts.push(`Failed (${failed.length}): ${failed.join("; ")}`);
      if(parts.length)ctx.toast(`${parts.join(". ")}.`);
      if((addedOk.length||removedOk.length)&&onDone)onDone({added:addedOk,removed:removedOk});
    };
    const submitBtn=Button({
      label:"Apply",
      variant:"primary",
      icon:"check",
      disabled:true,
      onClick:async()=>{
        const {toAdd,toRemove}=getDiff();
        if(!toAdd.length&&!toRemove.length)return;
        if(toRemove.length>0){
          const rmNames=toRemove.map((t)=>t.label).join(", ");
          const addNote=toAdd.length?` Also adding to: ${toAdd.map((t)=>t.label).join(", ")}.`:"";
          ctx.confirmOwner({
            title:`Remove ${name}?`,
            subtitle:`Will remove ${name} from: ${rmNames}.${addNote}`,
            confirmLabel:toAdd.length?"Apply changes":"Remove",
            onConfirm:()=>applyChanges(toAdd,toRemove),
          });
          return;
        }
        close();
        await applyChanges(toAdd,toRemove);
      },
    });
    const syncSubmit=()=>{
      const {toAdd,toRemove}=getDiff();
      const a=toAdd.length;
      const r=toRemove.length;
      let lbl="Apply";
      let ic="check";
      if(a&&r){lbl=`Add ${a}, Remove ${r}`;ic="check";}
      else if(a){lbl=a===1?(toAdd[0].isGlobal?"Add to Global":"Add to 1 project"):`Add to ${a} targets`;ic="plus";}
      else if(r){lbl=r===1?(toRemove[0].isGlobal?"Remove from Global":"Remove from 1 project"):`Remove from ${r} targets`;ic="trash";}
      submitBtn.disabled=(a+r)===0;
      set(submitBtn,Icon(ic,{size:16}),lbl);
    };
    const rowEntries=targets.map((t)=>{
      const cb=el("input",{
        type:"checkbox",
        className:"dg-proj-pick-cb",
        checked:t.added,
        onChange:(e)=>{
          if(e.target.checked)checked.add(t.id);
          else checked.delete(t.id);
          syncSubmit();
        },
      });
      const rowEl=el("label",{className:`dg-proj-pick-row${t.added?" dg-proj-pick-row--added":""}`},
        cb,
        div("dg-proj-pick-meta",
          el("span",{className:"dg-proj-pick-name"},t.label),
          t.subtitle?el("span",{className:"dg-proj-pick-sub"},t.subtitle):null,
        ),
        t.added?bdg("Added","primary","check-circle"):null,
      );
      const searchText=[t.label,t.subtitle].filter(Boolean).join(" ").toLowerCase();
      return{rowEl,searchText};
    });
    const checklist=div("dg-proj-pick",rowEntries.map((r)=>r.rowEl));
    const searchBar=div("dg-side-search",Icon("search",{size:15}),el("input",{
      type:"search",
      placeholder:"Search targets...",
      "aria-label":"Search targets",
      onInput:(ev)=>{
        const q=String(ev.target.value||"").trim().toLowerCase();
        for(const r of rowEntries){
          const match=!q||r.searchText.includes(q);
          r.rowEl.hidden=!match;
        }
      },
    }));
    ctx.openModal({
      title:`Add / Remove ${name}`,
      subtitle:"Check to add, uncheck to remove. Sends confirm_owner: true.",
      body:stk(searchBar,checklist),
      footer:[btn("Cancel",close,null,"ghost"),submitBtn],
    });
  }).catch((e)=>{
    if(!isActive())return;
    ctx.openModal({title:`Add / Remove ${name}`,subtitle:"Failed to load targets.",body:Err(e.message),footer:[btn("Close",close,null,"ghost")]});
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
    const warn=deps.length?div("dg-eb",Icon("alert-triangle",{size:18}),el("span",{},`In use by: ${deps.join(", ")}. Uninstalling also removes it from Global and affected project configs.`)):sub("Not used by Global or any project.");
    ctx.openModal({
      title:`Uninstall ${name}`,
      subtitle:deps.length?"Active dependencies found. Also removes from Global and project configs.":"Remove local snapshot and any Global or project config entries.",
      body:stk(warn,sub("Sends confirm_owner: true.")),
      footer:[btn("Cancel",()=>ctx.closeModal(),null,"ghost"),Button({label:"Uninstall",variant:"primary",icon:"trash",onClick:finish})],
    });
  }).catch((e)=>{
    ctx.openModal({
      title:`Uninstall ${name}`,
      subtitle:"Usage check failed.",
      body:stk(Err(e.message),sub("Uninstalling also removes it from Global and affected project configs. Sends confirm_owner: true.")),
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
  const matchText=(it)=>[it.title||"",it.subtitle||"",...(it.badges||[]).map((b)=>Array.isArray(b)?b[0]||"":String(b||""))].join(" ").toLowerCase();
  const pinEl=pinnedRow?div("dg-side-pin",makeRow(pinnedRow)):null;
  const noMatchEl=EmptyState({icon:"search",title:"No matching items"});
  noMatchEl.hidden=true;
  let listBody,groupNodes=[],flatListEl=null,flatEntries=[],initialEmptyEl=null;
  if(Array.isArray(groups)){
    const nonEmpty=groups.filter((g)=>g.items&&g.items.length);
    if(nonEmpty.length){
      groupNodes=nonEmpty.map((g)=>{
        const entries=g.items.map((it)=>({el:makeRow(it),text:matchText(it)}));
        return{el:div("dg-s",el("div",{className:"dg-grp-h"},g.label),div("dg-l",entries.map((e)=>e.el))),entries};
      });
      listBody=[...groupNodes.map((g)=>g.el),noMatchEl];
    }else{
      initialEmptyEl=EmptyState(empty||{icon:"layers",title:"No items"});
      listBody=[initialEmptyEl,noMatchEl];
    }
  }else{
    const list=Array.isArray(items)?items:[];
    if(list.length){
      flatEntries=list.map((it)=>({el:makeRow(it),text:matchText(it)}));
      flatListEl=div("dg-l",flatEntries.map((e)=>e.el));
      listBody=[flatListEl,noMatchEl];
    }else{
      initialEmptyEl=EmptyState(empty||{icon:"layers",title:"No items"});
      listBody=[initialEmptyEl,noMatchEl];
    }
  }
  const applyFilter=(raw)=>{
    const q=String(raw||"").trim().toLowerCase();
    let matched=0;
    if(Array.isArray(groups)){
      for(const g of groupNodes){
        let gm=0;
        for(const e of g.entries){
          const ok=!q||e.text.includes(q);
          e.el.hidden=!ok;
          if(ok)gm++;
        }
        g.el.hidden=gm===0;
        matched+=gm;
      }
    }else if(flatListEl){
      for(const e of flatEntries){
        const ok=!q||e.text.includes(q);
        e.el.hidden=!ok;
        if(ok)matched++;
      }
      flatListEl.hidden=matched===0;
    }
    if(initialEmptyEl)initialEmptyEl.hidden=Boolean(q);
    noMatchEl.hidden=!q||matched>0;
  };
  const searchEl=div("dg-side-search",Icon("search",{size:15}),el("input",{type:"search",placeholder:"Filter...","aria-label":"Filter items",onInput:(ev)=>applyFilter(ev.target.value)}));
  const leftCol=div("dg-side-col",crd(title,nodes(pinEl,searchEl,div("dg-side-list",listBody)),{subtitle,actions}),footer);
  const root=div("dg-split",leftCol,rightPane);
  return{root,rightPane,select,setRight};
}

function envEditor(ctx,{saveUrl,envStatus,onSaved}={}){
  const byKey=new Map();
  for(const item of (envStatus||[])){
    const key=String(item?.key||"").trim();
    if(!key)continue;
    const prev=byKey.get(key);
    byKey.set(key,{key,present:Boolean(prev?.present||item.present),tone:item.tone||prev?.tone||""});
  }
  const keys=Array.from(byKey.values());
  const rows=keys.map((k)=>{
    const valInput=el("input",{
      type:"password",
      className:"dg-i dg-env-val",
      placeholder:k.present?"Enter new value":"Enter value",
      autocomplete:"off",
      "aria-label":`Value for ${k.key}`,
    });
    const saveBtn=btn("Save",async()=>{
      const val=valInput.value;
      if(!val){ctx.toast("Enter a value first.");valInput.focus();return;}
      saveBtn.disabled=true;
      try{
        await ctx.api(saveUrl,{method:"PUT",body:{set:{[k.key]:val},confirm_owner:true}});
        valInput.value="";
        ctx.toast(`Saved ${k.key}.`);
        if(onSaved)onSaved();
      }catch(e){
        ctx.toast(e.message);
      }finally{
        saveBtn.disabled=false;
      }
    },"check","tonal");
    const removeBtn=k.present?btn("Remove",()=>{
      ctx.confirmOwner({
        title:`Remove ${k.key}`,
        subtitle:`Remove ${k.key} from .env.`,
        confirmLabel:"Remove",
        onConfirm:async()=>{
          try{
            await ctx.api(saveUrl,{method:"PUT",body:{unset:[k.key],confirm_owner:true}});
            valInput.value="";
            ctx.toast(`Removed ${k.key}.`);
            if(onSaved)onSaved();
          }catch(e){
            ctx.toast(e.message);
          }
        },
      });
    },"trash","ghost"):null;
    const tone=k.tone||(k.present?"primary":"secondary");
    return div("dg-env-row",
      div("dg-env-meta",
        el("span",{className:"dg-env-key",title:k.key},k.key),
        bdg(k.present?"Set":"Missing",tone,k.present?"check":"info")),
      div("dg-env-controls",valInput,saveBtn,removeBtn));
  });
  const keyInput=el("input",{
    type:"text",
    className:"dg-i dg-env-key-in",
    placeholder:"KEY",
    autocomplete:"off",
    "aria-label":"Key name",
  });
  const addValInput=el("input",{
    type:"password",
    className:"dg-i dg-env-val",
    placeholder:"Secret value",
    autocomplete:"off",
    "aria-label":"Secret value",
  });
  const addBtn=btn("Add",async()=>{
    const key=keyInput.value.trim();
    const val=addValInput.value;
    if(!key){ctx.toast("Enter a key name.");keyInput.focus();return;}
    if(!val){ctx.toast("Enter a value.");addValInput.focus();return;}
    addBtn.disabled=true;
    try{
      await ctx.api(saveUrl,{method:"PUT",body:{set:{[key]:val},confirm_owner:true}});
      keyInput.value="";
      addValInput.value="";
      ctx.toast(`Saved ${key}.`);
      if(onSaved)onSaved();
    }catch(e){
      ctx.toast(e.message);
    }finally{
      addBtn.disabled=false;
    }
  },"plus","tonal");
  const addRow=div("dg-env-add",
    el("div",{className:"dg-env-add-label"},"Add key"),
    div("dg-env-controls",keyInput,addValInput,addBtn));
  return div("dg-env",
    rows.length?div("dg-env-list",rows):sub("No .env keys configured."),
    addRow);
}

export const U={el,set,nodes,projName,div,row,stk,h1,sub,fld,btn,extLink,bdg,crd,Err,ti,enc,resetScroll,tabs,crumb,listState,itemRow,toggleSwitch,matchesPresetRef,removePresetRef,configEditor,configPage,appFilesView,addToProjectModal,uninstallAppModal,splitWorkbench,envEditor};

const st={token:"",capabilities:null,theme:localStorage.getItem("dg-theme")||"light",modal:null,snack:null};
const applyTheme=()=>{document.documentElement.setAttribute("data-theme",st.theme);localStorage.setItem("dg-theme",st.theme);};
const fetchHealth=async()=>{const h=((await(await fetch("/api/v1/health")).json())||{});if(h.session_token)st.token=h.session_token;if(h.capabilities)st.capabilities=h.capabilities;return h;};
const tok=async()=>st.token||(await fetchHealth()).session_token||"";
const getCapabilities=async()=>st.capabilities||((await fetchHealth()).capabilities||{});

async function api(p,{method="GET",body}={}){
  const h={Accept:"application/json"};
  if(method!=="GET"){h["X-DG-Token"]=await tok();h["Content-Type"]="application/json";}
  const r=await fetch(p,{method,headers:h,body:body?JSON.stringify(body):undefined});
  const d=await r.json().catch(()=>({ok:false,error:r.statusText}));
  if(!r.ok||d.ok===false)throw new Error(d.error||`HTTP ${r.status}`);
  return d;
}

const navTo=(h)=>(location.hash===h?(resetScroll(),mount()):(location.hash=h));
const NAV=[["global","Global","shield","#/global"],["projects","Projects","layers","#/projects"],["store","Store","search","#/store"],["updates","Installed","refresh","#/updates"],["upgrade","Upgrade","arrow-up-circle","#/upgrade"]].map(([id,label,icon,href])=>({id,label,icon,href}));

function ov(){
  const r=document.getElementById("dg-ov");if(!r)return;set(r);
  if(st.modal)r.appendChild(Modal({...st.modal,open:true,onClose:()=>{st.modal=null;ov();}}));
  if(st.snack)r.appendChild(Snackbar({message:st.snack,onDismiss:()=>{st.snack=null;ov();}}));
}

const ctx={
  api,getCapabilities,navigate:navTo,
  toast(m){st.snack=m;ov();setTimeout(()=>{if(st.snack===m){st.snack=null;ov();}},3500);},
  openModal(o){st.modal=o;ov();},closeModal(){st.modal=null;ov();},
  confirmOwner({title,subtitle,confirmLabel="Confirm",onConfirm}){this.openModal({title,subtitle,body:sub("Sends confirm_owner: true."),footer:[btn("Cancel",()=>this.closeModal(),null,"ghost"),Button({label:confirmLabel,variant:"primary",onClick:async()=>{this.closeModal();await onConfirm();}})]});},
  ownerPost(t,s,p,b,d,after){this.confirmOwner({title:t,subtitle:s,onConfirm:async()=>{try{await api(p,{method:"POST",body:{...b,confirm_owner:true}});this.toast(d);if(after)after();}catch(e){this.toast(e.message);}}});},
};

function mount(){
  applyTheme();resetScroll();
  const rawHash=(location.hash||"#/global").replace(/^#\/?/,"");
  const qIdx=rawHash.indexOf("?");
  const pathPart=qIdx>=0?rawHash.slice(0,qIdx):rawHash;
  const queryPart=qIdx>=0?rawHash.slice(qIdx+1):"";
  const parts=pathPart.split("/").filter(Boolean).map(decodeURIComponent);
  const query=new URLSearchParams(queryPart);
  const route={section:parts[0]||"global",parts,query},header=div("dg-rb"),main=div("dg-stack");
  const views={projects:renderProjects,global:renderGlobal,store:renderStore,updates:renderUpdates,upgrade: renderUpgrade,preset:renderPreset};
  const active=views[route.section]?route.section:"global";
  const navActive=active==="preset"?(NAV.some((n)=>n.id===query.get("from"))?query.get("from"):"global"):active;
  views[active]({ctx,route,header,main});
  const app=document.getElementById("app");
  if(app){set(app,AppShell({navItems:NAV,activeId:navActive,onNavigate:(id)=>navTo(`#/${id}`),theme:st.theme,onToggleTheme:()=>{st.theme=st.theme==="dark"?"light":"dark";applyTheme();mount();},header,main}),el("div",{id:"dg-ov"}));ov();}
}

window.addEventListener("hashchange",mount);
window.addEventListener("DOMContentLoaded",()=>{tok().catch(()=>{});mount();});
