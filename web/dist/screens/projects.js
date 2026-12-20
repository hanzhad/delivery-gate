import{Icon}from"../icons.js";
import{Button,CodeWell,EmptyState,MarkdownView,Skeleton}from"../kit.js";
import{JsonView}from"../rich.js";
import{U}from"../app.js";

const cache={ins:new Map(),cfg:new Map(),gl:null};

export function renderProjects({ctx,route,header,main}){
const [,slug,s,item]=route.parts;
if(!slug)return list(ctx,header,main);
const e=U.enc(slug),title=U.projName(slug);
if(s==="config")return U.configPage(ctx,header,main,{crumbs:[["Projects","#/projects"],[title,`#/projects/${e}`,slug],["Config"]],back:`#/projects/${e}`,title:`${title} config`,subtitle:"Form, Raw JSON, Resolved.",getUrl:`/api/v1/projects/${e}/config`,rawKey:"raw",saveUrl:`/api/v1/projects/${e}/config`,valUrl:`/api/v1/projects/${e}/config/validate`,renderResolved:(obj)=>JsonView({data:obj,projectSlug:slug,onNavigate:ctx.navigate}),onSaved:()=>{cache.ins.delete(slug);cache.cfg.delete(slug);cache.gl=null;}});
return s==="item"&&item?detail(ctx,slug,item,header,main):overview(ctx,slug,header,main);
}

function list(ctx,header,main){
let l=true,s=false,rows=[],err="";
const open=()=>ctx.openModal({title:"Connect project",subtitle:"Run in repo root.",body:CodeWell({code:"delivery-gate init",language:"bash"}),footer:[U.btn("Close",()=>ctx.closeModal(),null,"ghost"),U.btn("Refresh",()=>{ctx.closeModal();load();},"refresh")]});
const draw=()=>{
U.set(header,U.h1("Projects"),Button({label:"Connect project",variant:"primary",icon:"plus",onClick:open}));
U.set(main,err?U.Err(err):null,U.div("dg-scroll-list dg-scroll-list--full",U.listState(l,s,rows,{icon:"layers",title:"No projects"},(p)=>U.itemRow("layers",U.projName(p.project_slug,p.project_root),p.project_root,[["Connected","primary","Active delivery-gate project"]],()=>ctx.navigate(`#/projects/${U.enc(p.project_slug)}`),p.project_slug||p.project_root))));
};
const load=async()=>{l=true;err="";draw();try{rows=((await ctx.api("/api/v1/projects")).projects||[]).sort((a,b)=>U.projName(a.project_slug,a.project_root).localeCompare(U.projName(b.project_slug,b.project_root)));}catch(x){err=x.message;}l=false;draw();};
load();
}

function scopeBadge(a){
if(a.origin==="preset")return["Preset","primary","Inherited from this project's preset"];
return["Project","primary","Configured directly in this project"];
}

function collectItems(ins,gl){
const cmp=(a,b)=>String(a.name).localeCompare(String(b.name));
const glByName=new Map((gl?.apps||[]).map((a)=>[a.name,a]));
const pIt=(ins?.apps||[]).map((a)=>({name:a.name,kind:a.provides?.[0]||"layers",badge:scopeBadge(a),scope:"project",desc:a.description||""})).sort(cmp);
const seen=new Set(pIt.map((x)=>x.name));
const gIt=[
...(gl?.skills||[]).filter((x)=>!seen.has(x)).map((x)=>({name:x,kind:"skill",badge:["Global","neutral","Active globally across all projects"],scope:"global",desc:glByName.get(x)?.description||""})),
...(gl?.guards||[]).filter((g)=>g.enabled!==false&&!seen.has(g.app)).map((g)=>({name:g.app,kind:"guard",badge:["Global","neutral","Active globally across all projects"],scope:"global",desc:glByName.get(g.app)?.description||""})),
].sort(cmp);
return{pIt,gIt,all:[...pIt,...gIt].sort(cmp)};
}

function dedupEnv(list){
const m=new Map();
for(const k of list||[]){
const prev=m.get(k.key);
m.set(k.key,{key:k.key,present:Boolean(prev?.present||k.present)});
}
return Array.from(m.values());
}

function envCard(list){
const env=dedupEnv(list);
return U.crd(".env keys",env.length?U.div("dg-p",env.map((k)=>U.bdg(`${k.key}: ${k.present?"set":"missing"}`,k.present?"primary":"secondary",k.present?"check":"alert-triangle"))):U.sub("None."),{subtitle:"Presence only.",tone:"low"});
}

function overview(ctx,slug,header,main){
let l=true,s=false,sc="all",ins=null,gl=null,diff=null,err="";
const e=U.enc(slug),p=`/api/v1/projects/${e}`,title=U.projName(slug);
const draw=()=>{
U.set(header,U.crumb([["Projects","#/projects"],[title,null,slug]],"#/projects"),U.row(
U.btn("Diff check",async()=>{try{diff=await ctx.api(`${p}/diff-check`);draw();}catch(x){ctx.toast(x.message);}},"activity","ghost"),
U.btn("Sync rules",async()=>{try{await ctx.api(`${p}/rules-sync`,{method:"POST"});ctx.toast("Synced.");}catch(x){ctx.toast(x.message);}},"refresh"),
Button({label:"Edit config",variant:"primary",icon:"edit",onClick:()=>ctx.navigate(`#/projects/${e}/config`)})));
if(l||s){U.set(main,Skeleton({lines:5}));return;}
if(err){U.set(main,U.Err(err));return;}
const {pIt,gIt,all}=collectItems(ins,gl);
const items=sc==="project"?pIt:sc==="global"?gIt:all;
U.set(main,
U.tabs("Scope",sc,[["all","All active"],["project","This project"],["global","Global"]],(id)=>{sc=id;draw();}),
diff?U.crd("Diff check",U.row(U.bdg(diff.verdict||"OK",diff.verdict==="OK"?"primary":"secondary"),U.sub(diff.summary||"")),{tone:"low"}):null,
U.crd("Installed",U.div("dg-scroll-list",U.listState(l,s,items,{icon:"layers",title:"No items"},(it)=>U.itemRow(U.ti(it.kind),it.name,it.desc||it.kind,[it.badge],()=>ctx.navigate(`#/projects/${e}/item/${U.enc(it.name)}`)))),{subtitle:`${items.length} active`}),
envCard(ins?.env_status));
};
cache.cfg.delete(slug);
Promise.all([ctx.api(`${p}/inspector`),ctx.api("/api/v1/global").catch(()=>null)]).then(([i,g])=>{ins=i;gl=g;cache.ins.set(slug,i);if(g)cache.gl=g;}).catch(x=>{err=x.message;}).finally(()=>{l=false;draw();});
draw();
}

function detail(ctx,slug,name,header,main){
let curName=name,sc="all",tab="",ins=cache.ins.get(slug)||null,gl=cache.gl||null,presets=cache.cfg.get(slug)?.provenance?.presets||[],err="";
const e=U.enc(slug),p=`/api/v1/projects/${e}`,title=U.projName(slug);
const rowEls=new Map(),scopeHost=U.div(""),leftCol=U.div("dg-side-col"),rightDetail=U.div("dg-split-main");
const pickTab=(it)=>{
if(it?.readme)return"readme";
if(it?.agents_md)return"rules";
if(it?.skill_md)return"skill";
return"settings";
};
const resolveItem=(nm)=>{
const f=(a)=>a.name===nm;
return(ins?.apps||[]).find(f)||(gl?.apps||[]).find(f)||((gl?.skills||[]).includes(nm)?{name:nm,provides:["skill"],has_skill_md:true}:(gl?.guards||[]).some((x)=>x.app===nm)?{name:nm,provides:["guard"]}:null);
};
const drawHeader=()=>{
U.set(header,U.crumb([["Projects","#/projects"],[title,`#/projects/${e}`,slug],[curName]],`#/projects/${e}`),U.row(
U.btn("Sync rules",async()=>{try{await ctx.api(`${p}/rules-sync`,{method:"POST"});ctx.toast("Synced.");}catch(x){ctx.toast(x.message);}},"refresh","ghost"),
U.btn("Override in this project",()=>ctx.navigate(`#/projects/${e}/config`),"edit")));
};
const drawScope=()=>{
U.set(scopeHost,U.tabs("Scope",sc,[["all","All active"],["project","This project"],["global","Global"]],(id)=>{sc=id;drawScope();drawLeft();}));
};
const drawLeft=()=>{
const {pIt,gIt,all}=collectItems(ins,gl);
const sideItems=sc==="project"?pIt:sc==="global"?gIt:all;
rowEls.clear();
U.set(leftCol,
U.crd("Installed",U.div("dg-side-list",U.listState(false,false,sideItems,{icon:"layers",title:"No items"},(it)=>{
const row=U.itemRow(U.ti(it.kind),it.name,it.desc||it.kind,[it.badge],()=>selectItem(it.name),it.name,it.name===curName);
rowEls.set(it.name,row);
return row;
})),{subtitle:`${sideItems.length} active`}),
envCard(ins?.env_status));
};
const drawRight=()=>{
const item=resolveItem(curName);
if(!item){U.set(rightDetail,EmptyState({icon:"info",title:"Not found"}));return;}
const k=item.provides?.[0]||"layers",cur=tab||pickTab(item);
const panels={
readme:()=>U.crd("README",item.readme?MarkdownView({source:item.readme,onNavigate:ctx.navigate}):EmptyState({icon:"file-text",title:"No README",description:item.description||"Check Rules or Settings for details."})),
rules:()=>U.crd("Rules",item.agents_md?MarkdownView({source:item.agents_md,onNavigate:ctx.navigate}):EmptyState({icon:"file-text",title:"No rules"})),
skill:()=>U.crd("Skill",item.skill_md?MarkdownView({source:item.skill_md,onNavigate:ctx.navigate}):EmptyState({icon:"file-text",title:"No skill"})),
settings:()=>U.crd("Settings",U.stk(U.row(U.btn("Override in this project",()=>ctx.navigate(`#/projects/${e}/config`),"edit","tonal"),U.btn("Edit preset",()=>ctx.navigate("#/store"),"external-link","ghost")),presets.length?U.div("dg-hb",Icon("info",{size:16}),"Push to GitHub after editing personal presets."):null,JsonView({data:{presets,apps:{[curName]:item.config||{enabled:true}}},projectSlug:slug,onNavigate:ctx.navigate}))),
};
U.set(rightDetail,
U.row(U.el("span",{className:"dg-ii"},Icon(U.ti(k),{size:20})),U.h1(curName),U.bdg(k,"primary"),item.version?U.bdg(`v${item.version}`,"neutral"):null),
item.description?U.sub(item.description):null,
U.tabs("Detail",cur,[["readme","README"],["rules","Rules"],["skill","Skill"],["settings","Settings"]],(id)=>{tab=id;drawRight();}),
panels[cur]());
};
const selectItem=(nm)=>{
if(nm===curName)return;
const prev=rowEls.get(curName);if(prev)prev.removeAttribute("aria-current");
const next=rowEls.get(nm);if(next)next.setAttribute("aria-current","true");
curName=nm;tab=pickTab(resolveItem(nm));
history.replaceState(null,"",`#/projects/${e}/item/${U.enc(nm)}`);
drawHeader();rightDetail.scrollTop=0;drawRight();
};
const mountSplit=()=>{
tab=pickTab(resolveItem(curName));
drawHeader();drawScope();drawLeft();drawRight();
U.set(main,scopeHost,U.div("dg-split",leftCol,rightDetail));
};
drawHeader();
if(ins&&gl){
mountSplit();
ctx.api(`${p}/config`).then((cfg)=>{if(cfg){cache.cfg.set(slug,cfg);presets=cfg?.provenance?.presets||[];if(tab==="settings")drawRight();}}).catch(()=>null);
return;
}
U.set(main,Skeleton({lines:5}));
Promise.all([ctx.api(`${p}/inspector`),ctx.api(`${p}/config`).catch(()=>null),ctx.api("/api/v1/global").catch(()=>null)]).then(([i,cfg,g])=>{
ins=i;gl=g;cache.ins.set(slug,i);if(cfg)cache.cfg.set(slug,cfg);if(g)cache.gl=g;
presets=cfg?.provenance?.presets||[];
mountSplit();
}).catch((x)=>{err=x.message;U.set(main,U.Err(err));});
}
