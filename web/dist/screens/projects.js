import{Icon}from"../icons.js";
import{Button,CodeWell,EmptyState,MarkdownView,Skeleton}from"../kit.js";
import{JsonView}from"../rich.js";
import{U}from"../app.js";

export function renderProjects({ctx,route,header,main}){
const [,slug,s,item]=route.parts;
if(!slug)return list(ctx,header,main);
const e=U.enc(slug),title=U.projName(slug);
if(s==="config")return U.configPage(ctx,header,main,{crumbs:[["Projects","#/projects"],[title,`#/projects/${e}`,slug],["Config"]],back:`#/projects/${e}`,title:`${title} config`,subtitle:"Form, Raw JSON, Resolved.",getUrl:`/api/v1/projects/${e}/config`,rawKey:"raw",saveUrl:`/api/v1/projects/${e}/config`,valUrl:`/api/v1/projects/${e}/config/validate`,renderResolved:(obj)=>JsonView({data:obj,projectSlug:slug,onNavigate:ctx.navigate})});
return s==="item"&&item?detail(ctx,slug,item,header,main):overview(ctx,slug,header,main);
}

function list(ctx,header,main){
let l=true,s=false,rows=[],err="";
const open=()=>ctx.openModal({title:"Connect project",subtitle:"Run in repo root.",body:CodeWell({code:"delivery-gate init",language:"bash"}),footer:[U.btn("Close",()=>ctx.closeModal(),null,"ghost"),U.btn("Refresh",()=>{ctx.closeModal();load();},"refresh")]});
const draw=()=>{
U.set(header,U.h1("Projects"),Button({label:"Connect project",variant:"primary",icon:"plus",onClick:open}));
U.set(main,err?U.Err(err):null,U.div("dg-scroll-list dg-scroll-list--full",U.listState(l,s,rows,{icon:"layers",title:"No projects"},(p)=>U.itemRow("layers",U.projName(p.project_slug,p.project_root),p.project_root,[["Connected","primary","Active delivery-gate project"]],()=>ctx.navigate(`#/projects/${U.enc(p.project_slug)}`),p.project_slug||p.project_root))));
};
const load=async()=>{l=true;err="";draw();try{rows=(await ctx.api("/api/v1/projects")).projects||[];}catch(x){err=x.message;}l=false;draw();};
load();
}

function scopeBadge(a){
if(a.origin==="preset")return["Preset","primary","Inherited from this project's preset"];
return["Project","primary","Configured directly in this project"];
}

function collectItems(ins,gl){
const pIt=(ins?.apps||[]).map((a)=>({name:a.name,kind:a.provides?.[0]||"layers",badge:scopeBadge(a),scope:"project",desc:a.description||""}));
const seen=new Set(pIt.map((x)=>x.name));
const gIt=[
...(gl?.skills||[]).filter((x)=>!seen.has(x)).map((x)=>({name:x,kind:"skill",badge:["Global","neutral","Active globally across all projects"],scope:"global",desc:""})),
...(gl?.guards||[]).filter((g)=>g.enabled!==false&&!seen.has(g.app)).map((g)=>({name:g.app,kind:"guard",badge:["Global","neutral","Active globally across all projects"],scope:"global",desc:""})),
];
return{pIt,gIt,all:[...pIt,...gIt]};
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
Promise.all([ctx.api(`${p}/inspector`),ctx.api("/api/v1/global").catch(()=>null)]).then(([i,g])=>{ins=i;gl=g;}).catch(x=>{err=x.message;}).finally(()=>{l=false;draw();});
draw();
}

function detail(ctx,slug,name,header,main){
let l=true,sc="all",tab="",item=null,ins=null,gl=null,presets=[],err="";
const e=U.enc(slug),p=`/api/v1/projects/${e}`,title=U.projName(slug);
const pickTab=(it)=>{
if(it?.readme)return"readme";
if(it?.agents_md)return"rules";
if(it?.skill_md)return"skill";
return"settings";
};
const draw=()=>{
U.set(header,U.crumb([["Projects","#/projects"],[title,`#/projects/${e}`,slug],[name]],`#/projects/${e}`),U.row(
U.btn("Sync rules",async()=>{try{await ctx.api(`${p}/rules-sync`,{method:"POST"});ctx.toast("Synced.");}catch(x){ctx.toast(x.message);}},"refresh","ghost"),
U.btn("Override in this project",()=>ctx.navigate(`#/projects/${e}/config`),"edit")));
if(l){U.set(main,Skeleton({lines:5}));return;}
if(err){U.set(main,U.Err(err));return;}
if(!item){U.set(main,EmptyState({icon:"info",title:"Not found"}));return;}
const {pIt,gIt,all}=collectItems(ins,gl);
const sideItems=sc==="project"?pIt:sc==="global"?gIt:all;
const k=item.provides?.[0]||"layers",cur=tab||pickTab(item);
const panels={
readme:()=>U.crd("README",item.readme?MarkdownView({source:item.readme,onNavigate:ctx.navigate}):EmptyState({icon:"file-text",title:"No README",description:item.description||"Check Rules or Settings for details."})),
rules:()=>U.crd("Rules",item.agents_md?MarkdownView({source:item.agents_md,onNavigate:ctx.navigate}):EmptyState({icon:"file-text",title:"No rules"})),
skill:()=>U.crd("Skill",item.skill_md?MarkdownView({source:item.skill_md,onNavigate:ctx.navigate}):EmptyState({icon:"file-text",title:"No skill"})),
settings:()=>U.crd("Settings",U.stk(U.row(U.btn("Override in this project",()=>ctx.navigate(`#/projects/${e}/config`),"edit","tonal"),U.btn("Edit preset",()=>ctx.navigate("#/store"),"external-link","ghost")),presets.length?U.div("dg-hb",Icon("info",{size:16}),"Push to GitHub after editing personal presets."):null,JsonView({data:{presets,apps:{[name]:item.config||{enabled:true}}},projectSlug:slug,onNavigate:ctx.navigate}))),
};
const leftCol=U.div("dg-side-col",
U.el("aside",{className:"dg-side-list","aria-label":"Installed"},
U.div("dg-side-head",`Installed (${sideItems.length})`),
sideItems.map((it)=>U.el("button",{type:"button",className:"dg-side-item","aria-current":it.name===name?"true":null,title:`${it.name} (${it.kind})`,onClick:()=>ctx.navigate(`#/projects/${e}/item/${U.enc(it.name)}`)},
Icon(U.ti(it.kind),{size:16}),
U.el("span",{className:"dg-side-name",title:it.name},it.name)))),
envCard(ins?.env_status));
const rightDetail=U.div("dg-split-main",
U.row(U.el("span",{className:"dg-ii"},Icon(U.ti(k),{size:20})),U.h1(name),U.bdg(k,"primary"),item.version?U.bdg(`v${item.version}`,"neutral"):null),
item.description?U.sub(item.description):null,
U.tabs("Detail",cur,[["readme","README"],["rules","Rules"],["skill","Skill"],["settings","Settings"]],(id)=>{tab=id;draw();}),
panels[cur]());
U.set(main,
U.tabs("Scope",sc,[["all","All active"],["project","This project"],["global","Global"]],(id)=>{sc=id;draw();}),
U.div("dg-split",leftCol,rightDetail));
};
Promise.all([ctx.api(`${p}/inspector`),ctx.api(`${p}/config`).catch(()=>null),ctx.api("/api/v1/global").catch(()=>null)]).then(([i,cfg,g])=>{
ins=i;gl=g;
const f=(a)=>a.name===name;
item=(ins.apps||[]).find(f)||(gl?.apps||[]).find(f)||((gl?.skills||[]).includes(name)?{name,provides:["skill"],has_skill_md:true}:(gl?.guards||[]).some((x)=>x.app===name)?{name,provides:["guard"]}:null);
presets=cfg?.provenance?.presets||[];
tab=pickTab(item);
}).catch(x=>{err=x.message;}).finally(()=>{l=false;draw();});
draw();
}
