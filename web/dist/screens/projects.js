import{Icon}from"../icons.js";
import{Button,CodeWell,EmptyState,MarkdownView,Skeleton}from"../kit.js";
import{JsonView}from"../rich.js";
import{U}from"../app.js";

const cache={ins:new Map(),cfg:new Map()};
const ADAPTER_KINDS=new Set(["workspace","forge","tracker","harness"]);

export function renderProjects({ctx,route,header,main}){
const [,slug,s,item]=route.parts;
if(!slug)return list(ctx,header,main);
return detail(ctx,slug,s==="item"&&item?item:"",header,main);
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

function appBadges(a){
const on=a.enabled!==false;
const st=on?["Enabled","primary","Enabled in this project"]:["Disabled","neutral","Disabled in this project"];
if(a.overridden)return[st,["Overridden","secondary","Overridden in project config"]];
return[st,a.origin==="preset"?["Preset","neutral","Inherited from preset"]:["Project","neutral","Configured in project"]];
}

function groupProjectItems(ins){
const cmp=(a,b)=>String(a.name).localeCompare(String(b.name));
const presets=(ins?.presets||[]).map((p)=>({
name:p.ref,kind:"preset",desc:p.source||"preset",isPreset:true,
badges:[["Preset","primary","Active project preset"]],
})).sort(cmp);
const adapters=[],apps=[],skills=[];
for(const a of ins?.apps||[]){
const provs=Array.isArray(a.provides)?a.provides:[];
const row={name:a.name,kind:provs[0]||"layers",desc:a.description||"",badges:appBadges(a)};
if(provs.some((k)=>ADAPTER_KINDS.has(k)))adapters.push(row);
else if(provs.includes("skill"))skills.push(row);
else apps.push(row);
}
adapters.sort(cmp);apps.sort(cmp);skills.sort(cmp);
return[
{label:"Presets",items:presets},
{label:"Adapters",items:adapters},
{label:"Apps",items:apps},
{label:"Skills",items:skills},
];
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

function detail(ctx,slug,initialItem,header,main){
let curName=initialItem||"",tab="",ins=cache.ins.get(slug)||null,cfgData=cache.cfg.get(slug)||null,diff=null,err="";
const e=U.enc(slug),p=`/api/v1/projects/${e}`,title=U.projName(slug);
const rowEls=new Map(),leftCol=U.div("dg-side-col"),rightDetail=U.div("dg-split-main");
const pickTab=(it)=>{
if(it?.isPreset)return it.agents_md?"rules":"settings";
if(it?.readme)return"readme";
if(it?.agents_md)return"rules";
if(it?.skill_md)return"skill";
return"settings";
};
const resolveItem=(nm)=>{
if(!nm)return null;
const pr=(ins?.presets||[]).find((x)=>x.ref===nm);
if(pr)return{...pr,name:pr.ref,provides:["preset"],isPreset:true};
return(ins?.apps||[]).find((a)=>a.name===nm)||null;
};
const drawHeader=()=>{
const crumbs=curName?[["Projects","#/projects"],[title,`#/projects/${e}`,slug],[curName]]:[["Projects","#/projects"],[title,null,slug]];
U.set(header,U.crumb(crumbs,"#/projects"),U.row(
U.btn("Diff check",async()=>{try{diff=await ctx.api(`${p}/diff-check`);showConfig();}catch(x){ctx.toast(x.message);}},"activity","ghost"),
U.btn("Sync rules",async()=>{try{await ctx.api(`${p}/rules-sync`,{method:"POST"});ctx.toast("Synced.");}catch(x){ctx.toast(x.message);}},"refresh","ghost"),
curName?U.btn("Project config",()=>showConfig(),"edit"):null));
};
const drawLeft=()=>{
const groups=groupProjectItems(ins);
const total=groups.reduce((n,g)=>n+g.items.length,0);
rowEls.clear();
const listBody=total?groups.filter((g)=>g.items.length).map((g)=>U.div("dg-s",U.el("div",{className:"dg-grp-h"},g.label),U.div("dg-l",g.items.map((it)=>{
const row=U.itemRow(U.ti(it.kind),it.name,it.desc||it.kind,it.badges,()=>selectItem(it.name),it.name,it.name===curName);
rowEls.set(it.name,row);
return row;
})))):EmptyState({icon:"layers",title:"No items"});
U.set(leftCol,
U.crd("Installed",U.div("dg-side-list",listBody),{subtitle:`${total} configured`}),
envCard(ins?.env_status));
};
const drawRight=()=>{
if(!curName){
U.set(rightDetail,
diff?U.crd("Diff check",U.row(U.bdg(diff.verdict||"OK",diff.verdict==="OK"?"primary":"secondary"),U.sub(diff.summary||"")),{tone:"low"}):null,
U.configEditor(ctx,{title:`${title} config`,subtitle:"Form, Raw JSON, Resolved.",getUrl:`${p}/config`,rawKey:"raw",saveUrl:`${p}/config`,valUrl:`${p}/config/validate`,initialData:cfgData,renderResolved:(obj)=>JsonView({data:obj,projectSlug:slug,onNavigate:ctx.navigate}),onSaved:()=>{cache.ins.delete(slug);cache.cfg.delete(slug);reload();}}));
return;
}
const item=resolveItem(curName);
if(!item){U.set(rightDetail,EmptyState({icon:"info",title:"Not found"}));return;}
const k=item.provides?.[0]||"layers",cur=tab||pickTab(item),presets=ins?.presets||[];
const ghBtn=item.github_url?U.extLink("Open on GitHub",item.github_url):null;
const cfgBtn=U.btn("Project config",()=>showConfig(),"edit","ghost");
if(item.isPreset){
const pTabs=[["rules","Rules"],["settings","Settings"]];
const pCur=cur==="rules"||cur==="settings"?cur:pickTab(item);
const pPanels={
rules:()=>U.crd("Rules",item.agents_md?MarkdownView({source:item.agents_md,onNavigate:ctx.navigate}):EmptyState({icon:"file-text",title:"No rules"})),
settings:()=>U.crd("Settings",U.stk(U.row(U.btn("Edit preset",()=>ctx.navigate("#/store"),"external-link","tonal")),U.div("dg-hb",Icon("info",{size:16}),"Push to GitHub after editing personal presets."),JsonView({data:item.config||{ref:item.ref,source:item.source},projectSlug:slug,onNavigate:ctx.navigate}))),
};
U.set(rightDetail,
U.div("dg-rb",U.row(U.el("span",{className:"dg-ii"},Icon(U.ti("preset"),{size:20})),U.h1(curName),U.bdg("preset","primary"),item.version?U.bdg(`v${item.version}`,"neutral"):null,item.source?U.bdg(item.source,"secondary"):null),U.row(ghBtn,cfgBtn)),
U.tabs("Detail",pCur,pTabs,(id)=>{tab=id;drawRight();}),
pPanels[pCur]());
return;
}
const panels={
readme:()=>U.crd("README",item.readme?MarkdownView({source:item.readme,onNavigate:ctx.navigate}):EmptyState({icon:"file-text",title:"No README",description:item.description||"Check Rules or Settings for details."})),
rules:()=>U.crd("Rules",item.agents_md?MarkdownView({source:item.agents_md,onNavigate:ctx.navigate}):EmptyState({icon:"file-text",title:"No rules"})),
skill:()=>U.crd("Skill",item.skill_md?MarkdownView({source:item.skill_md,onNavigate:ctx.navigate}):EmptyState({icon:"file-text",title:"No skill"})),
settings:()=>U.crd("Settings",U.stk(
U.row(U.btn("Override in this project",()=>showConfig(),"edit","tonal"),U.btn("Edit preset",()=>ctx.navigate("#/store"),"external-link","ghost")),
presets.length?U.div("dg-hb",Icon("info",{size:16}),"Push to GitHub after editing personal presets."):null,
JsonView({data:{enabled:item.enabled!==false,origin:item.origin||"project",overridden:Boolean(item.overridden),config:item.config||{},raw_config:item.raw_config||null},projectSlug:slug,onNavigate:ctx.navigate}))),
files:()=>U.crd("Files",U.appFilesView(ctx,item.name)),
};
U.set(rightDetail,
U.div("dg-rb",U.row(U.el("span",{className:"dg-ii"},Icon(U.ti(k),{size:20})),U.h1(curName),U.bdg(k,"primary"),U.bdg(item.enabled!==false?"Enabled":"Disabled",item.enabled!==false?"primary":"neutral"),item.overridden?U.bdg("Overridden","secondary"):null,item.version?U.bdg(`v${item.version}`,"neutral"):null,item.source?U.bdg(item.source,"secondary"):null),U.row(ghBtn,cfgBtn)),
item.description?U.sub(item.description):null,
U.tabs("Detail",cur,[["readme","README"],["rules","Rules"],["skill","Skill"],["settings","Settings"],["files","Files"]],(id)=>{tab=id;drawRight();}),
panels[cur]());
};
const showConfig=()=>{
const prev=rowEls.get(curName);if(prev)prev.removeAttribute("aria-current");
curName="";tab="";
history.replaceState(null,"",`#/projects/${e}`);
drawHeader();rightDetail.scrollTop=0;drawRight();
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
if(curName)tab=pickTab(resolveItem(curName));
drawHeader();drawLeft();drawRight();
U.set(main,U.div("dg-split",leftCol,rightDetail));
};
const reload=()=>{
Promise.all([ctx.api(`${p}/inspector`),ctx.api(`${p}/config`).catch(()=>null)]).then(([i,cfg])=>{
ins=i;cfgData=cfg;cache.ins.set(slug,i);if(cfg)cache.cfg.set(slug,cfg);
mountSplit();
}).catch((x)=>{err=x.message;U.set(main,U.Err(err));});
};
drawHeader();
if(ins&&cfgData){mountSplit();return;}
U.set(main,Skeleton({lines:5}));
reload();
}
