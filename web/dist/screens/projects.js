import{Icon}from"../icons.js";
import{Button,CodeWell,EmptyState,MarkdownView,Skeleton}from"../kit.js";
import{JsonView}from"../rich.js";
import{U}from"../app.js";

export function renderProjects({ctx,route,header,main}){
const [,slug,s,item]=route.parts;
if(!slug)return list(ctx,header,main);
const e=U.enc(slug);
if(s==="config")return U.configPage(ctx,header,main,{crumbs:[["Projects","#/projects"],[slug,`#/projects/${e}`],["Config"]],back:`#/projects/${e}`,title:`${slug} config`,subtitle:"Form, Raw JSON, Resolved.",getUrl:`/api/v1/projects/${e}/config`,rawKey:"raw",saveUrl:`/api/v1/projects/${e}/config`,valUrl:`/api/v1/projects/${e}/config/validate`,renderResolved:(obj)=>JsonView({data:obj,projectSlug:slug,onNavigate:ctx.navigate})});
return s==="item"&&item?detail(ctx,slug,item,header,main):overview(ctx,slug,header,main);
}

function list(ctx,header,main){
let l=true,s=false,rows=[],err="";
const open=()=>ctx.openModal({title:"Connect project",subtitle:"Run in repo root.",body:CodeWell({code:"delivery-gate init",language:"bash"}),footer:[U.btn("Close",()=>ctx.closeModal(),null,"ghost"),U.btn("Refresh",()=>{ctx.closeModal();load();},"refresh")]});
const draw=()=>{header.replaceChildren(U.h1("Projects"),Button({label:"Connect project",variant:"primary",icon:"plus",onClick:open}));main.replaceChildren(err?U.Err(err):null,U.listState(l,s,rows,{icon:"layers",title:"No projects"},(p)=>U.itemRow("layers",p.project_slug||p.project_root,p.project_root,[["Installed","primary"]],()=>ctx.navigate(`#/projects/${U.enc(p.project_slug)}`))));};
const load=async()=>{l=true;err="";draw();try{rows=(await ctx.api("/api/v1/projects")).projects||[];}catch(x){err=x.message;}l=false;draw();};
load();
}

function overview(ctx,slug,header,main){
let l=true,s=false,sc="all",ins=null,gl=null,diff=null,err="";
const e=U.enc(slug),p=`/api/v1/projects/${e}`;
const draw=()=>{
header.replaceChildren(U.crumb([["Projects","#/projects"],[slug]],"#/projects"),U.row(
U.btn("Diff check",async()=>{try{diff=await ctx.api(`${p}/diff-check`);draw();}catch(x){ctx.toast(x.message);}},"activity","ghost"),
U.btn("Sync rules",async()=>{try{await ctx.api(`${p}/rules-sync`,{method:"POST"});ctx.toast("Synced.");}catch(x){ctx.toast(x.message);}},"refresh"),
Button({label:"Edit config",variant:"primary",icon:"edit",onClick:()=>ctx.navigate(`#/projects/${e}/config`)})));
if(l||s){main.replaceChildren(Skeleton({lines:5}));return;}
if(err){main.replaceChildren(U.Err(err));return;}
const pIt=(ins?.apps||[]).map((a)=>[a.name,a.provides?.[0]||"layers","This project","primary"]);
const gIt=[...(gl?.skills||[]).map((x)=>[x,"skill","Global","neutral"]),...(gl?.guards||[]).map((g)=>[g.app,"guard","Global","neutral"])];
const items=sc==="project"?pIt:sc==="global"?gIt:[...pIt,...gIt],env=ins?.env_status||[];
main.replaceChildren(
U.tabs("Scope",sc,[["all","All active"],["project","This project"],["global","Global"]],(id)=>{sc=id;draw();}),
diff?U.crd("Diff check",U.row(U.bdg(diff.verdict||"OK",diff.verdict==="OK"?"primary":"secondary"),U.sub(diff.summary||"")),{tone:"low"}):null,
U.crd("Installed",U.listState(l,s,items,{icon:"layers",title:"No items"},([n,k,src,t])=>U.itemRow(U.ti(k),n,k,[[src,t]],()=>ctx.navigate(`#/projects/${e}/item/${U.enc(n)}`)))),
U.crd(".env keys",env.length?U.div("dg-p",env.map((k)=>U.bdg(`${k.key}: ${k.present?"set":"missing"}`,k.present?"primary":"secondary",k.present?"check":"alert-triangle"))):U.sub("None."),{subtitle:"Presence only.",tone:"low"}));
};
Promise.all([ctx.api(`${p}/inspector`),ctx.api("/api/v1/global").catch(()=>null)]).then(([i,g])=>{ins=i;gl=g;}).catch(x=>{err=x.message;}).finally(()=>{l=false;draw();});
draw();
}

function detail(ctx,slug,name,header,main){
let l=true,tab="readme",item=null,presets=[],err="";
const e=U.enc(slug),p=`/api/v1/projects/${e}`;
const draw=()=>{
header.replaceChildren(U.crumb([["Projects","#/projects"],[slug,`#/projects/${e}`],[name]],`#/projects/${e}`),U.btn("Override in this project",()=>ctx.navigate(`#/projects/${e}/config`),"edit"));
if(l){main.replaceChildren(Skeleton({lines:5}));return;}
if(err){main.replaceChildren(U.Err(err));return;}
if(!item){main.replaceChildren(EmptyState({icon:"info",title:"Not found"}));return;}
const k=item.provides?.[0]||"layers";
const panels={
readme:()=>U.crd("README",item.readme?MarkdownView({source:item.readme,onNavigate:ctx.navigate}):EmptyState({icon:"file-text",title:"No README"})),
rules:()=>U.crd("Rules",U.sub(item.has_agents_md?`dg-${name}.md active.`:"No rules.")),
skill:()=>U.crd("Skill",U.sub(item.has_skill_md?"SKILL.md active.":"No skill.")),
settings:()=>U.crd("Settings",U.stk(U.row(U.btn("Override in this project",()=>ctx.navigate(`#/projects/${e}/config`),"edit","tonal"),U.btn("Edit preset",()=>ctx.navigate("#/store"),"external-link","ghost")),presets.length?U.div("dg-hb",Icon("info",{size:16}),"Push to GitHub after editing personal presets."):null,JsonView({data:{presets,apps:{[name]:item.config||{enabled:true}}},projectSlug:slug,onNavigate:ctx.navigate}))),
};
main.replaceChildren(U.row(U.el("span",{className:"dg-ii"},Icon(U.ti(k),{size:20})),U.h1(name),U.bdg(k,"primary")),U.tabs("Detail",tab,[["readme","README"],["rules","Rules"],["skill","Skill"],["settings","Settings"]],(id)=>{tab=id;draw();}),panels[tab]());
};
Promise.all([ctx.api(`${p}/inspector`),ctx.api(`${p}/config`).catch(()=>null),ctx.api("/api/v1/global").catch(()=>null)]).then(([ins,cfg,gl])=>{const f=(a)=>a.name===name;item=(ins.apps||[]).find(f)||(gl?.apps||[]).find(f)||((gl?.skills||[]).includes(name)?{name,provides:["skill"],has_skill_md:true}:(gl?.guards||[]).some((g)=>g.app===name)?{name,provides:["guard"]}:null);presets=cfg?.provenance?.presets||[];}).catch(x=>{err=x.message;}).finally(()=>{l=false;draw();});
draw();
}
