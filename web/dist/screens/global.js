import { Icon } from "../icons.js";
import { Button, DisclosureCard, EmptyState, MarkdownView, Skeleton } from "../kit.js";
import { JsonView } from "../rich.js";
import { U } from "../app.js";

let glCache=null;

export function renderGlobal({ctx,route,header,main}){
  if(route.parts[1]==="config")return U.configPage(ctx,header,main,{crumbs:[["Global","#/global"],["Config"]],back:"#/global",title:"Global config",getUrl:"/api/v1/global",rawKey:"config",saveUrl:"/api/v1/global/config",renderResolved:(obj)=>JsonView({data:obj,onNavigate:ctx.navigate}),onSaved:()=>{glCache=null;}});
  if(route.parts[1]==="item"&&route.parts[2])return detail(ctx,route.parts[2],header,main);
  return overview(ctx,header,main);
}

function healthBtn(ctx,data){
  const checks=data?.doctor?.checks||[],bad=checks.filter((c)=>!c.ok).length;
  const open=()=>ctx.openModal({
    title:"System Health",
    subtitle:checks.length?`${checks.length-bad}/${checks.length} checks passed`:"Doctor status",
    body:checks.length?U.stk(checks.map((c)=>DisclosureCard({icon:c.ok?"check-circle":"alert-triangle",label:c.name||c.check||"Check",value:c.ok?"OK":"Attention",details:c.detail?U.sub(c.detail):null}))):U.sub("All checks passed."),
    footer:[U.btn("Close",()=>ctx.closeModal(),null,"ghost")],
  });
  return U.btn(bad?`System Health (${bad})`:"System Health",open,bad?"alert-triangle":"check-circle","ghost");
}

function collectGlobal(data){
  const byName=new Map((data?.apps||[]).map((a)=>[a.name,a]));
  const cmp=(a,b)=>String(a.name).localeCompare(String(b.name));
  const skills=(data?.skills||[]).map((n)=>({
    name:n,kind:"skill",desc:byName.get(n)?.description||"Global skill",badges:[["Global","neutral"]],
  })).sort(cmp);
  const guards=(data?.guards||[]).map((g)=>{
    const r=Array.isArray(g.ask_rules)?g.ask_rules:[],on=g.enabled!==false,st=on?"Enabled":"Disabled";
    const ex=r.filter((x)=>x?.exec_only).length;
    return{
      name:g.app,kind:"guard",
      desc:byName.get(g.app)?.description||`${r.length} ask · ${ex} exec_only`,
      badges:[[st,on?"primary":"neutral"],[`Layer ${g.layer||"A+B"}`,"secondary"]],
    };
  }).sort(cmp);
  const harnesses=(data?.rules_sync?.harnesses||[]).map((h)=>({
    name:h.app,kind:"harness",
    desc:byName.get(h.app)?.description||"Global rules harness",
    badges:[[h.global_rules_sync?"Synced":"Manual",h.global_rules_sync?"primary":"neutral"]],
  })).sort(cmp);
  const installed=(data?.installed_apps||[]).map((a)=>{
    const badges=[];
    if(a.used_in_global)badges.push(["Global","primary"]);
    const pc=Array.isArray(a.used_in_projects)?a.used_in_projects.length:0;
    if(pc>0)badges.push([pc===1?"1 project":`${pc} projects`,"secondary"]);
    if(!badges.length)badges.push(["Unused","neutral"]);
    return{
      name:a.name,kind:a.kind||"layers",
      desc:a.description||(a.version?`v${a.version}`:a.source||"Installed app"),
      badges,
    };
  }).sort(cmp);
  const seen=new Set(),all=[];
  for(const it of [...skills,...guards,...harnesses,...installed]){
    if(!seen.has(it.name)){seen.add(it.name);all.push(it);}
  }
  all.sort(cmp);
  return{skills,guards,harnesses,installed,all};
}

function overview(ctx,header,main){
  let loading=!glCache,settling=false,data=glCache,err="";
  const draw=()=>{
    U.set(header,U.h1("Global"),U.row(
      healthBtn(ctx,data),
      U.btn("Sync rules",async()=>{try{await ctx.api("/api/v1/global/rules-sync",{method:"POST"});ctx.toast("Synced.");load();}catch(e){ctx.toast(e.message);}},"refresh"),
      Button({label:"Edit config",variant:"primary",icon:"edit",onClick:()=>ctx.navigate("#/global/config")})));
    if(loading||settling){U.set(main,Skeleton({lines:5}));return;}
    if(err){U.set(main,U.Err(err));return;}
    const {skills,guards,harnesses,installed}=collectGlobal(data);
    U.set(main,
      data?.config_error?U.Err(data.config_error):null,
      U.crd("Global Skills",U.listState(loading,settling,skills,{icon:U.ti("skill"),title:"No skills"},(it)=>U.itemRow(U.ti("skill"),it.name,it.desc,it.badges,()=>ctx.navigate(`#/global/item/${U.enc(it.name)}`),it.name))),
      U.crd("Global Guards",U.listState(loading,settling,guards,{icon:U.ti("guard"),title:"No guards"},(it)=>U.itemRow(U.ti("guard"),it.name,it.desc,it.badges,()=>ctx.navigate(`#/global/item/${U.enc(it.name)}`),it.name))),
      U.crd("Global Rules",U.listState(loading,settling,harnesses,{icon:U.ti("harness"),title:"No harnesses"},(it)=>U.itemRow(U.ti("harness"),it.name,it.desc,it.badges,()=>ctx.navigate(`#/global/item/${U.enc(it.name)}`),it.name)),{tone:"low"}),
      U.crd("Installed on this PC",U.listState(loading,settling,installed,{icon:"layers",title:"No installed apps"},(it)=>U.itemRow(U.ti(it.kind),it.name,it.desc,it.badges,()=>ctx.navigate(`#/global/item/${U.enc(it.name)}`),it.name))),
      data?.config?U.crd("Resolved Config",JsonView({data:data.config,onNavigate:ctx.navigate}),{tone:"low"}):null);
  };
  const load=async()=>{loading=!data;err="";draw();try{data=await ctx.api("/api/v1/global");glCache=data;}catch(e){err=e.message;}loading=false;draw();};
  load();
}

function detail(ctx,name,header,main){
  let loading=!glCache,data=glCache,curName=name,tab="",err="";
  const rowEls=new Map(),rightDetail=U.div("dg-split-main");
  const pickTab=(it)=>{
    if(it?.readme)return"readme";
    if(it?.agents_md)return"rules";
    if(it?.skill_md)return"skill";
    return"settings";
  };
  const resolveItem=(nm)=>{
    const meta=(data?.apps||[]).find((a)=>a.name===nm);
    const guard=(data?.guards||[]).find((g)=>g.app===nm);
    const harness=(data?.rules_sync?.harnesses||[]).find((h)=>h.app===nm);
    const inst=(data?.installed_apps||[]).find((a)=>a.name===nm);
    if(meta)return{...meta,guard,harness};
    if(inst)return{name:nm,provides:[inst.kind||"layers"],version:inst.version,source:inst.source,description:inst.description,github_url:inst.github_url,guard,harness};
    if(guard)return{name:nm,provides:["guard"],guard};
    if(harness)return{name:nm,provides:["harness"],harness};
    if((data?.skills||[]).includes(nm))return{name:nm,provides:["skill"],has_skill_md:true};
    return null;
  };
  const drawHeader=()=>{
    const isInstalledApp=(data?.installed_apps||[]).some((a)=>a.name===curName);
    U.set(header,U.crumb([["Global","#/global"],[curName]],"#/global"),U.row(
      healthBtn(ctx,data),
      isInstalledApp?U.btn("Add to project",()=>U.addToProjectModal(ctx,{name:curName,kind:"app"}),"plus","tonal"):null,
      isInstalledApp?U.btn("Uninstall",()=>U.uninstallAppModal(ctx,curName,()=>{glCache=null;ctx.navigate("#/global");}),"trash","ghost"):null,
      U.btn("Sync rules",async()=>{try{await ctx.api("/api/v1/global/rules-sync",{method:"POST"});ctx.toast("Synced.");glCache=await ctx.api("/api/v1/global");data=glCache;drawHeader();drawRight();}catch(e){ctx.toast(e.message);}},"refresh","ghost"),
      U.btn("Edit config",()=>ctx.navigate("#/global/config"),"edit")));
  };
  const drawRight=()=>{
    const item=resolveItem(curName);
    if(!item){U.set(rightDetail,EmptyState({icon:"info",title:"Not found"}));return;}
    const k=item.provides?.[0]||"layers",cur=tab||pickTab(item),g=item.guard;
    const guardBadges=()=>{
      if(!g)return[];
      const r=Array.isArray(g.ask_rules)?g.ask_rules:[],on=g.enabled!==false,st=on?"Enabled":"Disabled";
      return[U.bdg(st,on?"primary":"neutral"),U.bdg(`Layer ${g.layer||"A+B"}`,"secondary"),U.bdg(`${r.length} ask`,"secondary"),U.bdg(`${r.filter((x)=>x?.exec_only).length} exec_only`,"primary")];
    };
    const panels={
      readme:()=>U.crd("README",item.readme?MarkdownView({source:item.readme,onNavigate:ctx.navigate}):EmptyState({icon:"file-text",title:"No README",description:item.description||"Check Rules or Settings for details."})),
      rules:()=>U.crd("Rules",item.agents_md?MarkdownView({source:item.agents_md,onNavigate:ctx.navigate}):EmptyState({icon:"file-text",title:"No rules"})),
      skill:()=>U.crd("Skill",item.skill_md?MarkdownView({source:item.skill_md,onNavigate:ctx.navigate}):EmptyState({icon:"file-text",title:"No skill"})),
      settings:()=>U.crd("Settings",U.stk(
        g?U.row(...guardBadges()):null,
        U.row(U.btn("Edit config",()=>ctx.navigate("#/global/config"),"edit","tonal")),
        JsonView({data:g?{app:curName,enabled:g.enabled!==false,layer:g.layer||"A+B",ask_rules:g.ask_rules||[],triggers:g.triggers||[]}:item.harness?{app:curName,global_rules_sync:Boolean(item.harness.global_rules_sync)}:{app:curName,config:data?.config?.apps?.[curName]||{enabled:true}},onNavigate:ctx.navigate}))),
      files:()=>U.crd("Files",U.appFilesView(ctx,curName)),
    };
    U.set(rightDetail,
      U.div("dg-rb",U.row(U.el("span",{className:"dg-ii"},Icon(U.ti(k),{size:20})),U.h1(curName),U.bdg(k,"primary"),item.version?U.bdg(`v${item.version}`,"neutral"):null,item.source?U.bdg(item.source,"secondary"):null),item.github_url?U.extLink("Open on GitHub",item.github_url):null),
      item.description?U.sub(item.description):null,
      U.tabs("Detail",cur,[["readme","README"],["rules","Rules"],["skill","Skill"],["settings","Settings"],["files","Files"]],(id)=>{tab=id;drawRight();}),
      panels[cur]());
  };
  const selectItem=(nm)=>{
    if(nm===curName)return;
    const prev=rowEls.get(curName);if(prev)prev.removeAttribute("aria-current");
    const next=rowEls.get(nm);if(next)next.setAttribute("aria-current","true");
    curName=nm;tab=pickTab(resolveItem(nm));
    history.replaceState(null,"",`#/global/item/${U.enc(nm)}`);
    drawHeader();rightDetail.scrollTop=0;drawRight();
  };
  const mountSplit=()=>{
    const {all}=collectGlobal(data);
    rowEls.clear();
    const leftCol=U.div("dg-side-col",
      U.crd("Global",U.div("dg-side-list",U.listState(false,false,all,{icon:"shield",title:"No items"},(it)=>{
        const row=U.itemRow(U.ti(it.kind),it.name,it.desc,it.badges,()=>selectItem(it.name),it.name,it.name===curName);
        rowEls.set(it.name,row);
        return row;
      })),{subtitle:`${all.length} installed`}));
    tab=pickTab(resolveItem(curName));
    drawHeader();drawRight();
    U.set(main,U.div("dg-split",leftCol,rightDetail));
  };
  drawHeader();
  if(!loading&&data){mountSplit();return;}
  U.set(main,Skeleton({lines:5}));
  ctx.api("/api/v1/global").then((d)=>{data=d;glCache=d;loading=false;mountSplit();}).catch((e)=>{err=e.message;loading=false;U.set(main,U.Err(err));});
}
