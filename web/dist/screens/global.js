import { Button, DisclosureCard, EmptyState, Skeleton } from "../kit.js";
import { JsonView } from "../rich.js";
import { U } from "../app.js";

export function renderGlobal({ctx,route,header,main}){
  if(route.parts[1]==="config")return U.configPage(ctx,header,main,{crumbs:[["Global","#/global"],["Config"]],back:"#/global",title:"Global config",getUrl:"/api/v1/global",rawKey:"config",saveUrl:"/api/v1/global/config",renderResolved:(obj)=>JsonView({data:obj,onNavigate:ctx.navigate})});
  let loading=true,settling=false,data=null,err="";
  const draw=()=>{
    U.set(header,U.h1("Global"),U.row(
      U.btn("Sync rules",async()=>{try{await ctx.api("/api/v1/global/rules-sync",{method:"POST"});ctx.toast("Synced.");load();}catch(e){ctx.toast(e.message);}},"refresh"),
      Button({label:"Edit config",variant:"primary",icon:"edit",onClick:()=>ctx.navigate("#/global/config")})));
    if(loading||settling){U.set(main,Skeleton({lines:5}));return;}
    if(err){U.set(main,U.Err(err));return;}
    const skills=data?.skills||[],guards=data?.guards||[],harnesses=data?.rules_sync?.harnesses||[],doctor=data?.doctor?.checks||[];
    U.set(main,
      data?.config_error?U.Err(data.config_error):null,
      U.crd("Global Skills",U.listState(loading,settling,skills,{icon:U.ti("skill"),title:"No skills"},(n)=>DisclosureCard({icon:U.ti("skill"),label:n,value:"Global"}))),
      U.crd("Global Guards",U.listState(loading,settling,guards,{icon:U.ti("guard"),title:"No guards"},(g)=>{const r=Array.isArray(g.ask_rules)?g.ask_rules:[],on=g.enabled!==false,st=on?"Enabled":"Disabled";return DisclosureCard({icon:U.ti("guard"),label:g.app,value:`${st} · Layer ${g.layer||"A+B"}`,details:U.row(U.bdg(st,on?"primary":"neutral"),U.bdg(`${r.length} ask`,"secondary"),U.bdg(`${r.filter((x)=>x?.exec_only).length} exec_only`,"primary"))});})),
      U.crd("Global Rules",harnesses.length?U.div("dg-p",harnesses.map((h)=>U.bdg(h.app,h.global_rules_sync?"primary":"neutral",U.ti("harness")))):EmptyState({icon:U.ti("harness"),title:"No harnesses"}),{tone:"low"}),
      U.crd("System Health",doctor.length?U.stk(doctor.map((c)=>DisclosureCard({icon:c.ok?"check-circle":"alert-triangle",label:c.name||c.check||"Check",value:c.ok?"OK":"Attention",details:c.detail?U.sub(c.detail):null}))):U.sub("All checks passed.")),
      data?.config?U.crd("Resolved Config",JsonView({data:data.config,onNavigate:ctx.navigate}),{tone:"low"}):null);
  };
  const load=async()=>{loading=true;err="";draw();try{data=await ctx.api("/api/v1/global");}catch(e){err=e.message;}loading=false;draw();};
  load();
}
