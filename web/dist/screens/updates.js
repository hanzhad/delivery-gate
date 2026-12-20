import { Button, EmptyState, Skeleton } from "../kit.js";
import { U } from "../app.js";

export function renderUpdates({ctx,header,main}){
  let l=true,s=false,d=null,err="";
  const draw=()=>{
    const up=d?.upgrade||{};
    header.replaceChildren(U.h1("Updates"),Button({label:up.update_available?`Upgrade ${up.latest_version}`:"Upgrade",variant:"primary",icon:"refresh",onClick:()=>ctx.ownerPost("Upgrade","Install release.","/api/v1/updates/upgrade",{},"Upgraded.",load)}));
    if(l||s){main.replaceChildren(Skeleton({lines:5}));return;}
    if(err){main.replaceChildren(U.Err(err));return;}
    const apps=d?.apps||[],pre=d?.presets||[],loc=d?.local_apps||[];
    main.replaceChildren(
      d?.upgrade_error?U.Err(d.upgrade_error):null,
      U.crd("Engine",U.row(U.bdg(up.update_available?"Update available":"Up to date",up.update_available?"secondary":"primary"),up.platform?U.bdg(up.platform):null),{subtitle:`${up.current_version||"dev"} -> ${up.latest_version||up.current_version||"?"}`}),
      U.crd("Installed apps",U.listState(l,s,apps,{icon:"layers",title:"No apps"},(a)=>U.itemRow(U.ti(a.kind),a.name,a.version||"0.0.0",[[a.source||"official",a.source==="local"?"secondary":"primary"]],()=>ctx.navigate(`#/store/${U.enc(a.source||"official")}/app/${U.enc(a.name)}`))),{actions:U.btn("Update apps",()=>ctx.ownerPost("Update apps","Refresh.","/api/v1/updates/apps",{},"Updated.",load),"refresh")}),
      U.crd("Installed presets",pre.length?U.div("dg-l",pre.map((p)=>U.itemRow(U.ti("preset"),p.ref,p.version||"0.0.0",[[p.source||"official","neutral"]],()=>ctx.navigate(`#/store/${U.enc(p.source||"official")}/preset/${U.enc(p.ref)}`)))) : EmptyState({icon:U.ti("preset"),title:"No presets"}),{actions:U.btn("Update presets",()=>ctx.ownerPost("Update presets","Refresh.","/api/v1/updates/presets",{},"Updated.",load),"refresh")}),
      U.crd("Local apps",loc.length?U.div("dg-l",loc.map((a)=>U.div("dg-rb",U.row(U.bdg("Source changed","secondary","alert-triangle"),U.el("strong",{},a.name)),U.btn("Re-register",()=>ctx.ownerPost(`Re-register ${a.name}`,"Refresh.","/api/v1/store/register",{name:a.name,path:a.source_path||"",force:true},"Done.",load),"refresh","tonal")))):U.sub("None."),{tone:"low"}));
  };
  const load=async()=>{l=true;err="";draw();try{d=await ctx.api("/api/v1/updates");}catch(e){err=e.message;}l=false;draw();};
  load();
}
