import { Icon } from "../icons.js";
import { Button, EmptyState, MarkdownView, Skeleton } from "../kit.js";
import { U } from "../app.js";

export function renderUpdates({ctx,header,main}){
  let l=true,s=false,tab="apps",sel=null,md="",mdLoading=false,reqId=0,d=null,err="";
  const loadReadme=(it)=>{
    const id=++reqId;
    md="";mdLoading=false;
    if(!it){draw();return;}
    mdLoading=true;draw();
    const isPre=tab==="presets",name=isPre?it.ref:it.name,src=it.source||"official";
    const rel=isPre?`presets/${String(name).split("/").pop()}/README.md`:`apps/${name}/README.md`;
    ctx.api(`/api/v1/store/readme?source=${U.enc(src)}&path=${U.enc(rel)}`).then((r)=>{if(id!==reqId)return;md=r.content||"";}).catch(()=>{if(id!==reqId)return;md="";}).finally(()=>{if(id!==reqId)return;mdLoading=false;draw();});
  };
  const pick=(it)=>{sel=it;loadReadme(it);};
  const draw=()=>{
    const up=d?.upgrade||{};
    U.set(header,U.h1("Updates"),Button({label:up.update_available?`Upgrade ${up.latest_version}`:"Upgrade",variant:"primary",icon:"refresh",onClick:()=>ctx.ownerPost("Upgrade","Install release.","/api/v1/updates/upgrade",{},"Upgraded.",load)}));
    if(l||s){U.set(main,Skeleton({lines:5}));return;}
    if(err){U.set(main,U.Err(err));return;}
    const cmp=(a,b)=>String(a||"").localeCompare(String(b||""));
    const apps=[...(d?.apps||[])].sort((a,b)=>cmp(a.name,b.name));
    const pre=[...(d?.presets||[])].sort((a,b)=>cmp(a.ref,b.ref));
    const loc=[...(d?.local_apps||[])].sort((a,b)=>cmp(a.name,b.name));
    const items=tab==="apps"?apps:tab==="presets"?pre:loc;
    const itemName=(x)=>tab==="presets"?(x.ref||"Unknown preset"):(x.name||"Unknown app");
    const itemKind=(x)=>tab==="presets"?"preset":(x.kind||"layers");
    const tabAct=tab==="apps"
      ?U.btn("Update apps",()=>ctx.ownerPost("Update apps","Refresh.","/api/v1/updates/apps",{},"Updated.",load),"refresh")
      :tab==="presets"
      ?U.btn("Update presets",()=>ctx.ownerPost("Update presets","Refresh.","/api/v1/updates/presets",{},"Updated.",load),"refresh")
      :null;
    const tabTitle=tab==="apps"?"Installed apps":tab==="presets"?"Installed presets":"Local apps";
    let body=null;
    if(sel){
      const sName=itemName(sel),sKind=itemKind(sel),sSrc=sel.source||"official",isPre=tab==="presets";
      const leftCol=U.div("dg-side-col",U.crd(tabTitle,U.div("dg-side-list",U.listState(false,false,items,{icon:U.ti(tab==="presets"?"preset":"layers"),title:tab==="presets"?"No presets":tab==="local"?"No local apps":"No apps"},(it)=>{const nm=itemName(it),src=it.source||"official";return U.itemRow(U.ti(itemKind(it)),nm,it.version||"0.0.0",[[src,src==="local"?"secondary":"primary"]],()=>pick(it),nm,nm===sName);})),{subtitle:`${items.length} ${tab==="local"?"local":"installed"}`,actions:tabAct}));
      const acts=U.row(
        tab==="local"
          ?U.btn("Re-register",()=>ctx.ownerPost(`Re-register ${sName}`,"Refresh.","/api/v1/store/register",{name:sName,path:sel.source_path||"",force:true},"Done.",load),"refresh","tonal")
          :isPre
          ?U.btn("Update preset",()=>ctx.ownerPost(`Update ${sName}`,"Refresh.","/api/v1/updates/presets",{ref:sName,source:sSrc},"Updated.",load),"refresh","tonal")
          :U.btn("Update app",()=>ctx.ownerPost(`Update ${sName}`,"Refresh.","/api/v1/updates/apps",{name:sName},"Updated.",load),"refresh","tonal"),
        U.btn("Open in Store",()=>ctx.navigate(`#/store/${U.enc(sSrc)}/${isPre?"preset":"app"}/${U.enc(sName)}`),"external-link","ghost"),
        U.btn("Close",()=>{reqId++;sel=null;md="";mdLoading=false;draw();},"close","ghost"));
      const rightDetail=U.div("dg-split-main",
        U.div("dg-rb",U.row(U.el("span",{className:"dg-ii"},Icon(U.ti(sKind),{size:20})),U.h1(sName),U.bdg(sel.version||"0.0.0","neutral"),U.bdg(sSrc,sSrc==="local"?"secondary":"primary")),acts),
        tab==="local"?U.div("dg-hb",Icon("alert-triangle",{size:16}),"Source changed? Re-register to refresh local snapshot."):null,
        U.crd("README",mdLoading?Skeleton({lines:4}):md?MarkdownView({source:md,onNavigate:ctx.navigate}):EmptyState({icon:"file-text",title:"No README"})));
      body=U.div("dg-split",leftCol,rightDetail);
    }else if(tab==="local"){
      body=U.crd("Local apps",loc.length?U.div("dg-scroll-list",U.div("dg-l",loc.map((a)=>U.div("dg-rb",U.row(U.bdg("Source changed","secondary","alert-triangle"),U.el("strong",{},a.name)),U.row(U.btn("Inspect",()=>pick(a),"eye","ghost"),U.btn("Re-register",()=>ctx.ownerPost(`Re-register ${a.name}`,"Refresh.","/api/v1/store/register",{name:a.name,path:a.source_path||"",force:true},"Done.",load),"refresh","tonal")))))):EmptyState({icon:"layers",title:"No local apps"}),{subtitle:`${loc.length} local`});
    }else{
      body=U.crd(tabTitle,U.div("dg-scroll-list",U.listState(l,s,items,{icon:U.ti(tab==="presets"?"preset":"layers"),title:tab==="presets"?"No presets":"No apps"},(it)=>U.itemRow(U.ti(itemKind(it)),itemName(it),it.version||"0.0.0",[[it.source||"official",it.source==="local"?"secondary":"primary"]],()=>pick(it)))),{subtitle:`${items.length} installed`,actions:tabAct});
    }
    U.set(main,
      d?.upgrade_error?U.Err(d.upgrade_error):null,
      U.crd("Engine",U.row(U.bdg(up.update_available?"Update available":"Up to date",up.update_available?"secondary":"primary"),up.platform?U.bdg(up.platform):null),{subtitle:`${up.current_version||"dev"} -> ${up.latest_version||up.current_version||"?"}`,tone:"low"}),
      U.tabs("Updates sections",tab,[["apps",`Installed apps (${apps.length})`],["presets",`Installed presets (${pre.length})`],["local",`Local apps (${loc.length})`]],(id)=>{reqId++;tab=id;sel=null;md="";mdLoading=false;draw();}),
      body);
  };
  const load=async()=>{reqId++;l=true;err="";sel=null;md="";mdLoading=false;draw();try{d=await ctx.api("/api/v1/updates");}catch(e){err=e.message;}l=false;draw();};
  load();
}
