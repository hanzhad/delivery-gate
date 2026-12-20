import{Icon}from"../icons.js";
import{Button,EmptyState,MarkdownView,Skeleton}from"../kit.js";
import{U}from"../app.js";

let catCache=null;

export function renderStore({ctx,route,header,main}){
const [,s,k,n]=route.parts;
return s&&k&&n?detail(ctx,s,k,n,header,main):catalog(ctx,header,main);
}

function openReg(ctx,done){
let path="",name="";
ctx.openModal({title:"Register local",subtitle:"Snapshot folder.",body:U.stk(U.fld("dg-rp","Path",U.el("input",{id:"dg-rp",className:"dg-i",type:"text",onInput:(e)=>{path=e.target.value;}})),U.fld("dg-rn","Name",U.el("input",{id:"dg-rn",className:"dg-i",type:"text",onInput:(e)=>{name=e.target.value;}}))),footer:[U.btn("Cancel",()=>ctx.closeModal(),null,"ghost"),U.btn("Register local",()=>ctx.ownerPost("Register local","Confirm.","/api/v1/store/register",{path,name},"Registered.",()=>{catCache=null;done();}),"plus","tonal")]});
}

function isInstalled(cat,kind,name){
const list=kind==="preset"?(cat?.installed_presets||[]):(cat?.installed_apps||[]);
return list.includes(name);
}

function allCatalogItems(cat){
return[
...(cat?.apps||[]).map((a)=>[a.name,a.source,"app",a.kind||a.meta?.provides?.[0]||"layers",a.meta?.description||a.version||""]),
...(cat?.presets||[]).map((p)=>[p.ref,p.source,"preset","preset",p.meta?.description||p.version||""]),
].sort((a,b)=>String(a[1]).localeCompare(String(b[1]))||String(a[0]).localeCompare(String(b[0])));
}

function catalog(ctx,header,main){
let l=!catCache,s=false,tab="official",q="",tf="all",cat=catCache,err="";
const th=U.div(""),results=U.div("dg-scroll-list dg-scroll-list--full");
const drawRes=()=>{
const all=allCatalogItems(cat);
const inTab=(x)=>(tab==="official"?x==="official":tab==="local"?x==="local":x!=="official"&&x!=="local");
const items=all.filter(([n,x,,k])=>inTab(x)&&(tf==="all"||k===tf)&&(!q||n.toLowerCase().includes(q.toLowerCase())));
U.set(th,U.tabs("Sources",tab,[["official","Official"],["private","My Repos (Private)"],["local","Local"]],(id)=>{tab=id;drawRes();}));
results.replaceChildren(...U.nodes(err?U.Err(err):false,...(cat?.errors||[]).filter((e)=>inTab(e.source)).map((e)=>U.Err(`${e.source}: ${e.error}`)),U.listState(l,s,items,{icon:"search",title:"No matches"},([n,x,t,k,d])=>{
const badges=[[k,"neutral"],[x,x==="official"?"primary":"secondary"]];
if(isInstalled(cat,t,n))badges.unshift(["Installed","primary"]);
return U.itemRow(U.ti(k),n,d||k,badges,()=>ctx.navigate(`#/store/${U.enc(x)}/${U.enc(t)}/${U.enc(n)}`));
})));
};
const load=async(force=false)=>{if(!force&&catCache){cat=catCache;l=false;drawRes();return;}l=true;err="";drawRes();try{cat=await ctx.api("/api/v1/store/catalog");catCache=cat;}catch(e){err=e.message;}l=false;drawRes();};
U.set(header,U.h1("Store"),Button({label:"Register local",variant:"primary",icon:"plus",onClick:()=>openReg(ctx,()=>load(true))}));
main.replaceChildren(U.div("dg-tb",th,U.row(
U.fld("dg-sq","Search",U.el("input",{id:"dg-sq",className:"dg-i",type:"search",value:q,onInput:(e)=>{q=e.target.value;U.resetScroll();drawRes();}})),
U.fld("dg-st","Type",U.el("select",{id:"dg-st",className:"dg-i",value:tf,onChange:(e)=>{tf=e.target.value;U.resetScroll();drawRes();}},["all","skill","guard","preset","reviewer","forge","tracker","workspace","hooks","harness"].map((v)=>U.el("option",{value:v},v==="all"?"All":v)))))),results);
load();
}

function detail(ctx,src,kind,name,header,main){
let curSrc=src,curKind=kind,curName=name,md="",mdLoading=false,err="",reqId=0,cat=catCache;
const rowEls=new Map(),rightDetail=U.div("dg-split-main");
const keyOf=(x,t,n)=>`${x}\0${t}\0${n}`;
const refreshCat=async()=>{
catCache=null;
try{cat=await ctx.api("/api/v1/store/catalog");catCache=cat;}catch{}
drawHeader();drawRight();mountSplit();
};
const drawHeader=()=>{
const inst=isInstalled(cat,curKind,curName);
const actions=inst?[
curKind!=="preset"?U.btn("Uninstall",()=>U.uninstallAppModal(ctx,curName,refreshCat,"/api/v1/store/remove"),"trash","ghost"):null,
Button({label:"Add to project",variant:"primary",icon:"plus",onClick:()=>U.addToProjectModal(ctx,{name:curName,kind:curKind})}),
]:[
curKind!=="preset"?Button({label:"Install",variant:"primary",icon:"plus",onClick:()=>ctx.ownerPost(`Install ${curName}`,`From ${curSrc}.`,"/api/v1/store/install",{name:curName,source:curSrc},"Installed.",refreshCat)}):null,
];
U.set(header,U.crumb([["Store","#/store"],[curSrc],[curName]],"#/store"),U.row(...actions));
};
const drawRight=()=>{
const inst=isInstalled(cat,curKind,curName);
U.set(rightDetail,
U.row(U.el("span",{className:"dg-ii"},Icon(U.ti(curKind),{size:20})),U.h1(curName),inst?U.bdg("Installed","primary"):null,U.bdg(curKind,"neutral"),U.bdg(curSrc,"primary")),
err?U.Err(err):null,
U.crd("README",mdLoading?Skeleton({lines:4}):md?MarkdownView({source:md,onNavigate:ctx.navigate}):EmptyState({icon:"file-text",title:"No README"})));
};
const fetchReadme=()=>{
const id=++reqId;
md="";err="";mdLoading=true;drawRight();
const rel=curKind==="preset"?`presets/${curName.split("/").pop()}/README.md`:`apps/${curName}/README.md`;
ctx.api(`/api/v1/store/readme?source=${U.enc(curSrc)}&path=${U.enc(rel)}`)
.then((r)=>{if(id!==reqId)return;md=r.content||"";})
.catch((e)=>{if(id!==reqId)return;err=e.message;})
.finally(()=>{if(id!==reqId)return;mdLoading=false;drawRight();});
};
const selectItem=(n,x,t)=>{
if(n===curName&&x===curSrc&&t===curKind)return;
const prev=rowEls.get(keyOf(curSrc,curKind,curName));if(prev)prev.removeAttribute("aria-current");
const next=rowEls.get(keyOf(x,t,n));if(next)next.setAttribute("aria-current","true");
curName=n;curSrc=x;curKind=t;
history.replaceState(null,"",`#/store/${U.enc(x)}/${U.enc(t)}/${U.enc(n)}`);
drawHeader();rightDetail.scrollTop=0;fetchReadme();
};
const mountSplit=()=>{
const sameSrc=(x)=>(src==="official"?x==="official":src==="local"?x==="local":x!=="official"&&x!=="local");
const sideItems=allCatalogItems(cat).filter(([,x])=>sameSrc(x));
rowEls.clear();
const leftCol=U.div("dg-side-col",U.crd(src,U.div("dg-side-list",U.listState(false,false,sideItems,{icon:"search",title:"No matches"},([n,x,t,k,d])=>{
const badges=isInstalled(cat,t,n)?[["Installed","primary"],[k,"neutral"]]:[[k,"neutral"]];
const row=U.itemRow(U.ti(k),n,d||k,badges,()=>selectItem(n,x,t),n,n===curName&&x===curSrc&&t===curKind);
rowEls.set(keyOf(x,t,n),row);
return row;
})),{subtitle:`${sideItems.length} items`}));
U.set(main,U.div("dg-split",leftCol,rightDetail));
};
drawHeader();
fetchReadme();
if(cat){mountSplit();return;}
U.set(main,Skeleton({lines:5}));
ctx.api("/api/v1/store/catalog").then((c)=>{cat=c;catCache=c;}).catch(()=>null).finally(()=>{drawHeader();drawRight();mountSplit();});
}
