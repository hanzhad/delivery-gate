import{Icon}from"../icons.js";
import{Button,EmptyState,MarkdownView,Skeleton}from"../kit.js";
import{U}from"../app.js";

export function renderStore({ctx,route,header,main}){
const [,s,k,n]=route.parts;
return s&&k&&n?detail(ctx,s,k,n,header,main):catalog(ctx,header,main);
}

function openReg(ctx,done){
let path="",name="";
ctx.openModal({title:"Register local",subtitle:"Snapshot folder.",body:U.stk(U.fld("dg-rp","Path",U.el("input",{id:"dg-rp",className:"dg-i",type:"text",onInput:(e)=>{path=e.target.value;}})),U.fld("dg-rn","Name",U.el("input",{id:"dg-rn",className:"dg-i",type:"text",onInput:(e)=>{name=e.target.value;}}))),footer:[U.btn("Cancel",()=>ctx.closeModal(),null,"ghost"),U.btn("Register local",()=>ctx.ownerPost("Register local","Confirm.","/api/v1/store/register",{path,name},"Registered.",done),"plus","tonal")]});
}

function allCatalogItems(cat){
return[
...(cat?.apps||[]).map((a)=>[a.name,a.source,"app",a.kind||a.meta?.provides?.[0]||"layers",a.meta?.description||a.version||""]),
...(cat?.presets||[]).map((p)=>[p.ref,p.source,"preset","preset",p.meta?.description||p.version||""]),
];
}

function catalog(ctx,header,main){
let l=true,s=false,tab="official",q="",tf="all",cat=null,err="";
const th=U.div(""),results=U.div("dg-scroll-list dg-scroll-list--full");
const drawRes=()=>{
const all=allCatalogItems(cat);
const inTab=(x)=>(tab==="official"?x==="official":tab==="local"?x==="local":x!=="official"&&x!=="local");
const items=all.filter(([n,x,,k])=>inTab(x)&&(tf==="all"||k===tf)&&(!q||n.toLowerCase().includes(q.toLowerCase())));
U.set(th,U.tabs("Sources",tab,[["official","Official"],["private","My Repos (Private)"],["local","Local"]],(id)=>{tab=id;drawRes();}));
results.replaceChildren(...U.nodes(err?U.Err(err):false,...(cat?.errors||[]).filter((e)=>inTab(e.source)).map((e)=>U.Err(`${e.source}: ${e.error}`)),U.listState(l,s,items,{icon:"search",title:"No matches"},([n,x,t,k,d])=>U.itemRow(U.ti(k),n,d||k,[[k,"neutral"],[x,x==="official"?"primary":"secondary"]],()=>ctx.navigate(`#/store/${U.enc(x)}/${U.enc(t)}/${U.enc(n)}`)) )));
};
const load=async()=>{l=true;err="";drawRes();try{cat=await ctx.api("/api/v1/store/catalog");}catch(e){err=e.message;}l=false;drawRes();};
U.set(header,U.h1("Store"),Button({label:"Register local",variant:"primary",icon:"plus",onClick:()=>openReg(ctx,load)}));
main.replaceChildren(U.div("dg-tb",th,U.row(
U.fld("dg-sq","Search",U.el("input",{id:"dg-sq",className:"dg-i",type:"search",value:q,onInput:(e)=>{q=e.target.value;U.resetScroll();drawRes();}})),
U.fld("dg-st","Type",U.el("select",{id:"dg-st",className:"dg-i",value:tf,onChange:(e)=>{tf=e.target.value;U.resetScroll();drawRes();}},["all","skill","guard","preset","reviewer","forge","tracker","workspace","hooks","harness"].map((v)=>U.el("option",{value:v},v==="all"?"All":v)))))),results);
load();
}

function detail(ctx,src,kind,name,header,main){
let l=true,md="",cat=null,err="";
const draw=()=>{
U.set(header,U.crumb([["Store","#/store"],[src],[name]],"#/store"),U.row(
U.btn("Remove",()=>ctx.ownerPost(`Remove ${name}`,"Delete.","/api/v1/store/remove",{name},"Removed.",()=>ctx.navigate("#/store")),"trash","ghost"),
Button({label:"Install",variant:"primary",icon:"plus",onClick:()=>ctx.ownerPost(`Install ${name}`,`From ${src}.`,"/api/v1/store/install",{name,source:src},"Installed.")})));
if(l){U.set(main,Skeleton({lines:5}));return;}
const sameSrc=(x)=>(src==="official"?x==="official":src==="local"?x==="local":x!=="official"&&x!=="local");
const sideItems=allCatalogItems(cat).filter(([,x])=>sameSrc(x));
const leftCol=U.div("dg-side-col",U.el("aside",{className:"dg-side-list","aria-label":"Store catalog"},
U.div("dg-side-head",`${src} (${sideItems.length})`),
sideItems.map(([n,x,t,k])=>U.el("button",{type:"button",className:"dg-side-item","aria-current":n===name&&x===src?"true":null,title:`${n} (${k})`,onClick:()=>ctx.navigate(`#/store/${U.enc(x)}/${U.enc(t)}/${U.enc(n)}`)},
Icon(U.ti(k),{size:16}),
U.el("span",{className:"dg-side-name",title:n},n)))));
const rightDetail=U.div("dg-split-main",
U.row(U.el("span",{className:"dg-ii"},Icon(U.ti(kind),{size:20})),U.h1(name),U.bdg(kind,"neutral"),U.bdg(src,"primary")),
err?U.Err(err):null,
U.crd("README",md?MarkdownView({source:md,onNavigate:ctx.navigate}):EmptyState({icon:"file-text",title:"No README"})));
U.set(main,U.div("dg-split",leftCol,rightDetail));
};
const rel=kind==="preset"?`presets/${name.split("/").pop()}/README.md`:`apps/${name}/README.md`;
Promise.all([
ctx.api(`/api/v1/store/readme?source=${U.enc(src)}&path=${U.enc(rel)}`).then((r)=>{md=r.content||"";}).catch((e)=>{err=e.message;}),
ctx.api("/api/v1/store/catalog").then((c)=>{cat=c;}).catch(()=>null),
]).finally(()=>{l=false;draw();});
draw();
}
