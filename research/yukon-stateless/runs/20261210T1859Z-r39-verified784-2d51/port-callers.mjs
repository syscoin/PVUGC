function replace(s,a,b){if(s.split(a).length!==2)throw Error("nonunique "+a.slice(0,120));return s.replace(a,b)}
function portCaller(path,A,B,C){
 if(path.endsWith("/SignBoot.lean")||path.endsWith("/VfBoot.lean")){
 const old=B.split("\n"),nw=C.split("\n");if(old.length!==nw.length)throw Error("nonlocal line insertion: "+path);
 for(let i=0;i<old.length;i++)if(old[i]!==nw[i])A=replace(A,old[i],nw[i]);return A;
 }
 if(path.endsWith("/VerifyTop.lean"))return replace(A,"+ 16569","+ 16573");
 if(path.endsWith("/VerifyTopStart.lean"))return replace(replace(A,"259297 256296 Done := by","259301 256300 Done := by"),"hst0 16569 (by decide)","hst0 16573 (by decide)");
 if(path.endsWith("/Solution.lean"))return replace(A,"= 22593 := by decide +kernel","= 22591 := by decide +kernel");
 if(path.endsWith("/claim.json"))return replace(A,'"A": 22593','"A": 22591');
 throw Error("unhandled "+path);
}
export {portCaller};
