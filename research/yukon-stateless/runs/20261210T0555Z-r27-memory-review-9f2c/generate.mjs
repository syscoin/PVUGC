// Run: node generate.mjs /path/to/PairEJ5.lean /path/to/PairED.lean /new/output/dir
import fs from 'node:fs';
import path from 'node:path';
function generate(orig, s) {
  const files={};
  const body=s.slice(s.indexOf("def chX "),s.indexOf("theorem KU_len"));
  const match=body.match(/\(al \(fun a => al \(fun a' => (al \(fun b =>[\s\S]*?\(cols n q \(Nat.add a a'\)\))\) \(List.range \(Nat.succ a\)\)\) \(List.range A\)\) false/);
  if(!match)throw Error("chX shape changed");
  const cut=orig.indexOf("theorem tJ0_k :"), end=orig.indexOf("theorem tJ0_ok :");
  if(cut<0||end<cut||!orig.endsWith("end P512G\n"))throw Error("PairEJ5 source shape changed");
  const imp="ShrincsGolfCandidate.S2795.";
  const cell="r27Cell 1 28 173 B560 P64 Q40 XX0 tJ0";
  const row="r27Row 1 28 173 B560 P64 Q40 XX0 tJ0";
  const header=(imports)=>imports.map(i=>`import ${imp}${i}`).join("\n")+"\nset_option Elab.async false\nnamespace P512G\nset_option maxRecDepth 1000000\nset_option exponentiation.threshold 1000000\nset_option maxHeartbeats 4000000\n";
  const close="end P512G\n";
  files["PairEJ5Data.lean"]=orig.slice(0,cut)+`/- R27 WIP: exact chX decomposition, no change to checker or arithmetic. -/
def r27Cell (n q c B P Q : ℕ) (XX : List T4) (T : List (List (List ℕ))) (a a' : ℕ) : Bool :=
  ${match[1]}
def r27Row (n q c B P Q : ℕ) (XX : List T4) (T : List (List (List ℕ))) (a : ℕ) : Bool :=
  al (fun a' => r27Cell n q c B P Q XX T a a') (List.range (Nat.succ a))
theorem r27_chX_shape (A n q c B P Q : ℕ) (W : List ℕ) (XX : List T4) (T : List (List (List ℕ))) :
    chX A n q c B P Q W XX T =
    cond (ok0 (Nat.mul 2 A) c q B 0 W)
      (al (r27Row n q c B P Q XX T) (List.range A)) false := rfl
theorem r27_al_intro {α : Type} {f : α → Bool} {l : List α}
    (h : ∀ a ∈ l, f a = true) : al f l = true := by
  induction l with
  | nil => rfl
  | cons b l ih =>
    change cond (f b) (al f l) false = true
    rw [h b (by simp)]
    exact ih (fun a ha => h a (List.mem_cons_of_mem b ha))
theorem r27_guard : ok0 (Nat.mul 2 8) 173 28 B560 0 WtJ0 = true := by decide +kernel
`+close;
  let cells=0, slots=0;
  for(let a=0;a<8;a++){
    const names=[];
    for(let j=0;j<=a;j++){
      const name=`PairEJ5Cell${a}_${j}`; names.push(name); cells++; slots+=a+j+1;
      files[name+".lean"]=header(["PairEJ5Data"])+`theorem r27_cell_${a}_${j} : ${cell} ${a} ${j} = true := by decide +kernel\n`+close;
    }
    files[`PairEJ5Row${a}.lean`]=header(names)+`theorem r27_row_${a} : ${row} ${a} = true := by\n  unfold r27Row\n  apply r27_al_intro\n  intro j hj\n  simp only [List.mem_range] at hj\n  interval_cases j\n  exacts [${Array.from({length:a+1},(_,j)=>`r27_cell_${a}_${j}`).join(", ")}]\n`+close;
  }
  files["PairEJ5.lean"]=header(Array.from({length:8},(_,a)=>`PairEJ5Row${a}`))+`theorem tJ0_k : chX 8 1 28 173 B560 P64 Q40 WtJ0 XX0 tJ0 = true := by
  rw [r27_chX_shape, r27_guard]
  change al (${row}) (List.range 8) = true
  apply r27_al_intro
  intro a ha
  simp only [List.mem_range] at ha
  interval_cases a
  exacts [${Array.from({length:8},(_,a)=>`r27_row_${a}`).join(", ")}]
`+orig.slice(end);
  if(cells!==36||slots!==288||!files["PairEJ5.lean"].endsWith(orig.slice(end))||!files["PairEJ5Data.lean"].startsWith(orig.slice(0,cut)))throw Error("reconstruction invariant");
  return {files,cells,slots};
}
const [orig,ed,dest]=process.argv.slice(2); if(!orig||!ed||!dest)throw Error('three args required'); fs.mkdirSync(dest,{recursive:true}); const r=generate(fs.readFileSync(orig,'utf8'),fs.readFileSync(ed,'utf8'));for(const [p,v] of Object.entries(r.files))fs.writeFileSync(path.join(dest,p),v,{flag:'wx'});console.log(JSON.stringify({cells:r.cells,slots:r.slots,files:Object.keys(r.files).length}));
