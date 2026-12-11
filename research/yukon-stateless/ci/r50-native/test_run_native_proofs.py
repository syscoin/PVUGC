#!/usr/bin/env python3
"""Offline ownership, exact source-partition and archive transport regression checks."""
from pathlib import Path
from unittest.mock import patch
import hashlib,json,tempfile,unittest
import native_seed_validation as S
import public_delta_validation as V
import run_native_proofs as R

P=Path(__file__).resolve().parent
A='ShrincsGolfCandidate.Match.Machine.NativeA'
B='ShrincsGolfCandidate.Match.Machine.NativeB'
C='ShrincsGolfCandidate.Match.Common'
D='ShrincsGolfCandidate.Match.Unknown'

class EventOwnership(unittest.TestCase):
    def test_requested_build(self):R.check_native_build_events('[1/2] Built '+A+' (1s)',A,[A,B],[C])
    def test_seed_warning_replay(self):R.check_native_build_events('[1/2] Replayed '+C+'\n[2/2] Built '+A,A,[A,B],[C])
    def test_requested_replay(self):R.check_native_build_events('[2/2] Replayed '+A,A,[A,B],[C])
    def test_building_other_native(self):R.check_native_build_events('Building '+B+'\nBuilt '+A,A,[A,B],[C])
    def test_seed_build_rejected(self):
        with self.assertRaises(V.Rejected):R.check_native_build_events('Built '+C+'\nBuilt '+A,A,[A],[C])
    def test_seed_building_rejected(self):
        with self.assertRaises(V.Rejected):R.check_native_build_events('Building '+C+'\nBuilt '+A,A,[A],[C])
    def test_unapproved_replay_rejected(self):
        with self.assertRaises(V.Rejected):R.check_native_build_events('Replayed '+D+'\nBuilt '+A,A,[A],[C])
    def test_missing_target_rejected(self):
        with self.assertRaises(V.Rejected):R.check_native_build_events('Built '+B,A,[A,B],[C])
    def test_suffix_not_exact_target(self):
        with self.assertRaises(V.Rejected):R.check_native_build_events('Built '+A+'Extra',A,[A,A+'Extra'],[C])

class FrozenPartition(unittest.TestCase):
    def test_exact_initial_and_target_partition(self):
        c=V.read_json(P/'CLOSURE-NATIVE.json');initial=V.read_json(P/'INITIAL-SEED-MODULES.json')
        targets=c['phase1']+c['phase2'];guest=c['guest_seed_modules']
        public=V.read_json(P/'PUBLIC-SEED-MANIFEST.json');first=V.read_json(P/'PUBLIC-CHECKPOINT01-MANIFEST.json')
        self.assertEqual(len(c['source_modules']),978);self.assertEqual(len(set(targets)),107)
        self.assertEqual(initial,[r['module'] for r in public['modules']]+[r['module'] for r in first['modules']]+guest)
        self.assertEqual(len(set(initial)),312);self.assertFalse(set(targets)&set(initial))
    def test_six_unlockers_have_no_other_missing_candidate_dependency(self):
        c=V.read_json(P/'CLOSURE-NATIVE.json');M=c['source_modules'];known=set(V.read_json(P/'INITIAL-SEED-MODULES.json'));seen=set()
        def visit(n):
            if n in seen or n not in M:return
            seen.add(n)
            for d in M[n]['imports']:visit(d)
        for n in c['public_unlockers']:visit(n)
        self.assertEqual(seen-known,set(c['public_unlockers']))
    def test_native_target_topological_dependencies(self):
        c=V.read_json(P/'CLOSURE-NATIVE.json');M=c['source_modules'];known=set(V.read_json(P/'INITIAL-SEED-MODULES.json'))
        for phase in ['phase1','phase2']:
            if phase=='phase2':known.update(c['public_unlockers'])
            for n in c[phase]:
                self.assertLessEqual(set(M[n]['imports'])&set(M),known,n);known.add(n)

class FatalValidation(unittest.TestCase):
    def test_exit_zero_postcheck_failure_is_latched_without_receipt_relabel(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);run=R.NativeRun.__new__(R.NativeRun);run.E=p;run.state_path=p/'state.json';run.targets=[A,B];run.expected_external={}
            s={'completed':[A],'available_objects':{A:'1'*64,C:'2'*64},'seed_normal_lake_validated':True,'fatal_validation':None}
            run.persist(s);log=p/('build-'+B+'.log');log.write_text('Built '+B+'\n')
            receipt=p/('build-'+B+'.json');receipt.write_text(json.dumps({'exit_code':0,'stopped_by':None}));before=receipt.read_bytes()
            with patch.object(R.F,'module_record',side_effect=V.Rejected('intentional offline record mismatch')):
                with self.assertRaises(V.Rejected):run.accept_compiled_target(B,s,log)
            self.assertEqual(receipt.read_bytes(),before);current=run.state();self.assertEqual(current['completed'],[A]);self.assertNotIn(B,current['available_objects'])
            fatal=current['fatal_validation'];self.assertEqual(fatal,V.read_json(p/'fatal-validation.json'))
            self.assertEqual(fatal['compiler_exit_code'],0);self.assertEqual(fatal['successful_prefix'],[A]);self.assertFalse(fatal['failed_artifacts_exported'])
            with patch.object(R.F,'run_guarded') as worker:
                with self.assertRaisesRegex(V.Rejected,'Latched'):run.batch('phase1')
                with self.assertRaisesRegex(V.Rejected,'Latched'):run.finalize()
                worker.assert_not_called()

class ChunkJoin(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.p=Path(self.temp.name);self.name='seed.tar.zst';self.parts=[b'part one',b'part two'];self.data=b''.join(self.parts)
        rows=[];offset=0
        for i,data in enumerate(self.parts):
            name=f'piece-{i}.bin';(self.p/name).write_bytes(data)
            rows.append(dict(index=i,offset=offset,path=name,bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),git_blob=V.git_blob(data)));offset+=len(data)
        self.sha=hashlib.sha256(self.data).hexdigest();self.m=dict(archive_name=self.name,archive_bytes=len(self.data),archive_sha256=self.sha,chunks=rows);self.write()
    def tearDown(self):self.temp.cleanup()
    def write(self):(self.p/'SEED-CHUNKS.json').write_text(json.dumps(self.m))
    def join(self):
        with patch.object(S.shutil,'disk_usage',return_value=type('DU',(),{'free':2*1024**3})()):
            return S.join_chunks(self.p,self.name,len(self.data),self.sha)
    def test_exact_reconstruction(self):self.assertEqual(self.join().read_bytes(),self.data)
    def test_existing_exact_archive_reused(self):
        p=self.join();before=p.stat().st_ino;self.assertEqual(self.join().stat().st_ino,before)
    def test_changed_piece_rejected(self):
        (self.p/'piece-0.bin').write_bytes(b'changed!')
        with self.assertRaises(V.Rejected):self.join()
    def test_wrong_git_blob_rejected(self):
        self.m['chunks'][0]['git_blob']='0'*40;self.write()
        with self.assertRaises(V.Rejected):self.join()
    def test_out_of_order_rejected(self):
        self.m['chunks'].reverse();self.write()
        with self.assertRaises(V.Rejected):self.join()
    def test_traversal_rejected(self):
        self.m['chunks'][0]['path']='../piece-0.bin';self.write()
        with self.assertRaises(V.Rejected):self.join()
    def test_symlink_rejected(self):
        p=self.p/'piece-0.bin';p.unlink();p.symlink_to(self.p/'piece-1.bin')
        with self.assertRaises(V.Rejected):self.join()
    def test_existing_wrong_archive_rejected(self):
        (self.p/self.name).write_bytes(b'wrong')
        with self.assertRaises(V.Rejected):self.join()
    def test_insufficient_capacity_rejected(self):
        with patch.object(S.shutil,'disk_usage',return_value=type('DU',(),{'free':640*1024**2})()):
            with self.assertRaises(V.Rejected):S.join_chunks(self.p,self.name,len(self.data),self.sha)
        self.assertFalse((self.p/(self.name+'.join')).exists())

if __name__=='__main__':unittest.main()
