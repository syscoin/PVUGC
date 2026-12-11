#!/usr/bin/env python3
"""Validate and install only original, explicitly selected seed members."""
from pathlib import Path
from decimal import Decimal
import hashlib, json, os, shutil, tarfile
import zstandard
import public_delta_validation as V

# Immutable original seed provenance. Exact seed source/import records are still
# checked against the selected current closure below; no trace is rewritten.
SEED_SOURCE_SHA = '1a1f6c5976339d5f7f823118192d94f0bde882a06f06394cde6f882019b3979c'

def read_small(archive, names):
    result={}
    with Path(archive).open('rb') as raw,zstandard.ZstdDecompressor().stream_reader(raw) as z,tarfile.open(fileobj=z,mode='r|') as tar:
        for item in tar:
            if item.name in names:
                V.need(item.isfile() and item.size<=16*1024**2,'Invalid evidence member')
                V.need(item.name not in result,'Duplicate evidence member')
                data=tar.extractfile(item).read();V.need(len(data)==item.size,'Truncated evidence')
                result[item.name]=data
    V.need(set(result)==set(names),'Missing evidence members')
    return result

def validate_guest_seed(package, archive=None):
    P=Path(package); receipt=V.read_json(P/'SEED-PREPARATION-RECEIPT.json')
    archive=Path(archive) if archive else P/receipt['archive']
    V.check_file(archive,receipt['sha256'],receipt['bytes'])
    manifest=V.read_json(P/'NATIVE-SEED-MANIFEST.json')
    closure=V.read_json(P/'CLOSURE-NATIVE.json');M=closure['source_modules']
    V.need(manifest['kind']=='GENUINE_NORMAL_LAKE_GUEST97_NATIVE_CI_SEED_NOT_CERTIFICATE','Wrong seed kind')
    V.need(manifest['source_manifest_sha256']==SEED_SOURCE_SHA,'Seed source manifest differs')
    V.need(manifest['whole_guest_v4_passed'] is True and manifest['full_Solution_checked'] is False,'Invalid seed qualification')
    V.need(manifest['private_VM2_source_included'] is False and manifest['original_traces_preserved'] is True,'Invalid seed scope')
    V.need(manifest['compiler']=={'lean_sha256':V.LEAN,'lake_sha256':V.LAKE,'commit':V.TOOLCHAIN},'Seed compiler differs')
    V.need([r['module'] for r in manifest['modules']]==closure['guest_seed_modules'] and len(manifest['modules'])==97,'Seed module partition differs')
    index,small=V.tar_index(archive,max_bytes=512*1024**2)
    V.need(V.js(small['MANIFEST.json'])==manifest,'Embedded seed manifest differs')
    expected={r['path']:r for r in manifest['members']}
    V.need(len(expected)==len(manifest['members']) and set(index)==set(expected)|{'MANIFEST.json'},'Seed member set differs')
    for name,row in expected.items():
        V.need(index[name]['bytes']==row['bytes'] and index[name]['sha256']==row['sha256'],'Seed member identity differs: '+name)
    evidence=read_small(archive,{'evidence/peer-guest-core-dependencies-v4.json','evidence/peer-guest-core-dependencies-v4-request.json','evidence/peer-guest-core-dependencies-v4.log'})
    r=V.js(evidence['evidence/peer-guest-core-dependencies-v4.json']);request=V.js(evidence['evidence/peer-guest-core-dependencies-v4-request.json'])
    V.need(hashlib.sha256(evidence['evidence/peer-guest-core-dependencies-v4.json']).hexdigest()==manifest['receipt_sha256'],'Guest receipt pin differs')
    V.need(hashlib.sha256(evidence['evidence/peer-guest-core-dependencies-v4-request.json']).hexdigest()==manifest['request_sha256'],'Guest request pin differs')
    V.need(r['complete'] is True and r['exit_code']==0 and r['stopped_by'] is None,'Guest v4 did not pass')
    V.need(hashlib.sha256(evidence['evidence/peer-guest-core-dependencies-v4.log']).hexdigest()==r['log_sha256'],'Guest log differs')
    cmd=r['command'];V.need(cmd[:2]==['taskset','-c'] and Path(cmd[3]).name=='lake' and cmd[4:]==['build']+request['targets'],'Guest command differs')
    for row in manifest['modules']:
        n=row['module'];V.need(n in request['sources'] and row['source_sha256']==request['sources'][n]['source_sha256'],'Guest source differs')
        V.need([d['module'] for d in row['imports']]==request['sources'][n]['imports'],'Guest import names differ')
        adapted=dict(row,public_git_blob=row['selected_git_blob'])
        V.check_record(adapted,M,index,lambda name:small[name])
    V.check_file(archive,receipt['sha256'],receipt['bytes'])
    return manifest,index

def install_original_members(archive, project, expected, names, source_prefix=False):
    """No-replacement installation after validation; original timestamps remain."""
    archive=Path(archive);project=Path(project);chosen=set(names);seen=set()
    with archive.open('rb') as raw,zstandard.ZstdDecompressor().stream_reader(raw) as z,tarfile.open(fileobj=z,mode='r|') as tar:
        for item in tar:
            name=str(V.safe_name(item.name))
            if name not in chosen:continue
            V.need(item.isfile() and name not in seen,'Invalid install member');seen.add(name)
            dest_name=name[len('source/'):] if source_prefix and name.startswith('source/') else name
            dest=project/V.safe_name(dest_name);V.need(dest.resolve(strict=False)==dest,'Symlinked install destination')
            dest.parent.mkdir(parents=True,exist_ok=True)
            row=expected[name];V.need(item.size==row['bytes'],'Install length differs')
            if dest.exists():
                V.check_file(dest,row['sha256'],row['bytes'])
                n,h=V.stream_copy(tar.extractfile(item));V.need(n==row['bytes'] and h==row['sha256'],'Original member changed')
                continue
            V.need(not dest.is_symlink(),'Dangling install symlink')
            V.need(shutil.disk_usage(dest.parent).free>=row['bytes']+512*1024**2,'Install would cross disk floor')
            with dest.open('xb') as f:n,h=V.stream_copy(tar.extractfile(item),f)
            V.need(n==row['bytes'] and h==row['sha256'],'Installed member differs')
            ns=int(Decimal(item.pax_headers.get('mtime',str(item.mtime)))*10**9)
            os.utime(dest,ns=(ns,ns))
    V.need(seen==chosen,'Missing selected install member')

def join_chunks(folder, name, expected_bytes, expected_sha, manifest_name='SEED-CHUNKS.json'):
    P=Path(folder);m=V.read_json(P/manifest_name);archive=P/name
    V.need(m['archive_name']==name and m['archive_bytes']==expected_bytes and m['archive_sha256']==expected_sha,'Chunk archive identity differs')
    if archive.exists():V.check_file(archive,expected_sha,expected_bytes);return archive
    temp=P/(name+'.join');V.need(not temp.exists(),'Interrupted join must be reviewed')
    V.need(shutil.disk_usage(P).free>=expected_bytes+640*1024**2,'Chunk join would cross disk floor plus reserve')
    h=hashlib.sha256();offset=0
    with temp.open('xb') as out:
        for i,row in enumerate(m['chunks']):
            V.need(row['index']==i and row['offset']==offset,'Chunk order differs')
            V.need(0<row['bytes']<=1024**2,'Chunk exceeds the bounded piece size')
            path=P/V.safe_name(row['path']);V.check_file(path,row['sha256'],row['bytes']);data=path.read_bytes()
            V.need(V.git_blob(data)==row['git_blob'],'Chunk Git blob differs')
            V.need(shutil.disk_usage(P).free>=len(data)+640*1024**2,'Chunk join would cross disk floor plus reserve')
            out.write(data);h.update(data);offset+=len(data)
    V.need(offset==expected_bytes and h.hexdigest()==expected_sha,'Joined archive differs')
    temp.rename(archive);V.check_file(archive,expected_sha,expected_bytes);return archive
