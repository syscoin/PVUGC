#!/usr/bin/env python3
"""Read public run status in a separate trusted, metadata-only Actions step.

The automatic Actions token exists only in this process/step. It is never
written to the status files, passed to a compiler, or read by the build runner.
"""
from pathlib import Path
import argparse,hashlib,json,os,time,urllib.request

RUN_ID=48669512933
HEAD='4bc43f08829af82402b110fe9a36d5bb163cc9e2'
URL=f'https://api.github.com/repos/syscoin/PVUGC/actions/runs/{RUN_ID}'

def validate_status(data):
    assert data['id']==RUN_ID
    assert data['repository']['full_name']=='syscoin/PVUGC'
    assert data['head_sha']==HEAD
    assert data['status']=='completed','R43 is still active; do not duplicate proof work'

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--evidence',type=Path,required=True)
    args=ap.parse_args();args.evidence.mkdir(parents=True,exist_ok=True)
    token=os.environ.pop('GH_READ_TOKEN')
    request=urllib.request.Request(URL,headers={
        'Accept':'application/vnd.github+json',
        'X-GitHub-Api-Version':'2022-11-28',
        'User-Agent':'YukonPublicCommonPrebuild',
        'Authorization':'Bearer '+token})
    with urllib.request.urlopen(request,timeout=30) as response:data=json.load(response)
    validate_status(data)
    public=dict(id=data['id'],head_sha=data['head_sha'],
        repository={'full_name':data['repository']['full_name']},
        status=data['status'],conclusion=data['conclusion'],
        updated_at=data['updated_at'],run_attempt=data['run_attempt'])
    output=args.evidence/'r43-terminal-observation.json'
    output.write_text(json.dumps(public,indent=2)+'\n')
    receipt=dict(run_id=RUN_ID,head_sha=HEAD,status=data['status'],
        conclusion=data['conclusion'],observed_epoch=time.time(),url=URL,
        observation_sha256=hashlib.sha256(output.read_bytes()).hexdigest(),
        authorization='Automatic GitHub Actions token; metadata-only step',
        compiler_started=False,credential_written=False)
    (args.evidence/'r43-status-read-receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print(json.dumps({k:receipt[k] for k in ['run_id','head_sha','status','conclusion']}))

if __name__=='__main__':main()
