#!/usr/bin/env python3
"""Verify the exact scoped supporting-line certificate, not whole-game security."""
from fractions import Fraction as F
from pathlib import Path
import json
x=json.loads(Path(__file__).with_name('STRUCTURAL-ALLOCATION-CERTIFICATE.json').read_text())
n=x['counts'];checked=[]
for r in x['rows']:
 q=r['q'];m=list(map(F,r['candidate_full_graph_means']));c=r['unconstrained_all_position_certificate'];t=list(map(F,c['tangents']))
 slope=min((q+1)*a*b**q for a,b in zip(m,t))
 intercept=q*sum((a*b*c0**(q+1) for a,b,c0 in zip(n,m,t)),F(0))
 lower=slope-intercept
 assert slope==F(c['minimum_slope']) and intercept==F(c['intercept_subtracted']) and lower==F(c['global_lower_bound'])
 oldm=list(map(F,r['baseline_full_graph_means']));w=list(map(F,x['old_position_weights']));z=sum(a*b for a,b in zip(n,w))
 old=sum((a*b*(c0/z)**(q+1) for a,b,c0 in zip(n,oldm,w)),F(0))
 assert old==F(r['baseline_old_weights_charge']) and lower>old
 assert lower/old==F(r['certified_lower_bound_ratio_to_baseline'])
 checked.append(q)
print(json.dumps({'exact_rational_certificates_verified':checked,'scope':'same-position direct-coverage tuple charges only','whole_security_certificate':False}))
