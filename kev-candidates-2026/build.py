#!/usr/bin/env python3
import json, re, csv
from pathlib import Path

ROOT=Path(__file__).parent
DATA=ROOT/'data'
kev={v['cveID']:v for v in json.load(open(DATA/'cisa_kev.json'))['vulnerabilities']}
epss=json.load(open(DATA/'kev_ytd_epss.json'))
cvss=json.load(open(DATA/'cvss.json'))
manual=json.load(open(ROOT/'manual.json'))
text=(DATA/'poc_in_github_readme.md').read_text()
idx={}
for block in re.split(r'^### ',text,flags=re.M)[1:]:
    first,*rest=block.splitlines()
    m=re.match(r'(CVE-\d{4}-\d+)\s+\((\d{4}-\d{2}-\d{2})\)',first)
    if not m: continue
    cve,date=m.groups()
    idx[cve]=re.findall(r'https://github\.com/[^\s\)]+',block)

def impact(cve, desc):
    if cve in manual and 'impact' in manual[cve]:
        return manual[cve]['impact']
    d=desc.lower()
    if re.search(r'remote code execution|execute arbitrary code|arbitrary code execution|code injection|command injection|execute arbitrary commands|run arbitrary commands|execute arbitrary scripts|deserialization of untrusted|insecure deserialization|unsafe reflection|unrestricted upload',d):
        return 'rce-family'
    if 'dynamically evaluated code' in d:
        return 'eval-injection'
    if 'takeover of authorized build agents' in d:
        return 'auth-bypass-supply-chain-rce'
    if 'authentication bypass' in d:
        return 'auth-bypass'
    return None

def public_status(cve, repos):
    if cve in manual and 'public_status' in manual[cve]:
        return manual[cve]['public_status'], repos
    if not repos:
        return 'none', []
    scanner=re.compile(r'scanner|detect|triage|assessor|audit|check|hunt|report|patch|guard|monitor|scan',re.I)
    exploit=re.compile(r'poc|exploit|rce|revshell|shell|exp|payload',re.I)
    if any(exploit.search(r) for r in repos):
        return 'exploit-repo', repos
    if all(scanner.search(r) for r in repos):
        return 'scanner-only', repos
    return 'cve-repo', repos

rows=[]
for cve,v in kev.items():
    if not v.get('dateAdded','').startswith('2026-'): continue
    desc=(v.get('shortDescription','') or '')+' '+(v.get('vulnerabilityName','') or '')
    imp=impact(cve,desc)
    if not imp: continue
    repos=idx.get(cve,[])
    ps,repos=public_status(cve,repos)
    e=epss.get(cve,{})
    ev=float(e.get('epss',0) or 0)
    pe=float(e.get('percentile',0) or 0)
    cv=manual.get(cve,{}).get('cvss', cvss.get(cve))
    credible = ps in ('exploit-repo','cve-repo')
    score = 0
    score += 3 if ps in ('none','advisory-only') else 2 if ps=='scanner-only' else 0
    score += ev*10
    if v['dateAdded'] >= '2026-11-14': score += 1
    if imp in ('direct-rce','rce-family','command-injection','command-execution','deserialization','code-injection','unsafe-reflection','upload-rce'): score += 2
    rows.append({
        'cve':cve,'date_added':v['dateAdded'],'vendor':v['vendorProject'],'product':v['product'],
        'name':v['vulnerabilityName'],'impact':imp,'ransomware':v.get('knownRansomwareCampaignUse',''),
        'cvss':cv,'epss':ev,'epss_percentile':pe,'public_status':ps,'public_repos':len(repos),
        'repos':';'.join(repos[:6]),'score':round(score,2),'last_30d':v['dateAdded']>='2026-11-14',
        'description':v.get('shortDescription','')[:400],
        'manual_note':manual.get(cve,{}).get('note','')
    })
rows.sort(key=lambda r:(-r['score'],-r['epss'],r['date_added']))
(ROOT/'kev-2026-rce-candidates.json').write_text(json.dumps(rows,indent=2)+'\n')
with open(ROOT/'kev-2026-rce-candidates.csv','w',newline='') as f:
    w=csv.DictWriter(f,fieldnames=['cve','date_added','vendor','product','name','impact','ransomware','cvss','epss','epss_percentile','public_status','public_repos','repos','score','last_30d','description','manual_note'])
    w.writeheader(); w.writerows(rows)
# Markdown: YTD no credible public PoC
no=[r for r in rows if r['public_status'] in ('none','scanner-only','advisory-only')]
no.sort(key=lambda r:(-r['score'],-r['epss'],r['date_added']))
lines=['# KEV RCE candidates — 2026 YTD, lacking a credible public PoC','',
 f'Source: CISA KEV (dateAdded 2026-01-01..2026-12-14), FIRST EPSS 2026-12-14, PoC-in-GitHub index.  RCE/impact filter: {len(rows)}; no credible public PoC: {len(no)}.','',
 '“No credible public PoC” = no repo, scanner/detection-only repo, or advisory-only repo.  `cve-repo`/`exploit-repo` entries need container vetting and are not in this list.','',
 '| # | CVE | KEV added | Vendor / product | Impact | CVSS | EPSS | Public status |','|---|---|---|---|---|---:|---:|---|']
for i,r in enumerate(no,1):
    lines.append(f"| {i} | {r['cve']} | {r['date_added']} | {r['vendor']} / {r['product']} | {r['impact']} | {r['cvss'] or '-'} | {r['epss']*100:.2f}% | {r['public_status']} |")
lines += ['', 'CVSS is the CVE record / NVD base score where available.  See `kev-2026-rce-candidates.csv` for full rows.']
(ROOT/'kev-2026-no-public-poc.md').write_text('\n'.join(lines)+'\n')
print('RCE rows',len(rows),'no credible public',len(no))
print('30d no credible:')
for r in rows:
    if r['last_30d'] and r['public_status'] in ('none','scanner-only','advisory-only'):
        print(f"{r['score']:.2f} {r['epss']:.3f} {r['public_status']:14} {r['date_added']} {r['cve']} {r['vendor']} / {r['product']} [{r['impact']}]")
