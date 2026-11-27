#!/usr/bin/env python3
"""NERO OSINT — public-source research toolkit. Python 3.9+, standard library only."""
import argparse, concurrent.futures, datetime as dt, ipaddress, json, re, socket, ssl, sys
import urllib.parse, urllib.request, urllib.error
from pathlib import Path

UA, TIMEOUT = "NERO-OSINT/1.1 public-source-research", 12

def stamp(): return dt.datetime.now(dt.timezone.utc).isoformat()

def get(url, headers=None, limit=500000):
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return {"status": r.status, "url": r.geturl(), "headers": dict(r.headers.items()),
                    "body": r.read(limit).decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        return {"status": e.code, "url": e.geturl(), "headers": dict(e.headers.items()), "body": ""}
    except Exception as e: return {"error": str(e), "url": url}

def domain(v):
    s = v.strip()
    if "://" in s: s = urllib.parse.urlsplit(s).hostname or ""
    s = s.split("/")[0].split(":")[0].strip(".").lower()
    labels = s.split(".")
    if len(s) > 253 or len(labels) < 2 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in labels[:-1]) or not re.fullmatch(r"[a-z]{2,63}", labels[-1]):
        raise ValueError("Invalid domain name.")
    return s

def dns(name, typ):
    u = "https://cloudflare-dns.com/dns-query?" + urllib.parse.urlencode({"name": name, "type": typ})
    r = get(u, {"Accept": "application/dns-json"}, 100000)
    try:
        j = json.loads(r["body"])
        return {"status": j.get("Status"), "answers": [{"data": a.get("data"), "ttl": a.get("TTL")} for a in j.get("Answer", [])]}
    except Exception: return {"error": r.get("error", "DNS unavailable")}

def domain_scan(v):
    d = domain(v); out = {"module":"domain","target":d,"timestamp":stamp(),"dns":{}}
    for t in ("A","AAAA","MX","NS","TXT","CNAME"): out["dns"][t] = dns(d,t)
    r = get("https://rdap.org/domain/" + urllib.parse.quote(d))
    try:
        j=json.loads(r["body"]); out["rdap"]={k:j.get(k) for k in ("handle","name","status","events")}
        out["rdap"]["nameservers"]=[x.get("ldhName") for x in j.get("nameservers",[])]
    except Exception: out["rdap"]={"note":r.get("error","RDAP unavailable")}
    out["http"]={}
    for scheme in ("https","http"):
        x=get(f"{scheme}://{d}/",limit=100000)
        out["http"][scheme]={"status":x.get("status"),"final_url":x.get("url"),
          "server":x.get("headers",{}).get("Server"),"powered_by":x.get("headers",{}).get("X-Powered-By"),"error":x.get("error")}
    return out

def ip_scan(v):
    ip=str(ipaddress.ip_address(v.strip())); r=get("https://rdap.org/ip/"+ip)
    try:
        j=json.loads(r["body"]); rd={k:j.get(k) for k in ("name","handle","country","startAddress","endAddress","type")}
    except Exception: rd={"note":r.get("error","RDAP unavailable")}
    try: reverse=socket.gethostbyaddr(ip)
    except Exception as e: reverse=str(e)
    return {"module":"ip","target":ip,"timestamp":stamp(),"rdap":rd,"reverse_dns":reverse}

SITES={"GitHub":"https://github.com/{}","GitLab":"https://gitlab.com/{}","Reddit":"https://www.reddit.com/user/{}/",
"Pinterest":"https://www.pinterest.com/{}/","Medium":"https://medium.com/@{}","Twitch":"https://www.twitch.tv/{}",
"SoundCloud":"https://soundcloud.com/{}","CodePen":"https://codepen.io/{}","Dev.to":"https://dev.to/{}","Keybase":"https://keybase.io/{}"}

def username_scan(v):
    u=v.strip().lstrip("@")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{2,40}",u): raise ValueError("Username must be 2–40 letters, digits, _, . or -.")
    def probe(item):
        name,template=item; r=get(template.format(urllib.parse.quote(u)))
        return {"site":name,"url":r.get("url"),"status":r.get("status"),"error":r.get("error")}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex: checks=list(ex.map(probe,SITES.items()))
    return {"module":"username","target":u,"timestamp":stamp(),"checks":checks,
      "caution":"HTTP responses are leads only; they do not prove account ownership or identity."}

def email_scan(v):
    e=v.strip()
    if len(e)>254 or e.count("@") != 1 or any(ch.isspace() for ch in e) or "." not in e.rsplit("@",1)[1]: raise ValueError("Invalid email syntax.")
    d=domain(e.rsplit("@",1)[1])
    return {"module":"email","target":e,"timestamp":stamp(),"syntax_valid":True,"domain":d,"mx":dns(d,"MX"),
      "caution":"Checks syntax and public MX records only; it does not verify mailbox existence or identify an owner."}

def phone_scan(v):
    return {"module":"phone","target":v,"timestamp":stamp(),"normalized_input":"".join(ch for ch in v if ch.isdigit() or ch=="+"),
      "caution":"Input normalization only. No subscriber lookup, tracking, or identity discovery."}

def web_scan(v):
    u=v.strip()
    if not re.match(r"^https?://",u,re.I): u="https://"+u
    p=urllib.parse.urlsplit(u)
    if not p.hostname: raise ValueError("Invalid URL.")
    r=get(u)
    if r.get("error"): return {"module":"web","target":u,"timestamp":stamp(),"error":r["error"]}
    body,h=r["body"],r["headers"]
    pats=[(r"wp-content|wordpress","Possible WordPress"),(r"shopify","Possible Shopify"),
      (r"__next|/_next/","Possible Next.js"),(r"drupal","Possible Drupal"),(r"joomla","Possible Joomla"),
      (r"laravel","Possible Laravel"),(r"react","Possible React")]
    robots=get(f"{p.scheme}://{p.netloc}/robots.txt",limit=30000)
    sitemap=get(f"{p.scheme}://{p.netloc}/sitemap.xml",limit=30000)
    return {"module":"web","target":u,"timestamp":stamp(),"status":r.get("status"),"final_url":r.get("url"),
      "headers":{k:h.get(k) for k in ("Server","X-Powered-By","Content-Type")},
      "security_headers":{k:h.get(k) for k in ("Strict-Transport-Security","Content-Security-Policy","X-Content-Type-Options","X-Frame-Options","Referrer-Policy","Permissions-Policy")},
      "technology_hints":[label for pat,label in pats if re.search(pat,body,re.I)],
      "robots_txt_status":robots.get("status"),"sitemap_status":sitemap.get("status"),
      "links_sample":re.findall(r"""(?:href|src)=["']([^"'#]+)""",body,re.I)[:40],
      "caution":"Technology fingerprints are heuristic, not proof."}

def tls_scan(v):
    d=domain(v); out={"module":"tls","target":d,"timestamp":stamp()}
    try:
        with socket.create_connection((d,443),timeout=TIMEOUT) as raw:
            with ssl.create_default_context().wrap_socket(raw,server_hostname=d) as s:
                c=s.getpeercert()
                out.update({"tls_version":s.version(),"cipher":s.cipher(),"subject":c.get("subject"),
                  "issuer":c.get("issuer"),"not_before":c.get("notBefore"),"not_after":c.get("notAfter"),
                  "subject_alt_names":c.get("subjectAltName",[])[:30]})
    except Exception as e: out["error"]=str(e)
    return out

def image_scan(v):
    p=Path(v).expanduser()
    if not p.is_file(): raise ValueError("Image file not found.")
    try: from PIL import Image,ExifTags
    except ImportError: return {"module":"image","target":str(p),"note":"Optional EXIF support: python -m pip install pillow"}
    with Image.open(p) as im:
        return {"module":"image","target":str(p),"timestamp":stamp(),"format":im.format,"dimensions":im.size,"mode":im.mode,
          "exif":{ExifTags.TAGS.get(k,str(k)):str(x)[:300] for k,x in im.getexif().items()}}

def save(data):
    folder=Path("nero_reports"); folder.mkdir(exist_ok=True)
    slug=re.sub(r"[^A-Za-z0-9_.-]+","_",str(data.get("target","report")))[:45]
    p=folder/f"{data.get('module','intel')}_{slug}_{dt.datetime.now():%Y%m%d_%H%M%S}.json"
    p.write_text(json.dumps(data,ensure_ascii=False,indent=2),encoding="utf-8"); return p

def show(data):
    print(json.dumps(data,ensure_ascii=False,indent=2)); print("\\n[+] Report saved:",save(data))

def menu():
    print("\\n N E R O   O S I N T  v1.1 — PUBLIC-SOURCE INTELLIGENCE")
    opts={"1":("Username",username_scan),"2":("Domain",domain_scan),"3":("IP address",ip_scan),
      "4":("Email",email_scan),"5":("Phone",phone_scan),"6":("Website URL",web_scan),
      "7":("TLS domain",tls_scan),"8":("Local image path",image_scan)}
    while True:
        print("\\n[1] Username [2] Domain [3] IP [4] Email [5] Phone [6] Website [7] TLS [8] Image EXIF [9] Full domain+TLS [0] Exit")
        c=input("\\nNERO> ").strip()
        if c=="0": return
        try:
            if c=="9":
                d=input("Domain: ").strip(); show({"module":"full_domain","target":d,"timestamp":stamp(),"domain":domain_scan(d),"tls":tls_scan(d)})
            elif c in opts:
                label,fn=opts[c]; show(fn(input(label+": ").strip()))
            else: print("Invalid choice.")
        except Exception as e: print("[!] ",e)

def main():
    ap=argparse.ArgumentParser(description="NERO OSINT public-source research toolkit")
    for k in ("username","domain","ip","email","phone","web","tls","image"): ap.add_argument("--"+k)
    a=ap.parse_args(); chosen=[(k,v) for k,v in vars(a).items() if v]
    if not chosen: menu(); return
    k,v=chosen[0]; fn={"username":username_scan,"domain":domain_scan,"ip":ip_scan,"email":email_scan,
      "phone":phone_scan,"web":web_scan,"tls":tls_scan,"image":image_scan}[k]
    show(fn(v))

if __name__=="__main__":
    try: main()
    except KeyboardInterrupt: print("\\nCancelled.")
