#!/usr/bin/env python3
import ssl, tempfile
import argparse, base64, csv, hmac, ipaddress, json, os, re, secrets, shlex, sqlite3, subprocess, threading, time, selectors
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

p=argparse.ArgumentParser()
p.add_argument('--bind',default='0.0.0.0')
p.add_argument('--port',type=int,default=8085)
p.add_argument('--status',default='/var/log/openvpn/status.log')
p.add_argument('--workers',type=int,default=20)
p.add_argument('--trust-new-hosts',action='store_true')
p.add_argument('--enable-commands',action='store_true')
a=p.parse_args()
os.umask(0o077)
base=Path(__file__).resolve().parent
password=secrets.token_urlsafe(18)
token=secrets.token_urlsafe(32)
lock=threading.Lock()
job={'rows':{},'total':0,'done':0}
pool=ThreadPoolExecutor(max_workers=a.workers)
def ip(s): return str(ipaddress.IPv4Address(s))
def clients():
    rows=[]; routes={}; header=[]; mode=''
    lines=Path(a.status).read_text().strip().splitlines()
    if not lines or lines[-1]!='END': raise ValueError('Incomplete status file')
    for line in lines:
        r=line.split('\t') if '\t' in line else next(csv.reader([line]))
        if not r: continue
        if r[:2]==['HEADER','CLIENT_LIST']: header=r[2:]
        elif r[0]=='CLIENT_LIST': rows.append(dict(zip(header,r[1:])))
        elif r[0]=='Common Name': header=r; mode='legacy'
        elif r[0]=='ROUTING TABLE': mode='routes'
        elif r[0] in ('GLOBAL STATS','END'): mode=''
        elif mode=='legacy': rows.append(dict(zip(header,r)))
        elif mode=='routes' and len(r)>=3:
            try: routes.setdefault((r[1],r[2]),set()).add(ip(r[0]))
            except ValueError: pass
    out=[]
    for r in rows:
        cn=r.get('Common Name',''); real=r.get('Real Address','')
        try: source=ip(real.rsplit(':',1)[0])
        except ValueError: continue
        try: vpn=ip(r.get('Virtual Address',''))
        except ValueError:
            v=routes.get((cn,real),set()); vpn=next(iter(v)) if len(v)==1 else ''
        name=r.get('Username') or cn
        if name=='UNDEF': name=cn
        if vpn: out.append(dict(id=cn+'|'+real+'|'+vpn,name=name,vpn=vpn,source=source))
    return out
def hops(s):
    out={}
    for line in s.splitlines():
        m=re.match(r'^\s*(\d+)\s+(.+)',line)
        if m:
            ips=re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b',m[2])
            out[m[1]]={'ip':', '.join(dict.fromkeys(ips)) or '*','rtt':', '.join(re.findall(r'([\d.]+)\s*ms',m[2]))}
    return out

def diagnostic_command(d):
    target=d['target']; port=d['target_port']
    route=f"""route=$(ip route get {target}) || exit 20
printf 'ROUTE: %s\n' "$route"
dev=$(printf '%s\n' "$route" | awk '{{for(i=1;i<NF;i++) if($i=="dev") {{print $(i+1);exit}}}}')
case "$dev" in ''|tun*|tap*|wg*|awg*|vpn*|ovpn*) echo 'Invalid or VPN route'; exit 21;; esac
"""
    return route+f"""
echo '=== PING ==='
ping -I "$dev" -c 20 -W 2 {target}
echo "=== RC:$? ==="
echo '=== ICMP ==='
traceroute -I -n -i "$dev" -m {d['max_hops']} -q {d['probes']} -w {d['wait']} {target}
echo "=== RC:$? ==="
echo '=== UDP ==='
traceroute -n -i "$dev" -m {d['max_hops']} -q {d['probes']} -w {d['wait']} -p {port} {target}
echo "=== RC:$? ==="
echo '=== TCP ==='
if traceroute --help 2>&1 | grep -q -- '-T'; then
 traceroute -T -n -i "$dev" -m {d['max_hops']} -q {d['probes']} -w {d['wait']} -p {port} {target}
 echo "=== RC:$? ==="
else echo UNSUPPORTED; fi
echo '=== CONNECT ==='
if command -v nc >/dev/null && nc -h 2>&1 | grep -q -- '-z'; then
 nc -z -w 5 {target} {port}
 echo "=== RC:$? ==="
else echo UNSUPPORTED; fi
echo '=== TLS ==='
if command -v openssl >/dev/null && command -v timeout >/dev/null; then
 timeout 12 openssl s_client -connect {target}:{port} </dev/null 2>&1
 echo "=== RC:$? ==="
else echo UNSUPPORTED; fi
echo '=== END ==='
"""
def diagnostic_parse(r):
    import statistics
    sections=re.split(r'^=== ([A-Z]+) ===[ \t]*$',r['output'],flags=re.M)
    tests={}
    for i in range(1,len(sections)-1,2):
        name,body=sections[i:i+2]
        rc=re.search(r'^=== RC:(\d+) ===',body,re.M)
        status='unsupported' if 'UNSUPPORTED' in body else ('ok' if rc and rc[1]=='0' else 'failed' if rc else 'incomplete')
        t={'status':status}
        if name in ('ICMP','UDP','TCP'):
            t['hops']=hops(body)
            t['reached']=any(r['target'] in h['ip'].split(', ') for h in t['hops'].values())
        if name=='PING':
            vals=[float(x) for x in re.findall(r'time[=<]([\d.]+)\s*ms',body)]
            loss=re.search(r'([\d.]+)%\s*packet loss',body)
            if loss: t['loss']=float(loss[1])
            if vals:
                ordered=sorted(vals)
                t.update(min=min(vals),avg=statistics.mean(vals),median=statistics.median(vals),max=max(vals),p95=ordered[max(0,(95*len(vals)+99)//100-1)],jitter=statistics.mean(abs(x-y) for x,y in zip(vals,vals[1:])) if len(vals)>1 else None)
        if name=='TLS' and status=='ok':
            t['status']='ok' if re.search(r'(?:Cipher is (?!\(NONE\))\S+|Ciphersuite: \S+)',body) else 'unconfirmed'
        tests[name]=t
    r['tests']=tests
    r['hops']=tests.get('UDP',{}).get('hops',{})
    return tests

def topology(rows):
    from collections import Counter
    edges=Counter(); groups=Counter(); forwarding={}
    for r in rows:
        if r.get('state')=='running' or r.get('protocol')=='COMMAND': continue
        routes={k:v.get('hops',{}) for k,v in r.get('tests',{}).items() if k in ('ICMP','UDP','TCP')} or {r['protocol']:r.get('hops',{})}
        for proto,hs in routes.items():
            seq=tuple(h['ip'] for _,h in sorted(hs.items(),key=lambda x:int(x[0])))
            if not seq: continue
            groups[(r['source'],proto,seq)]+=1
            for x,y in zip(seq,seq[1:]):
                if '*' not in (x,y): edges[(proto,x,y)]+=1
        p=r.get('tests',{}).get('PING',{})
        f=forwarding.setdefault(r['source'],{'clients':0,'rtt':[],'loss':[]})
        f['clients']+=1
        if 'avg' in p: f['rtt'].append(p['avg'])
        if 'loss' in p: f['loss'].append(p['loss'])
    return {'edges':[dict(protocol=k[0],source=k[1],target=k[2],count=v) for k,v in edges.most_common()], 'groups':[dict(source=k[0],protocol=k[1],route=k[2],count=v) for k,v in groups.most_common()], 'forwarding':forwarding}

def run(c,d):
    r=dict(c,target=d['target'],protocol=d['protocol'],output='',hops={},state='running',error='')
    def publish():
        with lock: job['rows'][c['id']]=json.loads(json.dumps(r))
    publish()
    proc=None
    try:
        target=d['target']; proto=d['protocol']
        if proto=='COMMAND': command=d['command']
        elif proto=='FULL': command=diagnostic_command(d)
        else:
            flags={'ICMP':'-I','UDP':'','TCP':'-T'}[proto]
            trace=f"traceroute {flags} -n -m {d['max_hops']} -q {d['probes']} -w {d['wait']}"
            if proto!='ICMP': trace+=f" -p {d['target_port']}"
            command=f"""route=$(ip route get {target}) || exit 20
printf 'ROUTE: %s\\n' "$route"
dev=$(printf '%s\\n' "$route" | awk '{{for(i=1;i<NF;i++) if($i=="dev") {{print $(i+1);exit}}}}')
case "$dev" in ''|tun*|tap*|wg*|awg*|vpn*|ovpn*) echo 'Invalid or VPN route'; exit 21;; esac
"""
            if proto=='TCP': command+="traceroute --help 2>&1 | grep -q -- '-T' || { echo 'TCP traceroute unsupported'; exit 22; }\n"
            command+=trace+' -i "$dev" '+target
        env=os.environ.copy(); env['SSHPASS']=d['password']
        cmd=['sshpass','-e','ssh','-T','-o','LogLevel=ERROR','-o','ConnectTimeout=10','-o','ServerAliveInterval=5','-o','ServerAliveCountMax=2','-o','NumberOfPasswordPrompts=1','-o','PubkeyAuthentication=no','-o','PreferredAuthentications=password,keyboard-interactive','-o','StrictHostKeyChecking='+('accept-new' if a.trust_new_hosts else 'yes'),'-o','UserKnownHostsFile='+str(base/'known_hosts'),'-p',str(d['ssh_port']),'-l',d['username'],c['vpn'],command]
        print('[SSH]',c['name'],c['vpn'],flush=True)
        proc=subprocess.Popen(cmd,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,start_new_session=True)
        deadline=time.monotonic()+max(120,(3 if proto=='FULL' else 1)*d['max_hops']*d['probes']*d['wait']+100)
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout,selectors.EVENT_READ)
            buf=b''
            while True:
                if time.monotonic()>deadline: raise TimeoutError('SSH timeout')
                if not sel.select(.25): continue
                chunk=os.read(proc.stdout.fileno(),4096)
                if not chunk: break
                buf+=chunk
                if len(buf)>1048576: raise ValueError('Output limit')
                print('['+c['vpn']+']',chunk.decode(errors='replace'),end='',flush=True)
                r['output']=buf.decode(errors='replace')
                if proto=='FULL': diagnostic_parse(r)
                elif proto!='COMMAND': r['hops']=hops(r['output'])
                publish()
        rc=proc.wait(timeout=5)
        if rc: raise RuntimeError('Exit code '+str(rc))
        r['state']='done' if proto in ('COMMAND','FULL') or any(target in h['ip'].split(', ') for h in r['hops'].values()) else 'unreached'
    except Exception as e: r['error']=str(e); r['state']='error'
    finally:
        if proc and proc.poll() is None:
            import signal
            try: os.killpg(proc.pid,signal.SIGKILL)
            except ProcessLookupError: pass
            proc.wait()
        try:
            with sqlite3.connect(base/'history.db',timeout=20) as db:
                db.execute('CREATE TABLE IF NOT EXISTS tracer_runs_v2 (created TEXT DEFAULT CURRENT_TIMESTAMP, data TEXT)')
                db.execute('INSERT INTO tracer_runs_v2(data) VALUES (?)',(json.dumps(r),))
        except sqlite3.Error as e:
            print(f'History write failed: {e}',flush=True)
        finally:
            with lock:
                job['rows'][c['id']]=r
                job['done']+=1
def analyze(rows):
    from statistics import median
    from collections import Counter
    groups={}
    for r in rows:
        if r['protocol']!='COMMAND' and r['state']!='running':
            groups.setdefault((r['source'],r['target'],r['protocol']),[]).append(r)
    out=[]
    for key, group in groups.items():
        for r in group:
            peers=[x for x in group if x['id']!=r['id'] and x['state']=='done']
            flags=[]
            if r['state']=='error': flags.append('SSH or execution error')
            if r['state']=='unreached': flags.append('Destination not observed')
            hs=r['hops']
            last=None
            for n,h in sorted(hs.items(),key=lambda x:int(x[0])):
                vals=[float(v) for v in h['rtt'].split(', ') if re.fullmatch(r'[0-9]+(?:\.[0-9]+)?',v)]
                if vals:
                    rt=median(vals)
                    if last and rt-last[1]>=50: flags.append(f'RTT jump: hop {last[0]} to {n}, +{rt-last[1]:.1f} ms')
                    last=(n,rt)
                votes=Counter(tuple(sorted(x['hops'][n]['ip'].split(', '))) for x in peers if n in x['hops'] and x['hops'][n]['ip']!='*')
                if votes and h['ip']!='*':
                    common,count=votes.most_common(1)[0]
                    if count>=3 and count>sum(votes.values())/2 and tuple(sorted(h['ip'].split(', ')))!=common: flags.append(f'Route differs at hop {n}')
            out.append(dict(name=r['name'],vpn=r['vpn'],source=key[0],target=key[1],protocol=key[2],peers=len(peers),silent=sum(h['ip']=='*' for h in hs.values()),flags=flags))
    return out

HTML="""<!doctype html><meta charset=utf-8><meta name="viewport" content="width=device-width, initial-scale=1"><title>VPN Tracer</title><style>
body{background:#101827;color:#e2e8f0;font:14px Arial;padding:20px}section{background:#172235;padding:16px;margin:12px 0;border-radius:10px}input,select,textarea,button{background:#26364d;color:white;padding:9px;border:1px solid #475569;border-radius:5px;margin:4px}button{cursor:pointer;background:#0369a1}table{border-collapse:collapse;width:100%}td,th{padding:9px;border-bottom:1px solid #334155;white-space:nowrap;text-align:left}small{color:#94a3b8}.scroll{overflow:auto;max-height:500px}.warn{color:#fbbf24}.done{color:#34d399}.error{color:#f87171}pre{white-space:pre-wrap}
*{box-sizing:border-box}body{margin:0;padding:24px;line-height:1.45;font:14px/1.45 system-ui,sans-serif}h1{font-size:25px;margin:0 0 18px}h2{font-size:17px;margin:0 0 12px}section{border:1px solid #334155;margin:14px 0;padding:18px;min-width:0}input,select,textarea,button{font:inherit;margin:0;min-width:0}input:not([type=checkbox]),select,textarea{width:100%}input[type=checkbox]{accent-color:#38bdf8;width:16px;height:16px}button{padding:9px 15px}button:disabled{opacity:.45;cursor:not-allowed}.toolbar{display:flex;align-items:end;gap:10px;flex-wrap:wrap;margin-bottom:14px}.toolbar label{flex:1;min-width:220px}.fields{display:grid;grid-template-columns:repeat(auto-fit,minmax(135px,1fr));gap:12px;margin-bottom:12px}label{display:grid;gap:5px;color:#cbd5e1;font-size:13px}textarea{resize:vertical;min-height:42px}.scroll{max-height:360px;border:1px solid #334155;border-radius:7px;scrollbar-color:#475569 #172235}#clients{table-layout:fixed}#clients th:first-child{width:70px}#clients td{overflow:hidden;text-overflow:ellipsis}th{position:sticky;top:0;background:#223149;z-index:1}tr:nth-child(even){background:#ffffff04}tr:hover{background:#ffffff09}#analysis td:last-child{white-space:normal;min-width:240px}#results td{min-width:95px}#results td:first-child{min-width:140px}#detail{overflow-wrap:anywhere}#msg{color:#7dd3fc;font-weight:600}.muted{color:#94a3b8}#commandBox[hidden]{display:none}@media(max-width:600px){body{padding:10px}section{padding:12px}#clients{min-width:540px}}
</style><h1>VPN TRACER</h1><section><h2>VPN clients <span id=clientCount class=muted></span></h2><div class=toolbar><label>Forwarding IP filter<textarea id=sources rows=1 placeholder="IP, IP"></textarea></label><button onclick="load()">Refresh</button><button onclick="choose(true)">All</button><button onclick="choose(false)">None</button></div><div class=scroll><table id=clients></table></div></section><section><h2>Trace settings</h2><div class=fields><label>SSH user<input id=username value=admin></label><label>Password<input id=password type=password autocomplete=off></label><label>SSH port<input id=ssh_port type=number value=22></label></div><div class=fields><label>Target IP<input id=target placeholder="Public IPv4"></label><label>Protocol<select id=protocol onchange="mode()"><option>FULL</option><option>UDP</option><option>ICMP</option><option>TCP</option>__COMMAND__</select></label><label>Port<input id=target_port type=number value=443></label><label>Hops<input id=max_hops type=number value=30></label><label>Probes<input id=probes type=number value=3></label><label>Wait (s)<input id=wait type=number value=2></label></div><label id=commandBox hidden>SSH command<textarea id=command rows=3 placeholder="Command to execute"></textarea></label><div class=toolbar style="margin:12px 0 0;align-items:center"><button id=start onclick="start()">Run</button><span id=msg></span></div></section><section><h2>Automatic analysis</h2><p>Differences are not proof of DPI. Silent hops are not packet loss.</p><div class=scroll><table id=analysis></table></div><h2>Full diagnostics</h2><div class=scroll><table id=metrics></table></div><h2>Route groups / topology edges</h2><pre id=topology></pre><h2>Live routes</h2><div class=scroll><table id=results></table></div><pre id=detail></pre></section><section><h2>History</h2><button onclick="historyLoad()">Refresh history</button> <button onclick="exportJSON()">Export JSON</button><div class=scroll><table id=history></table></div></section>
<script>
const $=id=>document.getElementById(id), esc=x=>String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let list=[],shown=[],old=[],lastDone=-1;
async function api(path,data){let o={headers:{'X-Token':'__TOKEN__'},cache:'no-store'};if(data!==undefined){o.method='POST';o.headers['Content-Type']='application/json';o.body=JSON.stringify(data)}let r=await fetch(path,o),v=await r.json();if(!r.ok)throw Error(v.error);return v}
function sources(){return $('sources').value.split(/[\\s,;]+/).filter(Boolean)}
async function load(){try{list=(await api('/clients')).filter(c=>!sources().length||sources().includes(c.source));$('clients').innerHTML='<tr><th>Select</th><th>User</th><th>VPN IP</th><th>Forwarding IP</th></tr>'+list.map((c,i)=>'<tr><td><input type=checkbox checked onchange=count() data-i='+i+'></td><td>'+esc(c.name)+'</td><td>'+esc(c.vpn)+'</td><td>'+esc(c.source)+'</td></tr>').join('');count()}catch(e){$('msg').textContent=e.message}}
function mode(){$('commandBox').hidden=$('protocol').value!=='COMMAND'}
function count(){$('clientCount').textContent='('+document.querySelectorAll('#clients input:checked').length+' / '+list.length+')'}
function choose(v){document.querySelectorAll('#clients input').forEach(x=>x.checked=v);count()}
async function start(){try{let d={ids:[...document.querySelectorAll('#clients input:checked')].map(x=>list[x.dataset.i].id),sources:sources()};for(let k of ['username','password','ssh_port','target','protocol','target_port','max_hops','probes','wait','command'])d[k]=$(k).value;if(d.protocol==='COMMAND'&&!confirm('Execute on '+d.ids.length+' routers?'))return;await api('/start',d);await poll()}catch(e){$('msg').textContent=e.message}}
function render(rows){shown=rows;let max=Math.max(0,...rows.flatMap(r=>Object.keys(r.hops).map(Number))), common={};for(let i=1;i<=max;i++){let counts={};for(let r of rows){let h=r.hops[i]?.ip;if(h&&h!=='*')counts[h]=(counts[h]||0)+1}let sorted=Object.entries(counts).sort((a,b)=>b[1]-a[1]);if(sorted[0]?.[1]>=2&&sorted[0][1]>(sorted[1]?.[1]||0))common[i]=sorted[0][0]}$('results').innerHTML='<tr><th>User</th><th>VPN IP</th><th>Source</th><th>Status</th>'+Array.from({length:max},(_,i)=>'<th>Hop '+(i+1)+'</th>').join('')+'<th>Output</th></tr>'+rows.map((r,j)=>'<tr><td>'+esc(r.name)+'</td><td>'+esc(r.vpn)+'</td><td>'+esc(r.source)+'</td><td class='+esc(r.state)+'>'+esc(r.state)+'</td>'+Array.from({length:max},(_,k)=>{let h=r.hops[k+1],v=h?.ip||'—';return '<td class="'+(common[k+1]&&v!=='*'&&v!=='—'&&v!==common[k+1]?'warn':'')+'">'+esc(v)+'<br><small>'+esc(h?.rtt||'')+'</small></td>'}).join('')+'<td><button onclick="detail('+j+')">Open</button></td></tr>').join('')}
async function exportJSON(){let r=await api('/export');let u=URL.createObjectURL(new Blob([JSON.stringify(r,null,2)],{type:'application/json'}));let a=document.createElement('a');a.href=u;a.download='vpn-tracer.json';a.click();URL.revokeObjectURL(u)}
function metrics(j){$('metrics').innerHTML='<tr><th>User</th><th>Forwarder</th><th>RTT avg</th><th>P95</th><th>Jitter</th><th>Loss %</th><th>ICMP</th><th>UDP</th><th>TCP</th><th>Connect</th><th>TLS</th></tr>'+Object.values(j.rows).filter(r=>r.tests).map(r=>{let t=r.tests,p=t.PING||{},fmt=x=>typeof x==='number'?x.toFixed(2):'—',trace=k=>t[k]?.reached?'reached':t[k]?.status==='ok'?'not observed':t[k]?.status||'—';return '<tr>'+[r.name,r.source,fmt(p.avg),fmt(p.p95),fmt(p.jitter),fmt(p.loss),trace('ICMP'),trace('UDP'),trace('TCP'),t.CONNECT?.status,t.TLS?.status].map(v=>'<td>'+esc(v)+'</td>').join('')+'</tr>'}).join('');$('topology').textContent=JSON.stringify(j.topology,null,2)}
function detail(i){$('detail').textContent=shown[i].error+'\\n'+shown[i].output}
async function poll(){try{let j=await api('/job');$('start').disabled=j.done<j.total;$('msg').textContent=j.done+'/'+j.total;render(Object.values(j.rows));metrics(j);if(j.done!==lastDone){lastDone=j.done;historyLoad()}$('analysis').innerHTML='<tr><th>User</th><th>VPN IP</th><th>Source</th><th>Peers</th><th>Silent hops</th><th>Observations</th></tr>'+j.analysis.map(r=>'<tr><td>'+esc(r.name)+'</td><td>'+esc(r.vpn)+'</td><td>'+esc(r.source)+'</td><td>'+r.peers+'</td><td>'+r.silent+'</td><td>'+esc(r.flags.join('; ')||'No flagged observations')+'</td></tr>').join('')}catch(e){$('msg').textContent=e.message}}
async function historyLoad(){try{old=await api('/history');$('history').innerHTML='<tr><th>Date</th><th>User</th><th>VPN IP</th><th>Target</th><th>Status</th><th>Output</th></tr>'+ (old.length?old.map((r,i)=>'<tr><td>'+esc(r.created)+'</td><td>'+esc(r.name)+'</td><td>'+esc(r.vpn)+'</td><td>'+esc(r.target)+'</td><td>'+esc(r.state)+'</td><td><button onclick="showOld('+i+')">Open</button></td></tr>').join(''):'<tr><td colspan=6>No saved results</td></tr>')}catch(e){$('history').textContent='History error: '+e.message}}
function showOld(i){$('detail').textContent=old[i].error+'\\n'+old[i].output;$('detail').scrollIntoView()}
mode();load();poll();historyLoad();setInterval(poll,1000);
</script>"""
class Handler(BaseHTTPRequestHandler):
    def send(self,v,status=200,html=False):
        b=(v if html else json.dumps(v)).encode()
        self.send_response(status); self.send_header('Content-Type','text/html; charset=utf-8' if html else 'application/json'); self.send_header('Cache-Control','no-store'); self.send_header('X-Frame-Options','DENY'); self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)
    def auth(self):
        expected='Basic '+base64.b64encode(('admin:'+password).encode()).decode()
        if hmac.compare_digest(expected,self.headers.get('Authorization','')): return True
        self.send_response(401); self.send_header('WWW-Authenticate','Basic realm="VPN Tracer"'); self.end_headers(); return False
    def do_GET(self):
        if not self.auth(): return
        try:
            if self.path=='/': self.send(HTML.replace('__TOKEN__',token).replace('__COMMAND__','<option>COMMAND</option>' if a.enable_commands else ''),html=True)
            elif self.path=='/clients': self.send(clients())
            elif self.path=='/job':
                with lock: snapshot=json.loads(json.dumps(job))
                snapshot['analysis']=analyze(list(snapshot['rows'].values()))
                snapshot['topology']=topology(list(snapshot['rows'].values()))
                self.send(snapshot)
            elif self.path in ('/history','/export'):
                with sqlite3.connect(base/'history.db') as db:
                    db.execute('CREATE TABLE IF NOT EXISTS tracer_runs_v2 (created TEXT DEFAULT CURRENT_TIMESTAMP, data TEXT)')
                    rows=[dict(json.loads(v),created=t) for t,v in db.execute('SELECT created,data FROM tracer_runs_v2 ORDER BY rowid DESC'+(' LIMIT 200' if self.path=='/history' else ''))]
                    cols={c[1] for c in db.execute('PRAGMA table_info(runs)')}
                    if {'created','data'}<=cols:
                        for t,v in db.execute('SELECT created,data FROM runs ORDER BY rowid DESC LIMIT 200'):
                            try: rows.append(dict(json.loads(v),created=t))
                            except (ValueError,TypeError): pass
                    rows=sorted(rows,key=lambda r:str(r.get('created','')),reverse=True)
                    self.send(rows[:200] if self.path=='/history' else rows)
            else: self.send({'error':'Not found'},404)
        except Exception as e: self.send({'error':str(e)},400)
    def do_POST(self):
        if not self.auth(): return
        if self.path!='/start' or not hmac.compare_digest(token,self.headers.get('X-Token','')): self.send({'error':'Forbidden'},403); return
        try:
            n=int(self.headers.get('Content-Length',0))
            if not 0<n<=262144: raise ValueError('Invalid request size')
            d=json.loads(self.rfile.read(n))
            if d['protocol'] not in ('UDP','ICMP','TCP','FULL','COMMAND'): raise ValueError('Invalid protocol')
            if d['protocol']=='COMMAND':
                if not a.enable_commands or not d['command'].strip(): raise ValueError('Commands disabled or empty')
                d['target']='-'
            else: d['target']=ip(d['target'])
            for k,limit in [('ssh_port',65535),('target_port',65535),('max_hops',64),('probes',5),('wait',5)]:
                d[k]=int(d[k])
                if not 1<=d[k]<=limit: raise ValueError(k)
            sources={ip(x) for x in d['sources']}
            chosen=[c for c in clients() if c['id'] in d['ids'] and (not sources or c['source'] in sources)]
            if not 0<len(chosen)<=1000: raise ValueError('Select 1-1000 clients')
            with lock:
                if job['done']<job['total']: raise ValueError('Job running')
                job.update(rows={},done=0,total=len(chosen))
            for c in chosen: pool.submit(run,c,d)
            self.send({'ok':True})
        except Exception as e: self.send({'error':str(e)},400)
    def log_message(self,fmt,*args):
        if 'GET /job' not in fmt%args: super().log_message(fmt,*args)
class TLSServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        import sys
        exc=sys.exc_info()[1]
        if isinstance(exc, (ssl.SSLError, ConnectionResetError, BrokenPipeError, TimeoutError)):
            return
        super().handle_error(request, client_address)

def tls_context():
    directory=base/'tls'
    directory.mkdir(mode=0o700,exist_ok=True)
    cert=directory/'cert.pem'
    key=directory/'key.pem'
    manifest=directory/'names.txt'
    policy='generic-100-years-v1'
    valid=False
    if cert.exists() and key.exists() and manifest.exists() and manifest.read_text()==policy:
        valid=subprocess.run(['openssl','x509','-checkend','86400','-noout','-in',str(cert)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0
    if not valid:
        with tempfile.TemporaryDirectory(dir=directory) as tmp:
            c=Path(tmp)/'cert.pem'; k=Path(tmp)/'key.pem'
            subprocess.run(['openssl','req','-x509','-newkey','rsa:3072','-nodes','-sha256','-days','36525','-subj','/CN=VPN Tracer','-keyout',str(k),'-out',str(c)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            k.chmod(0o600)
            os.replace(k,key); os.replace(c,cert)
            manifest.write_text(policy)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(cert),str(key))
    return ctx

if __name__=='__main__':
    ctx=tls_context()
    server=TLSServer((a.bind,a.port),Handler)
    server.socket=ctx.wrap_socket(server.socket,server_side=True,do_handshake_on_connect=False)
    print(f'URL: https://{a.bind}:{a.port}\\nUsername: admin\\nPassword: {password}',flush=True)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close(); pool.shutdown(wait=True)
,r['output'],flags=re.M)
    tests={}
    for i in range(1,len(sections)-1,2):
        name,body=sections[i:i+2]
        rc=re.search(r'^=== RC:(\d+) ===',body,re.M)
        status='unsupported' if 'UNSUPPORTED' in body else ('ok' if rc and rc[1]=='0' else 'failed' if rc else 'incomplete')
        t={'status':status}
        if name in ('ICMP','UDP','TCP'):
            t['hops']=hops(body)
            t['reached']=any(r['target'] in h['ip'].split(', ') for h in t['hops'].values())
        if name=='PING':
            vals=[float(x) for x in re.findall(r'time[=<]([\d.]+)\s*ms',body)]
            loss=re.search(r'([\d.]+)%\s*packet loss',body)
            if loss: t['loss']=float(loss[1])
            if vals:
                ordered=sorted(vals)
                t.update(min=min(vals),avg=statistics.mean(vals),median=statistics.median(vals),max=max(vals),p95=ordered[max(0,(95*len(vals)+99)//100-1)],jitter=statistics.mean(abs(x-y) for x,y in zip(vals,vals[1:])) if len(vals)>1 else None)
        if name=='TLS':
            t['status']='ok' if re.search(r'(?:Cipher is (?!\(NONE\))\S+|Ciphersuite: \S+)',body) else status if status!='ok' else 'unconfirmed'
        tests[name]=t
    r['tests']=tests
    r['hops']=tests.get('UDP',{}).get('hops',{})
    return tests
def topology(rows):
    from collections import Counter
    edges=Counter(); groups=Counter(); forwarding={}
    for r in rows:
        if r.get('state')=='running' or r.get('protocol')=='COMMAND': continue
        routes={k:v.get('hops',{}) for k,v in r.get('tests',{}).items() if k in ('ICMP','UDP','TCP')} or {r['protocol']:r.get('hops',{})}
        for proto,hs in routes.items():
            seq=tuple(h['ip'] for _,h in sorted(hs.items(),key=lambda x:int(x[0])))
            if not seq: continue
            groups[(r['source'],proto,seq)]+=1
            for x,y in zip(seq,seq[1:]):
                if '*' not in (x,y): edges[(proto,x,y)]+=1
        p=r.get('tests',{}).get('PING',{})
        f=forwarding.setdefault(r['source'],{'clients':0,'rtt':[],'loss':[]})
        f['clients']+=1
        if 'avg' in p: f['rtt'].append(p['avg'])
        if 'loss' in p: f['loss'].append(p['loss'])
    return {'edges':[dict(protocol=k[0],source=k[1],target=k[2],count=v) for k,v in edges.most_common()], 'groups':[dict(source=k[0],protocol=k[1],route=k[2],count=v) for k,v in groups.most_common()], 'forwarding':forwarding}

def run(c,d):
    r=dict(c,target=d['target'],protocol=d['protocol'],output='',hops={},state='running',error='')
    def publish():
        with lock: job['rows'][c['id']]=json.loads(json.dumps(r))
    publish()
    proc=None
    try:
        target=d['target']; proto=d['protocol']
        if proto=='COMMAND': command=d['command']
        else:
            flags={'ICMP':'-I','UDP':'','TCP':'-T'}[proto]
            trace=f"traceroute {flags} -n -m {d['max_hops']} -q {d['probes']} -w {d['wait']}"
            if proto!='ICMP': trace+=f" -p {d['target_port']}"
            command=f"""route=$(ip route get {target}) || exit 20
printf 'ROUTE: %s\\n' "$route"
dev=$(printf '%s\\n' "$route" | awk '{{for(i=1;i<NF;i++) if($i=="dev") {{print $(i+1);exit}}}}')
case "$dev" in ''|tun*|tap*|wg*|awg*|vpn*|ovpn*) echo 'Invalid or VPN route'; exit 21;; esac
"""
            if proto=='TCP': command+="traceroute --help 2>&1 | grep -q -- '-T' || { echo 'TCP traceroute unsupported'; exit 22; }\n"
            command+=trace+' -i "$dev" '+target
        env=os.environ.copy(); env['SSHPASS']=d['password']
        cmd=['sshpass','-e','ssh','-T','-o','LogLevel=ERROR','-o','ConnectTimeout=10','-o','ServerAliveInterval=5','-o','ServerAliveCountMax=2','-o','NumberOfPasswordPrompts=1','-o','PubkeyAuthentication=no','-o','PreferredAuthentications=password,keyboard-interactive','-o','StrictHostKeyChecking='+('accept-new' if a.trust_new_hosts else 'yes'),'-o','UserKnownHostsFile='+str(base/'known_hosts'),'-p',str(d['ssh_port']),'-l',d['username'],c['vpn'],command]
        print('[SSH]',c['name'],c['vpn'],flush=True)
        proc=subprocess.Popen(cmd,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,start_new_session=True)
        deadline=time.monotonic()+max(120,d['max_hops']*d['probes']*d['wait']+30)
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout,selectors.EVENT_READ)
            buf=b''
            while True:
                if time.monotonic()>deadline: raise TimeoutError('SSH timeout')
                if not sel.select(.25): continue
                chunk=os.read(proc.stdout.fileno(),4096)
                if not chunk: break
                buf+=chunk
                if len(buf)>1048576: raise ValueError('Output limit')
                print('['+c['vpn']+']',chunk.decode(errors='replace'),end='',flush=True)
                r['output']=buf.decode(errors='replace')
                if proto!='COMMAND': r['hops']=hops(r['output'])
                publish()
        rc=proc.wait(timeout=5)
        if rc: raise RuntimeError('Exit code '+str(rc))
        r['state']='done' if proto=='COMMAND' or any(target in h['ip'].split(', ') for h in r['hops'].values()) else 'unreached'
    except Exception as e: r['error']=str(e); r['state']='error'
    finally:
        if proc and proc.poll() is None:
            import signal
            try: os.killpg(proc.pid,signal.SIGKILL)
            except ProcessLookupError: pass
            proc.wait()
        try:
            with sqlite3.connect(base/'history.db',timeout=20) as db:
                db.execute('CREATE TABLE IF NOT EXISTS tracer_runs_v2 (created TEXT DEFAULT CURRENT_TIMESTAMP, data TEXT)')
                db.execute('INSERT INTO tracer_runs_v2(data) VALUES (?)',(json.dumps(r),))
        except sqlite3.Error as e:
            print(f'History write failed: {e}',flush=True)
        finally:
            with lock:
                job['rows'][c['id']]=r
                job['done']+=1
def analyze(rows):
    from statistics import median
    from collections import Counter
    groups={}
    for r in rows:
        if r['protocol']!='COMMAND' and r['state']!='running':
            groups.setdefault((r['source'],r['target'],r['protocol']),[]).append(r)
    out=[]
    for key, group in groups.items():
        for r in group:
            peers=[x for x in group if x['id']!=r['id'] and x['state']=='done']
            flags=[]
            if r['state']=='error': flags.append('SSH or execution error')
            if r['state']=='unreached': flags.append('Destination not observed')
            hs=r['hops']
            last=None
            for n,h in sorted(hs.items(),key=lambda x:int(x[0])):
                vals=[float(v) for v in h['rtt'].split(', ') if re.fullmatch(r'[0-9]+(?:\.[0-9]+)?',v)]
                if vals:
                    rt=median(vals)
                    if last and rt-last[1]>=50: flags.append(f'RTT jump: hop {last[0]} to {n}, +{rt-last[1]:.1f} ms')
                    last=(n,rt)
                votes=Counter(tuple(sorted(x['hops'][n]['ip'].split(', '))) for x in peers if n in x['hops'] and x['hops'][n]['ip']!='*')
                if votes and h['ip']!='*':
                    common,count=votes.most_common(1)[0]
                    if count>=3 and count>sum(votes.values())/2 and tuple(sorted(h['ip'].split(', ')))!=common: flags.append(f'Route differs at hop {n}')
            out.append(dict(name=r['name'],vpn=r['vpn'],source=key[0],target=key[1],protocol=key[2],peers=len(peers),silent=sum(h['ip']=='*' for h in hs.values()),flags=flags))
    return out

HTML="""<!doctype html><meta charset=utf-8><meta name="viewport" content="width=device-width, initial-scale=1"><title>VPN Tracer</title><style>
body{background:#101827;color:#e2e8f0;font:14px Arial;padding:20px}section{background:#172235;padding:16px;margin:12px 0;border-radius:10px}input,select,textarea,button{background:#26364d;color:white;padding:9px;border:1px solid #475569;border-radius:5px;margin:4px}button{cursor:pointer;background:#0369a1}table{border-collapse:collapse;width:100%}td,th{padding:9px;border-bottom:1px solid #334155;white-space:nowrap;text-align:left}small{color:#94a3b8}.scroll{overflow:auto;max-height:500px}.warn{color:#fbbf24}.done{color:#34d399}.error{color:#f87171}pre{white-space:pre-wrap}
*{box-sizing:border-box}body{margin:0;padding:24px;line-height:1.45;font:14px/1.45 system-ui,sans-serif}h1{font-size:25px;margin:0 0 18px}h2{font-size:17px;margin:0 0 12px}section{border:1px solid #334155;margin:14px 0;padding:18px;min-width:0}input,select,textarea,button{font:inherit;margin:0;min-width:0}input:not([type=checkbox]),select,textarea{width:100%}input[type=checkbox]{accent-color:#38bdf8;width:16px;height:16px}button{padding:9px 15px}button:disabled{opacity:.45;cursor:not-allowed}.toolbar{display:flex;align-items:end;gap:10px;flex-wrap:wrap;margin-bottom:14px}.toolbar label{flex:1;min-width:220px}.fields{display:grid;grid-template-columns:repeat(auto-fit,minmax(135px,1fr));gap:12px;margin-bottom:12px}label{display:grid;gap:5px;color:#cbd5e1;font-size:13px}textarea{resize:vertical;min-height:42px}.scroll{max-height:360px;border:1px solid #334155;border-radius:7px;scrollbar-color:#475569 #172235}#clients{table-layout:fixed}#clients th:first-child{width:70px}#clients td{overflow:hidden;text-overflow:ellipsis}th{position:sticky;top:0;background:#223149;z-index:1}tr:nth-child(even){background:#ffffff04}tr:hover{background:#ffffff09}#analysis td:last-child{white-space:normal;min-width:240px}#results td{min-width:95px}#results td:first-child{min-width:140px}#detail{overflow-wrap:anywhere}#msg{color:#7dd3fc;font-weight:600}.muted{color:#94a3b8}#commandBox[hidden]{display:none}@media(max-width:600px){body{padding:10px}section{padding:12px}#clients{min-width:540px}}
</style><h1>VPN TRACER</h1><section><h2>VPN clients <span id=clientCount class=muted></span></h2><div class=toolbar><label>Forwarding IP filter<textarea id=sources rows=1 placeholder="IP, IP"></textarea></label><button onclick="load()">Refresh</button><button onclick="choose(true)">All</button><button onclick="choose(false)">None</button></div><div class=scroll><table id=clients></table></div></section><section><h2>Trace settings</h2><div class=fields><label>SSH user<input id=username value=admin></label><label>Password<input id=password type=password autocomplete=off></label><label>SSH port<input id=ssh_port type=number value=22></label></div><div class=fields><label>Target IP<input id=target placeholder="Public IPv4"></label><label>Protocol<select id=protocol onchange="mode()"><option>UDP</option><option>ICMP</option><option>TCP</option>__COMMAND__</select></label><label>Port<input id=target_port type=number value=443></label><label>Hops<input id=max_hops type=number value=20></label><label>Probes<input id=probes type=number value=1></label><label>Wait (s)<input id=wait type=number value=1></label></div><label id=commandBox hidden>SSH command<textarea id=command rows=3 placeholder="Command to execute"></textarea></label><div class=toolbar style="margin:12px 0 0;align-items:center"><button id=start onclick="start()">Run</button><span id=msg></span></div></section><section><h2>Automatic analysis</h2><p>Differences are not proof of DPI. Silent hops are not packet loss.</p><div class=scroll><table id=analysis></table></div><h2>Live routes</h2><div class=scroll><table id=results></table></div><pre id=detail></pre></section><section><h2>History</h2><button onclick="historyLoad()">Refresh history</button><div class=scroll><table id=history></table></div></section>
<script>
const $=id=>document.getElementById(id), esc=x=>String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let list=[],shown=[],old=[],lastDone=-1;
async function api(path,data){let o={headers:{'X-Token':'__TOKEN__'},cache:'no-store'};if(data!==undefined){o.method='POST';o.headers['Content-Type']='application/json';o.body=JSON.stringify(data)}let r=await fetch(path,o),v=await r.json();if(!r.ok)throw Error(v.error);return v}
function sources(){return $('sources').value.split(/[\\s,;]+/).filter(Boolean)}
async function load(){try{list=(await api('/clients')).filter(c=>!sources().length||sources().includes(c.source));$('clients').innerHTML='<tr><th>Select</th><th>User</th><th>VPN IP</th><th>Forwarding IP</th></tr>'+list.map((c,i)=>'<tr><td><input type=checkbox checked onchange=count() data-i='+i+'></td><td>'+esc(c.name)+'</td><td>'+esc(c.vpn)+'</td><td>'+esc(c.source)+'</td></tr>').join('');count()}catch(e){$('msg').textContent=e.message}}
function mode(){$('commandBox').hidden=$('protocol').value!=='COMMAND'}
function count(){$('clientCount').textContent='('+document.querySelectorAll('#clients input:checked').length+' / '+list.length+')'}
function choose(v){document.querySelectorAll('#clients input').forEach(x=>x.checked=v);count()}
async function start(){try{let d={ids:[...document.querySelectorAll('#clients input:checked')].map(x=>list[x.dataset.i].id),sources:sources()};for(let k of ['username','password','ssh_port','target','protocol','target_port','max_hops','probes','wait','command'])d[k]=$(k).value;if(d.protocol==='COMMAND'&&!confirm('Execute on '+d.ids.length+' routers?'))return;await api('/start',d);await poll()}catch(e){$('msg').textContent=e.message}}
function render(rows){shown=rows;let max=Math.max(0,...rows.flatMap(r=>Object.keys(r.hops).map(Number))), common={};for(let i=1;i<=max;i++){let counts={};for(let r of rows){let h=r.hops[i]?.ip;if(h&&h!=='*')counts[h]=(counts[h]||0)+1}let sorted=Object.entries(counts).sort((a,b)=>b[1]-a[1]);if(sorted[0]?.[1]>=2&&sorted[0][1]>(sorted[1]?.[1]||0))common[i]=sorted[0][0]}$('results').innerHTML='<tr><th>User</th><th>VPN IP</th><th>Source</th><th>Status</th>'+Array.from({length:max},(_,i)=>'<th>Hop '+(i+1)+'</th>').join('')+'<th>Output</th></tr>'+rows.map((r,j)=>'<tr><td>'+esc(r.name)+'</td><td>'+esc(r.vpn)+'</td><td>'+esc(r.source)+'</td><td class='+esc(r.state)+'>'+esc(r.state)+'</td>'+Array.from({length:max},(_,k)=>{let h=r.hops[k+1],v=h?.ip||'—';return '<td class="'+(common[k+1]&&v!=='*'&&v!=='—'&&v!==common[k+1]?'warn':'')+'">'+esc(v)+'<br><small>'+esc(h?.rtt||'')+'</small></td>'}).join('')+'<td><button onclick="detail('+j+')">Open</button></td></tr>').join('')}
function detail(i){$('detail').textContent=shown[i].error+'\\n'+shown[i].output}
async function poll(){try{let j=await api('/job');$('start').disabled=j.done<j.total;$('msg').textContent=j.done+'/'+j.total;render(Object.values(j.rows));if(j.done!==lastDone){lastDone=j.done;historyLoad()}$('analysis').innerHTML='<tr><th>User</th><th>VPN IP</th><th>Source</th><th>Peers</th><th>Silent hops</th><th>Observations</th></tr>'+j.analysis.map(r=>'<tr><td>'+esc(r.name)+'</td><td>'+esc(r.vpn)+'</td><td>'+esc(r.source)+'</td><td>'+r.peers+'</td><td>'+r.silent+'</td><td>'+esc(r.flags.join('; ')||'No flagged observations')+'</td></tr>').join('')}catch(e){$('msg').textContent=e.message}}
async function historyLoad(){try{old=await api('/history');$('history').innerHTML='<tr><th>Date</th><th>User</th><th>VPN IP</th><th>Target</th><th>Status</th><th>Output</th></tr>'+ (old.length?old.map((r,i)=>'<tr><td>'+esc(r.created)+'</td><td>'+esc(r.name)+'</td><td>'+esc(r.vpn)+'</td><td>'+esc(r.target)+'</td><td>'+esc(r.state)+'</td><td><button onclick="showOld('+i+')">Open</button></td></tr>').join(''):'<tr><td colspan=6>No saved results</td></tr>')}catch(e){$('history').textContent='History error: '+e.message}}
function showOld(i){$('detail').textContent=old[i].error+'\\n'+old[i].output;$('detail').scrollIntoView()}
mode();load();poll();historyLoad();setInterval(poll,1000);
</script>"""
class Handler(BaseHTTPRequestHandler):
    def send(self,v,status=200,html=False):
        b=(v if html else json.dumps(v)).encode()
        self.send_response(status); self.send_header('Content-Type','text/html; charset=utf-8' if html else 'application/json'); self.send_header('Cache-Control','no-store'); self.send_header('X-Frame-Options','DENY'); self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)
    def auth(self):
        expected='Basic '+base64.b64encode(('admin:'+password).encode()).decode()
        if hmac.compare_digest(expected,self.headers.get('Authorization','')): return True
        self.send_response(401); self.send_header('WWW-Authenticate','Basic realm="VPN Tracer"'); self.end_headers(); return False
    def do_GET(self):
        if not self.auth(): return
        try:
            if self.path=='/': self.send(HTML.replace('__TOKEN__',token).replace('__COMMAND__','<option>COMMAND</option>' if a.enable_commands else ''),html=True)
            elif self.path=='/clients': self.send(clients())
            elif self.path=='/job':
                with lock: snapshot=json.loads(json.dumps(job))
                snapshot['analysis']=analyze(list(snapshot['rows'].values()))
                self.send(snapshot)
            elif self.path=='/history':
                with sqlite3.connect(base/'history.db') as db:
                    db.execute('CREATE TABLE IF NOT EXISTS tracer_runs_v2 (created TEXT DEFAULT CURRENT_TIMESTAMP, data TEXT)')
                    rows=[dict(json.loads(v),created=t) for t,v in db.execute('SELECT created,data FROM tracer_runs_v2 ORDER BY rowid DESC LIMIT 200')]
                    cols={c[1] for c in db.execute('PRAGMA table_info(runs)')}
                    if {'created','data'}<=cols:
                        for t,v in db.execute('SELECT created,data FROM runs ORDER BY rowid DESC LIMIT 200'):
                            try: rows.append(dict(json.loads(v),created=t))
                            except (ValueError,TypeError): pass
                    self.send(sorted(rows,key=lambda r:str(r.get('created','')),reverse=True)[:200])
            else: self.send({'error':'Not found'},404)
        except Exception as e: self.send({'error':str(e)},400)
    def do_POST(self):
        if not self.auth(): return
        if self.path!='/start' or not hmac.compare_digest(token,self.headers.get('X-Token','')): self.send({'error':'Forbidden'},403); return
        try:
            n=int(self.headers.get('Content-Length',0))
            if not 0<n<=262144: raise ValueError('Invalid request size')
            d=json.loads(self.rfile.read(n))
            if d['protocol'] not in ('UDP','ICMP','TCP','COMMAND'): raise ValueError('Invalid protocol')
            if d['protocol']=='COMMAND':
                if not a.enable_commands or not d['command'].strip(): raise ValueError('Commands disabled or empty')
                d['target']='-'
            else: d['target']=ip(d['target'])
            for k,limit in [('ssh_port',65535),('target_port',65535),('max_hops',64),('probes',5),('wait',5)]:
                d[k]=int(d[k])
                if not 1<=d[k]<=limit: raise ValueError(k)
            sources={ip(x) for x in d['sources']}
            chosen=[c for c in clients() if c['id'] in d['ids'] and (not sources or c['source'] in sources)]
            if not 0<len(chosen)<=1000: raise ValueError('Select 1-1000 clients')
            with lock:
                if job['done']<job['total']: raise ValueError('Job running')
                job.update(rows={},done=0,total=len(chosen))
            for c in chosen: pool.submit(run,c,d)
            self.send({'ok':True})
        except Exception as e: self.send({'error':str(e)},400)
    def log_message(self,fmt,*args):
        if 'GET /job' not in fmt%args: super().log_message(fmt,*args)
class TLSServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        import sys
        exc=sys.exc_info()[1]
        if isinstance(exc, (ssl.SSLError, ConnectionResetError, BrokenPipeError, TimeoutError)):
            return
        super().handle_error(request, client_address)

def tls_context():
    directory=base/'tls'
    directory.mkdir(mode=0o700,exist_ok=True)
    cert=directory/'cert.pem'
    key=directory/'key.pem'
    manifest=directory/'names.txt'
    policy='generic-100-years-v1'
    valid=False
    if cert.exists() and key.exists() and manifest.exists() and manifest.read_text()==policy:
        valid=subprocess.run(['openssl','x509','-checkend','86400','-noout','-in',str(cert)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0
    if not valid:
        with tempfile.TemporaryDirectory(dir=directory) as tmp:
            c=Path(tmp)/'cert.pem'; k=Path(tmp)/'key.pem'
            subprocess.run(['openssl','req','-x509','-newkey','rsa:3072','-nodes','-sha256','-days','36525','-subj','/CN=VPN Tracer','-keyout',str(k),'-out',str(c)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            k.chmod(0o600)
            os.replace(k,key); os.replace(c,cert)
            manifest.write_text(policy)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(cert),str(key))
    return ctx

if __name__=='__main__':
    ctx=tls_context()
    server=TLSServer((a.bind,a.port),Handler)
    server.socket=ctx.wrap_socket(server.socket,server_side=True,do_handshake_on_connect=False)
    print(f'URL: https://{a.bind}:{a.port}\\nUsername: admin\\nPassword: {password}',flush=True)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close(); pool.shutdown(wait=True)
