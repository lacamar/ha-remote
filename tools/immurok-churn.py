import socket, time, sys, threading
P = "/run/immurok/pam.sock"
def auth(hold, tag):
    s = socket.socket(socket.AF_UNIX); s.settimeout(5)
    t0 = time.monotonic(); s.connect(P); s.send(b"AUTH:lm:sudo:hints")
    s.settimeout(hold)
    try:
        data = s.recv(256)
    except socket.timeout:
        data = b"<held>"
    s.close()
    return data.decode(errors="replace").strip(), round(time.monotonic() - t0, 3)
def status():
    s = socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(P); s.send(b"STATUS\n")
    d = s.recv(512); s.close(); return d.decode(errors="replace").strip()[:80]
print("status", status())
res = {}
for i in range(30):
    a = auth(0.15, i)
    b = auth(0.05, i)
    res.setdefault((a[0][:20], b[0][:20]), 0); res[(a[0][:20], b[0][:20])] += 1
print("cancel-then-immediate", res)
gaps = []
for d in (0, 0.05, 0.1, 0.2, 0.4, 0.8):
    auth(0.15, 0); time.sleep(d); gaps.append((d, auth(0.05, 0)[0][:20]))
print("gap-after-cancel", gaps)
out = []
def w(): out.append(auth(0.5, 0)[0][:20])
ts = [threading.Thread(target=w) for _ in range(40)]
[t.start() for t in ts]; [t.join() for t in ts]
print("parallel40", {k: out.count(k) for k in set(out)})
time.sleep(1)
print("after", auth(0.3, 0), "status", status())
