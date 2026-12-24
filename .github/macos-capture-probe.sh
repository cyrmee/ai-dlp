#!/bin/bash
# Can macOS's own firewall (pf) hand an app's HTTPS to a local proxy, leave the proxy's own
# traffic alone, and say where the connection was going? For a throwaway CI machine only: it
# replaces the firewall's rules.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true ]] || { echo "for GitHub's machines only" >&2; exit 2; }
sw_vers
work=$(mktemp -d)
cat > "$work/server.py" <<'PY'
import socket
s = socket.create_server(("127.0.0.1", 18443))
while True:
    c, peer = s.accept()
    c.settimeout(5)
    try:
        hello = c.recv(4096)
    except OSError:
        hello = b""
    print("caught", peer, "tls" if hello[:1] == b"\x16" else "other", b"example.com" in hello, flush=True)
    import time; time.sleep(3)
    c.close()
PY
sudo python3 "$work/server.py" > "$work/log" 2>&1 &
cat > "$work/pf.conf" <<'PF'
rdr pass on lo0 inet proto tcp from any to any port 443 -> 127.0.0.1 port 18443
pass out quick inet proto tcp from any to any port 443 user root
pass out route-to (lo0 127.0.0.1) inet proto tcp from any to any port 443 user != root keep state
PF
sleep 1
sudo pfctl -nf "$work/pf.conf"
sudo pfctl -Ef "$work/pf.conf" 2>&1 || true
trap 'sudo pfctl -d 2>/dev/null || true' EXIT
address=$(dig +short example.com A | grep -E '^[0-9.]+$' | head -1)
echo "== as a user (should reach the proxy)"
curl -sS -m 6 --resolve "example.com:443:$address" https://example.com/ -o /dev/null & app=$!
sleep 1.5
echo "== firewall states"
sudo pfctl -s state | grep -E '18443|:443' | tee "$work/states" || true
wait $app || echo "curl ended with $? (expected: the probe answers nothing)"
echo "== as the proxy's account, root (should go out directly)"
direct=0; sudo curl -sS -m 15 --resolve "example.com:443:$address" https://example.com/ -o /dev/null -w '%{http_code}\n' || direct=$?
cat "$work/log"
grep -q "caught.*tls True" "$work/log" && echo "PASS capture" || { echo "FAIL capture"; exit 1; }
[[ $direct == 0 ]] && echo "PASS the proxy's own traffic goes out" || { echo "FAIL own traffic"; exit 1; }
grep -q "$address:443" "$work/states" && echo "PASS the original destination is known" || { echo "FAIL destination"; exit 1; }
