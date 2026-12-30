# Two-System Live Demo Guide (Real IP Blocking & Layer 0 Quarantine)

This guide gives you the single best way to demonstrate Hybrid IDS / IPS across two real machines so your mentor can watch:

1. A normal request from System B pass (`HTTP 200 ALLOWED`) with System B's real IP.
2. An attack from System B get detected (IDS mode) and blocked (`HTTP 403 BLOCKED`) when Block Mode is ON.
3. System B's real IP get quarantined at Layer 0 so even a completely safe page (`/demo`) and API (`/api/demo/products`) return `HTTP 403 QUARANTINED`.
4. Clicking `Unban` on System A restore System B's access immediately (`HTTP 200 ALLOWED`).

This uses **app-level HTTP 403 quarantine** inside `server.ts`. No Administrator rights are needed for Node.js, and System A (`localhost`) stays accessible so you can never lock yourself out of the dashboard.

---

## Architecture Summary

| Component | Role | Details |
| --- | --- | --- |
| System A (Defender) | Runs `npm run dev` on `0.0.0.0:3000` | Hosts the Hybrid IDS Dashboard, protected `/demo` app, and Layer 0 quarantine middleware. |
| System B (Client / Attacker) | Browser + optional Python (`live_demo.py`) | Connects over hotspot/LAN to `http://<SYSTEM_A_IP>:3000`. |
| Layer 0 Enforcement | Express middleware in `server.ts` | Reads real TCP socket IP (`req.socket.remoteAddress`). When Block Mode is ON, quarantined remote IPs receive HTTP `403 QUARANTINED` on all protected routes (including `/demo`, `/api/demo/products`, `/`, and honeypot paths). |
| Safe Exemptions | Always reachable | `/api/health` stays open so you can prove the server is still alive while System B is blocked. Localhost dashboard/admin routes stay open on System A so you can click `Unban`. `/api/ips/query` handles its own Layer 0 check so `live_demo.py` receives structured JSON. |

---

## Step 1: Network & Firewall Setup (2 Minutes)

Use a **phone mobile hotspot**. College and office Wi-Fi often enable AP/client isolation, which blocks direct laptop-to-laptop traffic.

1. Connect **System A** and **System B** to the same hotspot.
2. On **System A**, find your IPv4 address:
   ```powershell
   ipconfig
   ```
   Copy the **Wireless LAN adapter Wi-Fi -> IPv4 Address**. The examples below use `192.168.43.10` — replace it with yours.
3. On **System A**, open **PowerShell as Administrator** and allow inbound TCP port `3000`:
   ```powershell
   New-NetFirewallRule -DisplayName "Hybrid-IDS-Port3000" -Direction Inbound -LocalPort 3000 -Protocol TCP -Action Allow
   ```
   *(After the demo, remove the rule with: `Remove-NetFirewallRule -DisplayName "Hybrid-IDS-Port3000"`.)*
4. On **System A**, start the server:
   ```powershell
   cd D:\Projects\apps\hybrid-ids
   npm run dev
   ```
   Open `http://localhost:3000` in Chrome on System A and position it where your mentor can see the IPS panel, log table, and **Quarantined IPs** bar.
5. On **System B**, verify connectivity (on Windows PowerShell, always use `curl.exe` instead of `curl`):
   ```powershell
   curl.exe http://192.168.43.10:3000/api/health
   ```
   Expected response:
   ```json
   {"suricata":"ok","model":"ok","database":"ok"}
   ```

---

## Step 2: Best Live Demo Flow (Browser on System B)

This is the easiest and most convincing flow because it requires zero installs on System B.

1. **Start with `BLOCK MODE: OFF` on System A's dashboard.**
2. **Normal access passes:** On System B's browser, open:
   ```text
   http://192.168.43.10:3000/demo
   ```
   Result: Green **`HTTP 200 • ACCESS GRANTED`** page showing System B's real LAN IP. Click **1. Safe Request** to log a green `200 ALLOWED` entry on System A's dashboard.
3. **IDS Monitor Mode (detect, do not block):** Go back to `/demo` on System B and click **2. SQL Injection Attack** (or **3. Honeypot Decoy Probe `/.env`**).
   Result: System B receives `HTTP 200` with `"action":"ALLOWED_UNBLOCKED"`. System A's dashboard logs the threat with System B's real IP.
4. **Enable IPS prevention:** On System A's dashboard, toggle **`BLOCK MODE: ON`**.
5. **Attack gets blocked and quarantined:** On System B, click **2. SQL Injection Attack** or visit:
   ```text
   http://192.168.43.10:3000/.env
   ```
   Result: System B receives **`HTTP 403 Forbidden`** with `"action":"BLOCKED"`. System B's real IP immediately appears in System A's **Quarantined IPs** bar.
6. **Prove the IP is truly quarantined (mentor's question):** On System B, refresh the completely normal page:
   ```text
   http://192.168.43.10:3000/demo
   ```
   Result: System B sees the dark **`HTTP 403 • LAYER 0 AUTO-QUARANTINE — Access Blocked`** page with its real IP and ban reason.
   To prove the server itself is still healthy and only System B is blocked, open `http://192.168.43.10:3000/api/health` (returns `200 OK`) while System A's dashboard stays fully usable.
7. **Restore access:** On System A's dashboard, click **`Unban`** next to System B's IP. Have System B refresh `/demo` — it immediately returns **`HTTP 200 • ACCESS GRANTED`**.

---

## Step 3: Optional Terminal Version on System B (`live_demo.py --real`)

Copy only `live_demo.py` to System B (uses Python standard library only; no `pip install` needed).

Run the real-IP 4-step sequence (safe -> SQLi -> `/.env` -> repeat safe):

```powershell
# With BLOCK MODE: ON on System A's dashboard
python live_demo.py --url http://192.168.43.10:3000 --real
```

Expected sequence when Block Mode is ON:
1. `Safe GET /api/demo/products` -> `[200 ALLOWED]` (real client IP)
2. `SQLi Attack (Layer 1 Suricata)` -> `[403 BLOCKED]` (`SID 2010935`) and quarantines the real IP
3. `Honeypot Probe GET /.env (L3A)` -> `[403 QUARANTINED]`
4. `Repeat Safe GET /api/demo/products` -> `[403 QUARANTINED]`

After clicking **`Unban`** on System A's dashboard, verify recovery from System B:

```powershell
python live_demo.py --url http://192.168.43.10:3000 --check
```

Expected result: `[200 ALLOWED]` with System B's real IP.

*(Note: `--real` and `--check` never spoof `src_ip` and never reset the quarantine list.)*

---

## Step 4: Optional 16-Scenario Multi-Layer Matrix

After proving real 2-system blocking with `/demo` or `--real`, you can also run the 16-scenario suite to showcase Layer 1 (Suricata), Layer 2 (Random Forest ML), Layer 3A (Honeypot), and Layer 3B (Entropy DPI) together:

```powershell
# Pass 1: Monitor only (Block OFF)
python live_demo.py --url http://192.168.43.10:3000 --set-block off

# Pass 2: Active prevention (Block ON)
python live_demo.py --url http://192.168.43.10:3000 --set-block on
```

Be transparent if asked: this 16-scenario mode replays curated synthetic PCAP scenarios with preset demonstration IPs so low-level attacks (SYN Flood, Slowloris, shellcode) can be demonstrated safely without flooding the hotspot. It clears quarantine at the start of the run.

*(If you run a manual `curl.exe` against `POST /api/ips/query` without a `src_ip` field, the server now defaults to the caller's real socket IP instead of a preset IP.)*

```powershell
curl.exe -X POST http://192.168.43.10:3000/api/ips/query `
  -H "Content-Type: application/json" `
  -d "{\"scenario\":\"attack_sqli\",\"payload_summary\":\"GET /admin/login.php?id=1' UNION SELECT username,password FROM users--\"}"
```

---

## Troubleshooting

- **System B times out connecting to System A:**
  1. Confirm both devices are on the same hotspot (not campus Wi-Fi with client isolation).
  2. Re-check `ipconfig` on System A in case the IP changed after reconnecting.
  3. Confirm the Windows Firewall rule for inbound TCP port `3000` is active on System A.
  4. Verify `http://192.168.43.10:3000/api/health` works before testing `/demo`.
- **Single-laptop dry run before meeting your mentor:**
  You can test the full flow alone on System A using `http://127.0.0.1:3000/demo`. Hitting `/.env` with Block Mode ON quarantines `127.0.0.1` on `/demo` and `/api/demo/products` while keeping `http://localhost:3000` (the dashboard) unlocked so you can click `Unban`.
- **PowerShell `curl` error:**
  Windows PowerShell aliases `curl` to `Invoke-WebRequest`. Use `curl.exe` explicitly.

---

## Honest Mentor Q&A

- **"Is the IP blocked at the app level or OS firewall level?"**
  App-level HTTP 403 at Layer 0 in the Express server. Every request from the quarantined IP to protected routes is dropped immediately before Suricata, ML, or route handlers run. In production, the same quarantine event can be pushed to an OS firewall (`netsh`/`iptables`/`nftables`) or WAF.
- **"Why does `/api/health` still return 200?"**
  It is intentionally exempted as a health probe so operators can verify the server is online while confirming the attacker IP is blocked on application routes.
- **"How do we prove you didn't fake the IP?"**
  System B opens `/demo` or runs `live_demo.py --real` directly over the network. The server reads `req.socket.remoteAddress` directly from the TCP socket — matching System B's `ipconfig` IPv4 address — and blocks that exact IP across `/demo`, `/api/demo/products`, and other protected routes.
