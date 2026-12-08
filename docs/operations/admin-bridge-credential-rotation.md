# Admin bridge credential rotation (CF Meet operator guide)

Automated rotation of the credentials between HQ (CosmicForge central admin) and the CF Meet admin bridge.
The contract shared with HQ is [admin-bridge-credential-rotation-protocol.md](admin-bridge-credential-rotation-protocol.md); read its **Changes** section too. The file is kept byte-identical to HQ's copy (`docs/product-admin/cfmeet-bridge-credential-rotation-protocol.md` in centralize-admin).
This page covers only the CF Meet side.

- **Agent:** `cfmeet-bridge-credentials`. Source: `infra/admin-bridge-credentials/cfmeet_bridge_credentials.py`. Installed at `/opt/cfmeet-core/admin-bridge-credentials/`.
- **Coordinated operations:** in `infra/calling/production/bridge_credential_operations.py`.

## 1. What rotates, and who starts it

| Credential | Started by | When | What CF Meet does |
|---|---|---|---|
| HQ client certificate (flow 1) | HQ | 90 days before it expires | Signs HQ's CSR with the intermediate: URI SAN `cf://staging/product-admin/cfmeet`, clientAuth, 365 days. Runs `enroll-cert`; the old cert overlaps. |
| HQ HMAC key (flow 2) | HQ | every 90 days | Stages `hmac/<kid>.key` (uid 10001, 0400), runs `enroll-hmac` (180 days), deletes the spool copy. |
| HQ staff-token key (flow 3) | HQ | every 180 days | Runs `enroll-staff-key` (issuer `cosmicforge-hq`, audience `cfmeet-admin-bridge`, 365 days). |
| Bridge server certificate (flow 4) | CF Meet | 90 days before expiry; also whenever the issuing intermediate changes | Issues a new P-256 key and certificate (DNS SAN `admin-bridge.cfmeet.internal`, serverAuth, 365 days). HQ pins it first, then CF Meet swaps the tls files, runs `docker restart cfmeet-admin-bridge` and checks `/ready`. HQ then verifies; after 24 h HQ drops the old pin. |
| Issuing intermediate CA (flow 5) | Operator | the agent alerts 90 days before it expires | You create the next intermediate with the root key. The agent then distributes the CA bundle, promotes the new intermediate, re-issues the server certificate, and retires the old intermediate once nothing chains to it. |
| Root CA | Operator | — | Not automated. The root stays offline and its expiry is shown in status. |
| Access-policy signing key | Operator | on decision | Coordinated operation `rotate-admin-bridge-policy-key` (§6). |

After HQ commits a flow 1–3 rotation, the agent revokes the old principal 24 h later with `revoke-principal`. For HMAC it also removes the old `hmac/<kid>.key`.

If HQ aborts, the agent revokes the **new** principal and removes its file. Every other failure rolls back: the old tls files are restored and the bridge restarted, nothing is enrolled, and staged files are removed. Each failure is reported as FAILED.

The agent keeps the sealing that `activate-admin-bridge-hq` checks, so later activations and releases are never refused:
- `tls/` holds exactly `server.crt` (leaf + intermediate), `server.key` and `hq-client-ca.pem`;
- `hmac/` holds only `<kid>.key`;
- everything is owned by uid 10001, keys are 0400, and there are no symlinks.

If the seal is broken, the agent does nothing and raises an alert (`bridge-files:`).

## 2. CA custody

- **Root CA:** the existing CF Meet admin-bridge CA (`/root/admin-bridge-ca/ca.key` + `ca.pem`).
  - It is needed only to create an intermediate (once now, then about every 3 years), and is kept **offline** otherwise.
- **Intermediate CA (issuing):**
  - `/etc/cfmeet-bridge-ca/intermediate.key` (root:root 0400) and `intermediate.pem`.
  - P-256, 3 years, `pathlen:0`.
  - Only the agent reads it. During a CA rotation, `intermediate-next.*` and later `intermediate-prev.*` exist next to it.
- `/etc/cfmeet-bridge-ca/root.pem` is the root certificate (public).
- **CA bundles:**
  - Given to HQ: root + intermediate(s).
  - `hq-client-ca.pem` keeps every CA it already held, plus root and intermediate.
- **Backup key:** `/etc/cfmeet-bridge-ca/backup.key` (0400). It is created by `init-intermediate`. **Keep a copy offline:** without it, a backup cannot be restored.

## 3. One-time setup (operator)

Prerequisites:
- `activate-admin-bridge-hq` is recorded.
- The owner agrees to the rotation.
- HQ installs its own agent from its repo. Until it is installed, or while HQ's bridge is off, CF Meet's requests simply wait in `cfmeet-to-hq/` (§5 shows `ROTATING`; after 7 days the request is withdrawn and the credential shows `FAILED`).
- HQ's verification probe reads `bridge.health.read` (purpose `ops-incident`) and `bridge.capabilities.read` as staff subject `hq-cfmeet-bridge-credentials-probe` with HQ's first mapped role among `cfmeet.viewer`, `cfmeet.platform_ops`, `cfmeet.release_manager` and `cfmeet.security_admin`. It never uses the feed role: the ceiling limits `cfmeet.source_sync` to `event-sync` and `metrics-read`. While HQ's feed is on, it also reads one `hq.events.feed` page as `hq-cfmeet-worker` / `cfmeet.source_sync`, acknowledging nothing. The stored policy must grant those reads (policy revision 2, built with `infra/admin-bridge-policy/build_policy_revision.py`, adds the feed and probe grants). Otherwise every verification fails and each rotation rolls back. CF Meet trusts only HQ's `verify.ok`; its own `/ready` check is a precondition, not a verification.

1. **Put this release on the VPS.** Any coordinated run of the merged SHA transfers the agent to `/opt/cfmeet-core/coordinated-releases/<sha>/admin-bridge-credentials/`. Dispatch `inspect` if nothing else is due:
   ```
   gh workflow run cfmeet-coordinated-release.yml --ref main -f operation=inspect -f release_sha=<main head sha>
   ```
2. **Create the intermediate** on the VPS as root. The root key is read in place, never copied:
   ```
   sudo python3 /opt/cfmeet-core/coordinated-releases/<sha>/admin-bridge-credentials/cfmeet_bridge_credentials.py \
     init-intermediate --root-key /root/admin-bridge-ca/ca.key --root-cert /root/admin-bridge-ca/ca.pem
   ```
   - It prints the intermediate's fingerprint, its expiry and the root's fingerprint, and creates `backup.key`.
   - A second run refuses. `--force` is only for a CA rotation (§7).
   - It also refuses a key that does not match the certificate, a non-CA root, and a root that expires within 400 days.
3. **Move the root key offline:**
   1. Copy `/root/admin-bridge-ca/ca.key`, `/root/admin-bridge-ca/ca.pem` and `/etc/cfmeet-bridge-ca/backup.key` to two offline, encrypted locations (for example an encrypted USB volume and the owner's password manager). Use `scp` to your workstation, never chat, tickets or git.
   2. Verify each copy: `sha256sum` must match the VPS files, and `openssl pkey -in ca.key -noout` must succeed.
   3. On the VPS, delete the root key: `sudo shred -u /root/admin-bridge-ca/ca.key`. Keep `ca.pem`; it is public, and `root.pem` holds the same certificate.
   4. Note where the copies are in the owner's custody record.
4. **Install the agent:**
   ```
   gh workflow run cfmeet-coordinated-release.yml --ref main -f operation=install-bridge-credential-rotation -f release_sha=<main head sha>
   ```
   No confirmation is needed. The operation refuses unless `activate-admin-bridge-hq` is recorded and `/etc/cfmeet-bridge-ca/{intermediate.key,intermediate.pem,root.pem}` exist. It then:
   1. Copies the agent to `/opt/cfmeet-core/admin-bridge-credentials/`.
   2. Creates the spool `/var/lib/cfmeet-bridge-rotation/` (root 0700, with `hq-to-cfmeet/`, `cfmeet-to-hq/`, their `processed/` and `rejected/`, and `secrets/`; `status/` is 0755 and the status files 0644, so HQ's cfmeet-admin can read them). It also creates `/var/lib/cfmeet-bridge-credentials/` (state) and `/var/log/cfmeet-bridge-credentials/audit.jsonl` (append-only via `chattr +a` where supported).
   3. Writes four units: `cfmeet-bridge-credentials.service` (oneshot), `.timer` (daily, `RandomizedDelaySec=1h`, `Persistent=true`) and `.path` (runs the agent when HQ writes to `hq-to-cfmeet/`), plus `cfmeet-bridge-credentials-poll.timer` (45-second fallback).
   4. Runs `run --dry-run`, which checks the CA chain, the key/certificate match, the seal, that the bridge is enabled, and the spool.
   5. Only then enables both timers and the path unit.

   Any failure restores the previous files and states. `rollback` right after does the same; the spool, state, audit log and CA are kept.

**The first run replaces the root-signed server certificate (flow 4: "intermediate changed").** This needs HQ's agent to answer `server-pin.add`.

## 4. Schedules and timers

- **Agent runs:** daily at a random time within an hour, at boot if a run was missed, when an inbound message changes the inbox directory, and every 45 seconds when idle. HQ uses the same schedule for the other inbox.
  - Each run takes its own side's `flock`. The path service watches changes rather than directory contents, so a deferred message does not keep triggering it. The fallback handles boot, missed notifications and outstanding deadlines.
- **Verification:** after a swap, HQ has **10 minutes** to answer `verify.request`. The CF Meet agent records this deadline and releases its lock between passes. Each phase has a separate verification ID. Retries reuse that ID, and HQ can resend its recorded reply without running the probe twice. A late reply cannot confirm a swap. On timeout, CF Meet restores the previous TLS files and asks HQ to remove only the failed candidate pin after checking the restored certificate. The rollback and cleanup each leave an audit entry.
- **Overlap:** old principals, the old server pin and the old intermediate are retired no earlier than 24 h after the new one is confirmed.
- **Timeouts:** the side that started a flow aborts it after 7 days without an answer.
  - HQ has 7 days to answer a CF Meet request; after that the flow expires (FAILED) and the unread request is withdrawn. Automatic retries wait 3 days.
  - An HQ credential CF Meet enrolled but HQ neither committed nor aborted within 7 days is only alerted: HQ aborts its own flows (`rotation.abort`, reason `RESPONSE_TIMEOUT`).
- **Refusals:** a request CF Meet cannot honour gets `client-cert.failed` / `hmac.failed` / `staff-key.failed` with nothing enrolled.
- **Message files:** messages are named `<id>.<type>.json` and de-duplicated on (id, type). Malformed files go to `hq-to-cfmeet/rejected/`.
- **Key ids:** a second rotation on the same day uses a `-2`, `-3` suffix; a kid is never reused.
- **Retention:** processed messages are kept 400 days. An encrypted backup is taken after every run that changed something, and at least daily; backups are kept 30 days.

## 5. Status and alerts

Each run writes `/var/lib/cfmeet-bridge-rotation/status/cfmeet.json`; HQ writes `status/hq.json`.
- Each credential shows `days_left`, `next_rotation_due` and a state: `OK`, `DUE`, `ROTATING` or `FAILED`.
- `alerts` lists every credential at or under 90/60/30/7 days left, every FAILED credential with its reason, and seal problems.

To read the status:
```
sudo python3 /opt/cfmeet-core/admin-bridge-credentials/cfmeet_bridge_credentials.py status   # prints, changes nothing
sudo tail -n 50 /var/log/cfmeet-bridge-credentials/audit.jsonl                                # every step, no key material
```
The daily **`cfmeet-certificate-monitor`** workflow reads both status files over SSH and comments on the TLS tracking issue:
- **WARN** at 90 and 60 days left, or on any agent alert. It posts once per change.
- **ALERT** at 30 and 7 days, on FAILED, on an unreadable status, or on one older than 72 h. It posts daily and the run goes red.
- A status file that does not exist yet (agent not installed) is shown, not alerted.

Typical alerts and what to do:

| Alert | Action |
|---|---|
| `server-cert: FAILED: verify.failed` (or `no verify answer`) | The old files were restored. Check HQ's agent and `hq.json`, then `rotate-now --kind server-cert` (§8). |
| `...: FAILED: HQ did not answer within 7 days` | HQ's agent is not running or not installed, or HQ's bridge is off (`hq.json` alert `CFMEET_BRIDGE_AGENT_INACTIVE`). Fix it on HQ's side; the next scheduled attempt (after 3 days) clears the alert. |
| `server-cert: FAILED: HQ kept the old pin: LAST_PIN_REFUSED` | The new certificate serves. HQ refused to remove its only pin; check HQ's `CFMEET_BRIDGE_SERVER_FINGERPRINTS`. |
| `hmac` / `staff-key` / `client-cert: FAILED` | HQ aborted, or CF Meet refused the request (see the audit log). HQ retries with a new request. |
| `intermediate-ca: create the next intermediate` | Start a CA rotation (§7). |
| `bridge-files: ...` | Someone changed `/opt/cfmeet-core/admin-bridge/tls` or `hmac` by hand. Restore the seal (runbook §3) before anything else. |
| `CRITICAL: restoring the previous bridge TLS files failed` | Copy the files from `/var/lib/cfmeet-bridge-credentials/flows/<id>/previous/` back into `tls/` (owner 10001, `server.key` 0400), `docker restart cfmeet-admin-bridge`, check `/ready`. |

## 6. Policy signing key rotation (controlled, not automatic)

The policy private key is never on the host.
1. The policy signer creates the new Ed25519 key offline, with key id `cfmeet-policy-YYYY-MM`.
2. Create revision N+1 (`policy-ceiling --revision N+1`, then cut it down to the current permissions). Sign it **offline** with the new key, then store it:
   ```
   policy-put --revision N+1 --document policy.json --signature … --key-id cfmeet-policy-YYYY-MM --public-key-hex … --operator <you>
   ```
3. In `/opt/cfmeet-core/admin-bridge/enable.json`, set `policy_revision` to N+1, `policy_key_id` to the new key id and `policy_public_key_hex` to the new public key.
4. Dispatch the operation (owner go-ahead and a release window):
   ```
   gh workflow run cfmeet-coordinated-release.yml --ref main -f operation=rotate-admin-bridge-policy-key -f release_sha=<main head sha> -f confirm=policy-key-rotated
   ```
   It requires `activate-admin-bridge-hq` and `install-bridge-credential-rotation`. It refuses, changing nothing, unless all of these hold:
   - the bridge is enabled for HQ;
   - `enable.json` names a **different** key id and public key (in the `cfmeet-policy-YYYY-MM` format);
   - N+1 is newer than the running revision, stored, signed by the new key id, and the newest;
   - HQ is fully enrolled.

   It then holds the agent's lock and recreates the bridge with `ADMIN_BRIDGE_POLICY_REVISION`, `ADMIN_BRIDGE_POLICY_KEY_ID` and `ADMIN_BRIDGE_POLICY_PUBLIC_KEY_HEX` together. It checks that `/ready` is enabled on N+1, then asks HQ to verify through the spool (`verify.request`, ref_type `policy-key`) and waits up to 10 minutes for `verify.ok`. Anything else restores the previous bridge.
5. `rollback` right after restores the previous container: old key, old revision. Revisions are append-only, so N+1 stays stored. Set `enable.json` back as well.

## 7. Intermediate CA rotation (flow 5)

Start it when the alert says so (90 days before expiry), or earlier if the intermediate may be compromised. If it is compromised, treat it as an incident: rotate, then revoke what it issued.
1. Bring the root key back **temporarily**, for example to `/dev/shm/root-ca/` (tmpfs, root 0700).
2. Create the next intermediate:
   ```
   sudo python3 /opt/cfmeet-core/admin-bridge-credentials/cfmeet_bridge_credentials.py init-intermediate --force \
     --root-key /dev/shm/root-ca/ca.key --root-cert /etc/cfmeet-bridge-ca/root.pem
   sudo shred -u /dev/shm/root-ca/ca.key
   ```
3. The next run (or `rotate-now --kind ca`) runs flow 5:
   1. HQ merges the bundle.
   2. The bridge trusts the new intermediate for client certificates.
   3. HQ verifies, and the new intermediate becomes the issuing one.
   4. The server certificate is re-issued from it (flow 4).
   5. HQ's next client certificate (flow 1) comes from it.
   6. Once nothing chains to the old intermediate (and at least 24 h have passed), it is removed from both sides and its key is deleted.

## 8. Manual triggers

Run these as root on the VPS, with `/opt/cfmeet-core/admin-bridge-credentials/cfmeet_bridge_credentials.py`:
- `rotate-now --kind server-cert`: start flow 4 now, ignoring the 90-day schedule and the 3-day retry backoff. Refused while one is in progress.
- `rotate-now --kind ca`: start flow 5 with the staged next intermediate.
- `run`: one pass now (the same as the timer).
- `run --dry-run`: preflight only.
- `backup`: take a backup now.

HQ-initiated rotations (client cert, HMAC, staff key) are triggered on HQ's side.

## 9. Backup and recovery

Backups are written to `/var/backups/cfmeet-bridge-credentials/cfmeet-bridge-credentials-<UTC>.bak` (0600) and kept 30 days.
- **Contents:** the CA directory (without `backup.key`), the agent state (including in-flight staged and previous tls files) and the spool (without `secrets/`).
- **Encryption:** `openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -md sha256` with `backup.key`, plus an HMAC-SHA256 tag over header and ciphertext (the same construction as HQ, protocol Changes 12).
- **Off-host copy:** they are not yet included in the off-host database backup. Copy the latest `.bak` off the host monthly; it is useless without the offline `backup.key`.

To restore, for example on a rebuilt host:
1. Put the offline `backup.key` at `/etc/cfmeet-bridge-ca/backup.key` (root 0400).
2. Run:
   ```
   sudo python3 …/cfmeet_bridge_credentials.py restore --file /path/cfmeet-bridge-credentials-<UTC>.bak
   ```
   - It refuses a damaged backup or the wrong key.
   - It refuses to overwrite an existing intermediate without `--force`.
3. Run `install-bridge-credential-rotation` again if the units are missing.
4. Run `run --dry-run`.
5. If the bridge's own `tls/` files were lost too, take them from `state/flows/<id>/` or let flow 4 issue new ones (`rotate-now --kind server-cert`).

Without a backup but with the offline root key, run `init-intermediate` again: it creates a new intermediate, and the next run re-issues the server certificate. HQ's client certificate still chains to the old intermediate. Keep that intermediate in `hq-client-ca.pem` until HQ's next client certificate.

Restore is covered by the offline tests (round trip, tamper refusal, retention).

## 10. Tests

```
python3 -m unittest discover -s infra/admin-bridge-credentials -p 'test_*.py'   # agent lifecycle with throwaway CAs, fake bridge + HQ
python3 -m unittest discover -s infra/calling/production -p 'test_*.py'         # includes the two coordinated operations and the monitor
```
Both run in **Production operation tests** (push and pull request) and in the coordinated release workflow's offline test step. Ownership and mode assertions run on Linux only.
