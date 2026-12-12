# VPN TRACER
Standalone Python web dashboard for OpenVPN/Padavan diagnostics.

## Installation
```sh
sudo apt update && sudo apt install -y python3 openssh-client sshpass git openssl
git clone https://github.com/arslan823/VPN-TRACER.git
cd VPN-TRACER
python3 -u vpn_tracer.py --trust-new-hosts --workers 20
```
Open https://127.0.0.1:8085 using an SSH tunnel if remote. Credentials are printed at startup. Use `--bind` to select a local address, `--status` to select the OpenVPN status file and `--enable-commands` to enable arbitrary remote commands. HTTPS is enabled by default on 0.0.0.0:8085. A self-signed certificate is generated locally in tls/ and reused until renewal (100-year validity, no IP binding). Verify its fingerprint before trusting it. Restrict firewall access to trusted administrators. Browsers will warn about both trust and hostname mismatch; use a properly trusted certificate for production. First-use SSH trust is optional. TCP tracing requires router support. UDP tracing may vary destination ports. Route differences do not prove DPI. Password stays in the browser field until reload; not stored in SQLite. History is local. Stop with Ctrl+C; active jobs may take time to finish.

This reconstructed version uses one SSH session per router by combining route validation and traceroute into a single remote command. Hardware testing pending.
