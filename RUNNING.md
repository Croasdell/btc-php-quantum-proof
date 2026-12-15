# Running a node on a Linux server

For running `bin/node.php` 24/7 on a headless Linux box (e.g. the
planned dedicated server "Simba"). This laptop is only for building
and testing — nothing here installs anything on it.

**Status honesty:** mainnet has **not launched**. Run **testnet**
for any real deployment right now; regtest is for local experiments
on one machine. Testnet currently starts at easy difficulty so the
PHP miner can keep up, and its params are placeholders to be tuned
before any launch.

## 1. Copy the project to the server

```bash
# from this laptop (adjust host/user/paths):
rsync -av --exclude vendor --exclude .git --exclude coverage \
  /mnt/dev-storage/projects/github/btc-php-quantum-proof/ \
  simba:/opt/btc-php-quantum-proof/
```

(That path is where the project lives on the build machine; use
wherever your checkout is.)

## 2. Install runtime requirements on the server

- PHP 8.3+ CLI with: `pcntl`, `posix`, `openssl`, `pdo_sqlite` or
  `sqlite3` (check: `php -m`)
- OpenSSL 4.x CLI with ML-DSA support (`openssl version`,
  `openssl list -signature-algorithms | grep -i ml-dsa`)
- Composer, to install the autoloader:

```bash
cd /opt/btc-php-quantum-proof
composer install --no-dev --optimize-autoloader
```

## 3. Create the service user and directories

```bash
sudo useradd --system --home /var/lib/bqp --shell /usr/sbin/nologin bqp
sudo mkdir -p /var/lib/bqp/testnet /etc/bqp
sudo chown -R bqp:bqp /var/lib/bqp
sudo cp config/node.example.ini /etc/bqp/node.ini
sudo nano /etc/bqp/node.ini   # set network=testnet, datadir=/var/lib/bqp/testnet
```

Firewall: open only the P2P port (testnet `28742/tcp`) if you want
peers to reach the node. Never expose the control port — it binds
`127.0.0.1` only by design.

## 4. (Optional) Wallet + mining payout

```bash
sudo -u bqp php /opt/btc-php-quantum-proof/bin/wallet.php create \
  --network=testnet --datadir=/var/lib/bqp/testnet
sudo -u bqp php /opt/btc-php-quantum-proof/bin/wallet.php newaddress \
  --network=testnet --datadir=/var/lib/bqp/testnet
# → put the printed address into node.ini as payoutaddress=
```

**Back up `/var/lib/bqp/testnet/wallet.dat` and its password
separately** (e.g. encrypted copy off the machine). Together they
are the only way to recover the keys; there is no seed phrase.
Losing either one loses the wallet. Never share the password.

Then set `mining=on` in `node.ini` if you want to mine
(`miningthreads` = worker processes, roughly one per CPU core you
can spare; mining runs in background workers and never blocks sync).

## 5. Run it

Foreground (Ctrl+C stops cleanly):

```bash
php bin/node.php --config=/etc/bqp/node.ini
```

Logs go to `<datadir>/node.log` and stdout.

### systemd service (install manually on the server)

The project cannot ship this file through the build tooling's
permission rules, so create `/etc/systemd/system/bqp-node.service`
on the server with the contents below (adjust paths/user), then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now bqp-node
sudo journalctl -u bqp-node -f
```

```ini
[Unit]
Description=BQP quantum-resistant node (btc-php-quantum-proof)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=bqp
Group=bqp
WorkingDirectory=/opt/btc-php-quantum-proof
ExecStart=/usr/bin/php /opt/btc-php-quantum-proof/bin/node.php --config=/etc/bqp/node.ini
Restart=on-failure
RestartSec=10
TimeoutStopSec=30
StandardOutput=journal
StandardError=journal
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ReadWritePaths=/var/lib/bqp

[Install]
WantedBy=multi-user.target
```

## 6. Control interface (loopback only)

Authentication uses the cookie file `<datadir>/.cookie`
(`user:password`, mode 0600, created on first start):

```bash
BQP_TESTNET=/var/lib/bqp/testnet
curl -s -u "$(cat $BQP_TESTNET/.cookie)" http://127.0.0.1:28743/status
curl -s -u "$(cat $BQP_TESTNET/.cookie)" http://127.0.0.1:28743/height
curl -s -u "$(cat $BQP_TESTNET/.cookie)" http://127.0.0.1:28743/peers
curl -s -u "$(cat $BQP_TESTNET/.cookie)" http://127.0.0.1:28743/mempool
curl -s -u "$(cat $BQP_TESTNET/.cookie)" -X POST http://127.0.0.1:28743/mining/start
curl -s -u "$(cat $BQP_TESTNET/.cookie)" -X POST http://127.0.0.1:28743/mining/stop
```

Wallet against the running node:

```bash
php bin/wallet.php balance --network=testnet --datadir=/var/lib/bqp/testnet
php bin/wallet.php send <address> 1.5 --fee=0.001 --network=testnet \
  --datadir=/var/lib/bqp/testnet --peer=127.0.0.1:28742
```

## 7. Updating later

Re-copy the project (step 1), re-run `composer install --no-dev`,
restart the service. Chain data in the data directory is untouched
by updates; the node replays and revalidates it on startup.

## Notes / limitations

- Peers are manual: there are no DNS seeds. Add `connect=` lines
  for peers you trust to stay reachable; inbound peers need the
  P2P port reachable.
- Ban scores and peer state are in memory only.
- Restart cost is O(chain length) signature revalidation — fine
  for testnet/low heights, will grow with the chain.
- The control password lives in `.cookie`; protect the data dir
  like the wallet file.
