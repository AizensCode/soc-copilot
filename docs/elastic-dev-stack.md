[Documentation index](README.md)

# Local Elastic dev stack

To try `--from-elastic` and the other Elastic commands without a production SIEM, run a single-node Elasticsearch as your own user from the official tarball. It needs no root and no Docker. Security stays on, so the copilot authenticates with a real API key. TLS stays off because everything binds to loopback only.

- [Elasticsearch](#elasticsearch)
- [Kibana and the analyst console](#kibana-and-the-analyst-console)
- [After a reboot](#after-a-reboot)

## Elasticsearch

```bash
# 1. Download and configure (one time)
mkdir -p ~/elastic-stack && cd ~/elastic-stack
curl -sSO https://artifacts.elastic.co/downloads/elasticsearch/elasticsearch-9.3.0-linux-x86_64.tar.gz
tar xzf elasticsearch-9.3.0-linux-x86_64.tar.gz
cd elasticsearch-9.3.0
cat > config/elasticsearch.yml <<'EOF'
cluster.name: soc-copilot-dev
discovery.type: single-node
network.host: 127.0.0.1
xpack.security.enabled: true
xpack.security.http.ssl.enabled: false
xpack.security.transport.ssl.enabled: false
EOF
./bin/elasticsearch-keystore create
echo -n "<your-password>" | ./bin/elasticsearch-keystore add -x bootstrap.password

# 2. Start it (runs in the foreground; use nohup/& to background)
ES_JAVA_OPTS="-Xms1g -Xmx1g" ./bin/elasticsearch

# 3. Seed the demo alerts index (6 ECS detection alerts)
ES_PASS=<your-password> ./scripts/elastic_dev_seed.sh

# 3b. Seed the events index for search_internal_logs (raw telemetry,
#     incl. the brute-force smoking gun). The copilot's log-search key
#     needs READ (only) on soc-events-demo — see step 4.
ES_PASS=<your-password> ./scripts/elastic_dev_events_seed.sh

# 4. Mint a least-privilege API key for the copilot
#    (read + doc-write on the alerts/results indices: write on alerts is
#    what lets --watch acknowledge/close what it handled; read + doc-write
#    on results is what lets --sync-feedback stamp analyst rulings onto
#    past investigation docs. The events index gets READ ONLY — the
#    search_internal_logs tool only queries it, never writes. Still no
#    cluster privileges, and no update_by_query — annotation is per-doc.)
curl -u elastic:<your-password> -X POST http://127.0.0.1:9200/_security/api_key \
  -H 'Content-Type: application/json' -d '{
  "name": "soc-copilot",
  "role_descriptors": {"soc_copilot": {"indices": [
    {"names": ["soc-alerts-demo", "soc-copilot-investigations"],
     "privileges": ["read", "write", "view_index_metadata"]},
    {"names": ["soc-events-demo"],
     "privileges": ["read", "view_index_metadata"]}
  ]}}}'

# 5. Wire .env with the "encoded" field from the response
#    ELASTIC_URL=http://127.0.0.1:9200
#    ELASTIC_API_KEY=<encoded>
#    ELASTIC_ALERTS_INDEX=soc-alerts-demo

# 6. Close the loop
uv run soc-copilot --from-elastic 3 --push
```

## Kibana and the analyst console

Kibana is optional. Use the same version and the same tarball pattern, and it gives you a UI on `http://127.0.0.1:5601` for browsing the `soc-copilot-investigations` index. Set the `kibana_system` user's password with `POST /_security/user/kibana_system/_password`, point `config/kibana.yml` at `http://127.0.0.1:9200` with those credentials, and start `./bin/kibana`.

With Kibana up, install the analyst console. It is one dashboard for open alerts and the copilot's verdicts, with verdict and severity donuts, the top MITRE techniques, an investigation timeline and both tables. It refreshes every 30 seconds, so new alerts and fresh investigations appear as they land.

```bash
ES_PASS=<your-password> ./scripts/kibana_dashboard_import.sh
# then open http://127.0.0.1:5601/app/dashboards#/view/soc-dashboard-console
```

## After a reboot

Elasticsearch and Kibana run as plain user processes, so a WSL or host restart stops them. `scripts/elastic_dev_up.sh` starts both again and waits until they are healthy.
