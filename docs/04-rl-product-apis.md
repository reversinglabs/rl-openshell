# ReversingLabs product API research (official docs only)

Researched 2026-10-18 from docs.reversinglabs.com, docs.secure.software, github.com/reversinglabs, pypi.org.
Every fact carries a source URL. Items I could not confirm in an official page are tagged **UNCONFIRMED**.
Example curl commands marked *(constructed)* were assembled from documented path + body; those marked *(verbatim)* appear on the page.

---

## 1. File Inspection Engine (FIE) — docs call it "File Inspection Engine"; "Spectra Detect Insight" naming: **UNCONFIRMED** (not seen on any fetched docs page)

Sources:
- Usage/API reference: https://docs.reversinglabs.com/FileInspectionEngine/usage/ (page header says FIE 3.5.0)
- Configuration reference: https://docs.reversinglabs.com/FileInspectionEngine/3.4.0/configuration/ (also /FileInspectionEngine/configuration/)
- Getting started: https://docs.reversinglabs.com/FileInspectionEngine/getting-started/
- Docker deployment: https://docs.reversinglabs.com/FileInspectionEngine/Deployment/docker/
- Kubernetes deployment: https://docs.reversinglabs.com/FileInspectionEngine/Deployment/kubernetes/
- Requirements/architecture: https://docs.reversinglabs.com/FileInspectionEngine/Deployment/
- Helm values example: https://docs.reversinglabs.com/FileInspectionEngine/Deployment/Examples/values/
- Other pages listed in llms.txt (not fetched): .../Deployment/air-gapped-kubernetes, .../troubleshooting

### 1.1 What it is
Container-packaged service; clients POST a file over HTTP and wait synchronously for the verdict. Runs standalone in Docker or in Kubernetes. (https://docs.reversinglabs.com/FileInspectionEngine)

### 1.2 Endpoints (source: /FileInspectionEngine/usage/)
Auth: **none documented** on the usage page (no auth header described).

| Method | Path | Purpose | Request | Response |
|---|---|---|---|---|
| GET | `/livez` | liveness | none | 200 if process running |
| GET | `/readyz` | readiness | none | 200 if ready; 4xx/5xx otherwise (also errors when memory threshold exceeded) |
| GET | `/status` | version/license/threat data/config | none | JSON (fields below) |
| POST | `/scan` | static analysis of a file | raw file body (NOT multipart); optional query `external_id`; optional `Content-Type` (logged); `Content-Length` recommended so oversize files are rejected early | JSON classification |
| POST | `/check-sample/upload` | hash uploaded file and look up classification, no static analysis | raw file body; size limit still applies | JSON classification |
| GET | `/check-sample/hash/{name}/{value}` | look up classification by hash | path `name` = `sha1` only; `value` = SHA1 | JSON classification |

Classification response fields:
- `classification`: `"OK"` or `"malicious"`; with paranoid mode also `"suspicious"`
- `message`: deprecated; semicolon-joined `errors`
- `errors`: array of strings
- `threat_details` (only when `with-threat-details` on): `platform`, `type`, `threat_name`
- `file_type` (only when `add-file-type` on): string
- `analysis_information`: e.g. `partial_unpacking: true` when decompression ratio limit hit

`/status` fields:
- `config`: `add_file_type`, `cloud_threat_data_scope`, `cloud_update_concurrency`, `cloud_update_interval`, `cloud_updates`, `concurrency_limit`, `cpu_request`, `http_address`, `large_file_threshold`, `log_json`, `log_level`, `max_decompression_factor`, `max_upload_file_size`, `number_of_large_cores`, `number_of_regular_cores`, `paranoid_mode`, `processing_unavailable_at_memory_percent`, `proxy_address` (redacted), `timeout`, `unpacking_depth`, `with_threat_details`, `without_malicious_threat_data`
- `license`: `valid_until`
- `spectra_core`: `available_large_cores`, `available_regular_cores`, `percentage_of_large_cores`, `percentage_of_regular_cores`, `total_cpus`
- `threat_data`: `enabled_classifications`, `fp_probability` (per classification), `scope` (`standard` | `non-limited`)
- `version`: `application`, `threat_data`

Status codes: 200 OK; 400 `{"error": "Maximum upload file size in bytes is {configured_value}"}`; 429 `{"error":"The concurrency limit has been reached"}` or `{"error":"Analysis not accepted due to high processing load"}`; 524 `{"error": "The analysis could not be completed within the configured maximum analysis time"}`; 500 hard error.

Example curl *(verbatim from usage page)*:
```
curl -X POST --upload-file example.docx http://<host>:<port>/scan
curl -X POST -H 'Content-Type: application/x-tar' --upload-file archive.tar 'http://localhost:8000/scan?external_id=my%20external%20id'
curl -X POST --upload-file sample 'http://localhost:8000/check-sample/upload'
curl -X GET 'http://localhost:8000/check-sample/hash/sha1/74577262dad60dc5bf35c692f23300c54c92cb53'
curl http://<host>:<port>/readyz
curl http://<host>:<port>/status
```
Kubernetes page test *(verbatim)*: `curl -sS -X POST --upload-file eicar.com http://10.128.0.24:8000/scan | jq` → `"classification": "malicious"`.

### 1.3 Configuration flags (source: /FileInspectionEngine/3.4.0/configuration/)
Conventions: boolean `--flag`, `--flag=true|false`; env var = `RL_` + flag name upper-case with `_`; durations `ms|s|m|h`.

| Flag / env | Default | Notes |
|---|---|---|
| `RL_LICENSE` (env only) | — | contents of license file |
| `RL_RETRY_COUNT` | 3 (0–100) | retries for threat-data segment download |
| `--add-file-type` / `RL_ADD_FILE_TYPE` | `disabled` | `disabled` \| `enabled` (type only when static analysis ran) \| `force` (always run static analysis) |
| `--concurrency-limit` / `RL_CONCURRENCY_LIMIT` | 20 (0–100) | global across endpoints; 0 = unlimited (still logged `active_concurrency={value}/{limit}`) |
| `--cpu-request` / `RL_CPU_REQUEST` | detected CPUs | reporting baseline for `/status` percentages |
| `--proxy-address` / `RL_PROXY_ADDRESS` | — | `https://`, `http://`, `socks5://` host:port, creds may be embedded |
| `--cloud-update-interval` / `RL_CLOUD_UPDATE_INTERVAL` | 5m (1m–24h) | threat-data update check interval |
| `--cloud-updates` / `RL_CLOUD_UPDATES` | true | auto-disabled when `--without-malicious-threat-data=true` and paranoid off |
| `--http-address` / `RL_HTTP_ADDRESS` | `:8000` | |
| `--log-json` / `RL_LOG_JSON` | true | |
| `--max-decompression-factor` / `RL_MAX_DECOMPRESSION_FACTOR` | 1.0 | archive-bomb guard; 0 disables (discouraged) |
| `--max-upload-file-size` / `RL_MAX_UPLOAD_FILE_SIZE` | 100 MiB (1–10240) | |
| `--number-of-regular-cores` / `RL_NUMBER_OF_REGULAR_CORES` | 4 (1–100) | Spectra Core instances for files ≤ threshold |
| `--number-of-large-cores` / `RL_NUMBER_OF_LARGE_CORES` | 2 (0–100) | reserved for files > threshold; large-file instances process one file at a time |
| `--large-file-threshold` / `RL_LARGE_FILE_THRESHOLD` | 10 MiB (0–10240) | 0 disables size routing |
| `--paranoid-mode` / `RL_PARANOID_MODE` | false | adds `suspicious`; needs ~1 GB extra threat data |
| `--processing-unavailable-at-memory-percent` / `RL_PROCESSING_UNAVAILABLE_AT_MEMORY_PERCENT` | 0 (disabled) | cgroup v2 based; rejects uploads and fails `/readyz` above threshold |
| `--with-threat-details` / `RL_WITH_THREAT_DETAILS` | false | submits hash to Spectra Intelligence; slower; adds `threat_details` |
| `--unpacking-depth` / `RL_UNPACKING_DEPTH` | 17 | 0 = unlimited |
| `--timeout` / `RL_TIMEOUT` | 0 (unlimited) | per-analysis; on timeout the Spectra Core instance restarts and its active analyses abort |
| `--without-malicious-threat-data` / `RL_WITHOUT_MALICIOUS_THREAT_DATA` | false | static-analysis-only when suspicious data also off |
| `RL_CLOUD_THREAT_DATA_SCOPE` (threat-data sync, env only) | not stated | `standard` \| `non-limited` (docker page) |
| `RL_CLOUD_UPDATE_CONCURRENCY` | 3 (1–32) | concurrent download connections (docker page) |
| `RL_CLOUD_USERNAME` / `RL_CLOUD_PASSWORD` | — | Spectra Intelligence creds for threat-data sync (docker page) |

Threat DB variants and sizes (docker + usage pages): Standard scope (for `/scan`) malicious data ≈ 20 GiB; Non-limited scope (for hash lookups) ≈ 40 GiB; suspicious (paranoid) ≈ 1 GiB; goodware data 64 MiB; extra space needed during updates. User overrides apply only to top-level files, not archive members.

Requirements (Deployment page): ≥ 32 GB RAM for files up to 2 GB (processing may need up to 8× file size in RAM); ≥ 100 GB disk; each idle Spectra Core instance ≈ 1.4 GB RAM. Volumes: `/rl/threat-data` (classification data; mount externally or the container re-downloads ~20 GiB each start) and `/rl/tmp` (uploads/unpacked files; tmpfs recommended).

Docker *(verbatim, getting-started and docker pages)*:
```
docker login registry.reversinglabs.com
docker pull registry.reversinglabs.com/fie/file-inspection-engine:latest
docker run -d --name fie -p 8000:8000 -e RL_LICENSE="$(cat /path/to/rl-license.lic)" registry.reversinglabs.com/fie/file-inspection-engine:latest

docker run --rm -it -e RL_LICENSE="$(cat <path/to/license/file>)" -v /path/on/host/threat-data:/rl/threat-data -v /path/on/host/tmp:/rl/tmp --net host registry.reversinglabs.com/fie/file-inspection-engine:3.6.0

# configuration page example (proxy, paranoid, threat details)
docker run --rm -it -e RL_LICENSE="the content of the license file" -e RL_PROXY_ADDRESS=http://proxy.server.lan -e RL_MAX_UPLOAD_FILE_SIZE=200 -e RL_PARANOID_MODE=true -e RL_WITH_THREAT_DETAILS=true -p 127.0.0.1:8000:8000 -v /external/threat-data:/rl/threat-data -v /external/tmp:/rl/tmp file-inspection-engine:3.1.0

# offline threat-data sync
docker run --rm -it -e RL_CLOUD_USERNAME=username -e RL_CLOUD_PASSWORD=password -e RL_PARANOID_MODE=true -v ./external/dir:/rl/threat-data:z --entrypoint ./threat-data registry.reversinglabs.com/fie/file-inspection-engine:3.6.0 sync /rl/threat-data
```
Initial threat-data download: "several minutes" (getting-started) / 30–90 minutes (kubernetes page); completion log `threatdata.UpdateManager` "Cloud update run finished".

Kubernetes *(verbatim, kubernetes page; GKE example)*:
```
echo "${SPECTRA_INTELLIGENCE_PASSWORD}" | helm registry login -u "u/example/fie" --password-stdin registry.reversinglabs.com
helm install fie oci://registry.reversinglabs.com/fie/charts/fie --create-namespace --namespace fie \
  --set settings.cloudPassword="${SPECTRA_INTELLIGENCE_PASSWORD}" --values values-deploy-example-gcp.yaml \
  --set-file licenseFileContent=rl-license.enc
helm pull oci://registry.reversinglabs.com/fie/charts/fie      # chart version shown: 0.2.1
kubectl -n fie logs -f deploy/fie
```
values.yaml example (Examples/values): image `registry.reversinglabs.com/fie/file-inspection-engine`; `resources.requests` cpu 8 / memory 32Gi / ephemeral-storage 100Gi; storage `size: 32Gi`, `className: gp2`, `rlTmpInRam: true`, `tmpfsSize: 20Gi`; service ClusterIP port 8000; settings `httpAddress ":8000"`, `concurrencyLimit 20`, `numberOfRegularCores 4`, `numberOfLargeCores 2`. CPU request via Downward API:
```yaml
env:
- name: RL_CPU_REQUEST
  valueFrom:
    resourceFieldRef:
      containerName: fie
      resource: requests.cpu
```
Full Deployment manifest with probe definitions: **UNCONFIRMED** (not shown on fetched pages; only the `/livez` and `/readyz` endpoints are given).

Python SDK: `ReversingLabs.SDK.fie.FileInspectionEngine(host, verify, user_agent, proxies)`; methods `test_connection`, `scan_using_file_path`, `scan_using_open_file`, `report_using_file_path`, `report_using_open_file` (https://github.com/reversinglabs/reversinglabs-sdk-py3; https://pypi.org/project/reversinglabs-sdk-py3/).

---

## 2. Spectra Detect (TitaniumScale) APIs

Sources:
- API overview: https://docs.reversinglabs.com/SpectraDetect/API/
- Worker Usage API: https://docs.reversinglabs.com/SpectraDetect/API/UsageAPI/
- Worker Service API: https://docs.reversinglabs.com/SpectraDetect/API/ServiceAPI/
- Manager API: https://docs.reversinglabs.com/SpectraDetect/API/ManagementAPI/
- Reports/analysis: https://docs.reversinglabs.com/SpectraDetect/Usage/Analysis/

Components: **Manager** (c1000; management API), **Worker** (Service API + Usage API), **Hub** (load-balancing appliance; returns links to Worker tasks and does not serve reports). There is no separate "Hub API"; Hub-specific settings are managed through the Manager API (`/api/v1/tiscale-hub-group/...`, connectors).

### 2.1 Auth
Header `Authorization: Token <token>`; token 30–60 alphanumeric chars; ignored if the Worker does not require a token. Manager tokens: `POST /api/v1/auth/token/` multipart `username`,`password` → `{"token": "..."}` (ManagementAPI).
Optional header `X-TiScale-Token: <string>` tags uploads for later filtering via `?token=`.

### 2.2 Worker Usage API — base `https://{server}/api/tiscale/v1`

| Method | Path | Payload / params | Response |
|---|---|---|---|
| POST | `/upload` | multipart: `file` (req), `user_data` (JSON string), `custom_data` (JSON string) | `{"task_url": "https://.../api/tiscale/v1/task/{id}"}` (async) |
| POST | `/upload/sync` | same as `/upload`; also accepts the GET task query params | full report, waits for processing (sync) |
| POST | `/submit-url` | JSON: `url` (req), `hash`, `custom_authorization_header`, `user_data`, `custom_data` | task_url |
| POST | `/submit-container-image` | JSON: `image` (req), `image_platform`, `credential_helper_authentication` {`Username`,`Secret`} | task_url |
| GET | `/task` | query `age` (seconds), `token` | array of `{submitted, task_id, processed}` |
| GET | `/task/{task_id}` | query `report_type`, `view`, `top_container_only`, `malicious_only`; deprecated `include_fields`, `exclude_fields`, `full`, `v13` | report (fields below) |
| DELETE | `/task/{task_id}` | | 200 empty |
| DELETE | `/task?age={seconds}` | `age` required; `0` = all | |
| GET | `/yara` | | `{"id"}` changes when ruleset changes |
| GET | `/api/tiscale/v2/sync-status` | `errorOnly` | `revision`, `rulesets[]{revision,key,hash,errors}` |
| POST | `/pull/all` | | 200 / 417 (sync disabled or failed) |
| GET | `/quota`, `/quota/company` | | `limits[]{limit,limit_type,limit_exceeded,products,users}`, `usages.daily/monthly` |
| GET/POST/PUT | `/api/license/v1/`, `/status/`, `/machine-id/generate`, `/upload` (PUT multipart `file`) | | license status values `VALID, ONLINE, INVALID, EXPIRED, NO_LICENSE, NO_MACHINE_ID` |

`user_data` keys: `password_list` [], `network` {`src_ip`,`src_port`,`dst_ip`,`dst_port`}, **`callback`** {`url`, `report_type` (`small`|`medium`|`large`), `view` (e.g. `flat`, `extended`)} default medium report, `deep_cloud_analysis` {`full_scan`, `skip_av_scan`, `skip_wait_for_av_results`, `wait_timeout_in_minutes`, `skip_unpacked_files`, `rescan_enabled`, `rescan_threshold_in_days`, `hash_block_list`}.
`custom_data` keys: `source_tag`, `integrity_check_hash` (SHA1; mismatch discards sample), `image_metadata`.

Task response fields: `submitted`, `task_id`, `processed` (null until ready), `worker_ip`, `worker_address`, `worker_hostname`, `direct_sender`, `forwarded_for`, `tc_report`, `file_link` (S3 only), `custom_data`, `deep_cloud_analysis` {`status`: `PREPROCESSING|WAITING_FOR_AV_RESULTS|TIMED_OUT|FINISHED|NO_AV_ANALYSIS|NO_WAIT|SUBSCRIBE_ONLY`, `submitted_av_scans`, `completed_av_scans`}.

Report types (`?report_type=`): `small`, `extended_small`, `medium` (default), `large` (= old `?full=true`), plus `classification`, `classification_tags`, `extended`, `mobile_detections`, `mobile_detections_v2`, `short_cert`. Views (`?view=`): `flat`, `flat-one`, `classification_top_container_only`, `no_goodware`, `no_email_indicator_reasons`, `splunk-mod-v1`. (Usage/Analysis page)

`tc_report` structure: `tc_report[].info.file` {`file_type`,`file_subtype`,`file_name`,`file_path`,`size`,`entropy`,`hashes`}; `tc_report[].classification` {`classification` (0 none/1 goodware/2 suspicious/3 malicious), `factor`, `propagated`, `scan_results[]{name,result}`, `rca_factor`, `propagation_source`}.

Status codes: 200, 400, 401, 403, 404, 417, 500, 503 ("Paused - TiCloud quota exceeded", "TiCloud is not configured"), 201 (license applied).
Limits: only stated size limit is 2.2 GB for `full_scan` in Deep Cloud Analysis. General upload size limit: **UNCONFIRMED** (not on fetched pages). Retention: reports kept 90 minutes by default (one section) vs. removed 30 minutes after processing (another) — doc inconsistency.

Example curl *(verbatim, UsageAPI page)*:
```
curl -X POST https://tiscale-worker-01/api/tiscale/v1/upload -H 'Authorization: Token exampletoken' -F file=@Classification.zip -F 'user_data={"callback": {"view": "flat", "report_type": "large", "url": "https://example.com:8080"}, "password_list": ["pass","pass2","pass3"]}'
curl -X POST https://tiscale-worker-01/api/tiscale/v1/upload -H 'Authorization: Token exampletoken' -F file=@sample.pdf -F 'custom_data={"source_tag": "ExampleTag"}'
curl -X POST https://tiscale-worker-01/api/tiscale/v1/submit-url -H 'Authorization: Token exampletoken' -H 'Content-Type: application/json' -d '{"url": "https://example.com/file", "custom_authorization_header": {"Custom-Token": "token_value"}}'
curl -X POST https://tiscale-worker-01/api/tiscale/v1/submit-container-image -H 'Authorization: Token exampletoken' --json '{"image": "alpine:3.21.3", "image_platform": "linux/arm64/v8"}'
curl 'https://tiscale-worker-01/api/tiscale/v1/task/7?report_type=large&view=flat' -H 'Authorization: Token exampletoken'
curl -X DELETE 'https://tiscale-worker01:8080/api/tiscale/v1/task?age=0' -H 'Authorization: Token exampletoken'
```

### 2.3 Worker Service API — base `https://{server}/srv/tiscale/v1` (ServiceAPI page)
| Method | Path | Response |
|---|---|---|
| GET | `/srv/tiscale/v1/sysinfo` | `load_average[]`, `queue_size`, `max_queue_name`, `max_queue_size`, `hagent_running` (deprecated), `scratch_space`, `root_space` |
| GET / PUT | `/srv/tiscale/v1/mode` | `{"paused": bool}`; PUT JSON body `{"paused": true}` |
| GET | `/srv/tiscale/v1/available` | 200 empty; 503 `paused` / `paused - TiCloud quota exceeded` / `not healthy` |
| GET | `/srv/tiscale/v1/stats` | arrays aligned to timeframes `1m,10m,1h,8h,1d`: `files_submitted`, `bytes_submitted`, `files_processed`, ..., `callback_success`, `callback_failure`, `s3_*`, `sns_*`, `splunk_*` |
| GET | `/api/status/v1/liveness` | 200 `{"message": "", "status": "OK"}`; 429 overloaded; 503 |
| GET | `/api/status/v1/readiness` | 200 / 503 (license, disk, queue, cloud quota, DB, services) |
| GET | `/api/tiscale/v1/support` | ZIP of support logs (Hub and Worker) |
| GET | `/metrics` | Prometheus (API overview page) |

### 2.4 Manager API (c1000) — selected endpoints (ManagementAPI page)
`POST /api/v1/auth/token/`; backup `/api/v1/backup/create/`, `/api/v1/backup/`, `/api/v1/backup/download/`, `/api/v1/backup/restore-upload/`; users `/api/v1/authentication/users/...`; `/api/v1/config/ticloud/` (Spectra Intelligence `enable,url,user,token,timeout`); appliances `POST /api/v1/appliances/create/` (`type`: `a1000` | `tiscale-worker` | `tiscale-hub`), `GET /api/v1/appliances/`, `GET /api/v1/appliances/licensing/`; config groups `/api/v1/config-group/{create,content,retrieve,update,list,delete,resolve-mismatch}/`; Hub groups `/api/v1/tiscale-hub-group/{create,save,update}/{group_name}/`; Hub connectors `/api/v1/appliances/{id}/connectors/{connector_name}/...` with `connector_name` ∈ `abusebox, azure-data-lake, fileshare, graph-api, s3, sftp, share-file, smtp, icap`; package mgmt `/api/v1/package-management/{appliance_type}/{version}/`, `/api/upgrade/start/`, `/api/upgrade/status/`; central logging `/api/central-logging/v1/multiscan/hashes/`.
Example *(verbatim)*: `curl -X POST 'https://c1000.example.com/api/v1/auth/token/' --form "username=user123" --form "password=pass123"`

### 2.5 Python SDK — `ReversingLabs.SDK.tiscale.TitaniumScale`
Constructor: `TitaniumScale(host, token, wait_time_seconds, retries, verify, proxies, user_agent)`; e.g. `TitaniumScale(host="https://tiscale.address", token="examplesecrettoken", verify=True, wait_time_seconds=5, retries=6)`.
Methods: `upload_sample_from_path`, `upload_sample_from_file`, `get_results`, `upload_sample_and_get_results`, `list_processing_tasks`, `get_processing_task_info`, `delete_processing_task`, `delete_multiple_tasks`, `get_yara_id`.
(https://github.com/reversinglabs/reversinglabs-sdk-py3; https://pypi.org/project/reversinglabs-sdk-py3/)

---

## 3. Spectra Analyze (A1000) API

Sources:
- Tokens: https://docs.reversinglabs.com/SpectraAnalyze/api-documentation/tokens/
- Submissions: https://docs.reversinglabs.com/SpectraAnalyze/api-documentation/submissions/
- Deprecated endpoints: https://docs.reversinglabs.com/SpectraAnalyze/api-documentation/deprecated-api/
- Classification: https://docs.reversinglabs.com/SpectraAnalyze/api-documentation/classification-status-api/
- Summary report: https://docs.reversinglabs.com/SpectraAnalyze/api-documentation/report-summary-api/
- Full report: https://docs.reversinglabs.com/SpectraAnalyze/api-documentation/full-report-api/
- YARA: https://docs.reversinglabs.com/SpectraAnalyze/api-documentation/yara-api/
- Advanced Search: https://docs.reversinglabs.com/SpectraAnalyze/api-documentation/advanced-search-api/
- Submission limits: https://docs.reversinglabs.com/SpectraAnalyze/file-submissions/

### 3.1 Auth
`POST /api-token-auth/` form `username`, `password` → 200 `{"token": "..."}` (400 on bad creds). Then every request: `Authorization: Token <token>`. Tokens can also be created in GUI (Administration > Tokens).
```
curl --request POST 'https://appliance.example.com/api-token-auth/' --form 'username="example_user"' --form 'password="example_password"'
curl -H "Authorization: Token exampletoken" https://a1000.example.com/api/samples/B12B33EAA90E3A3C34D3366254224EA15CF9CC52/ticore/
```

### 3.2 Upload
Current: **`POST /api/submit/file/`** (multipart). Fields: `file` (req, one per request), `filename`, `tags` (comma-separated), `comment` (limited HTML), `archive_password` (ZIP with exactly one file), `analysis` (JSON: `local_only`, `rl_dynamic_analysis` {`platform` windows7|windows10|windows11|macos_11|linux|android12, `geolocation`, `locale`, `sample_name`, `internet_simulation`, `timeout`}, `rl_auxiliary_analysis`, `cloud`, `cape`, `cisco_secure_malware_analytics`{profile}, `cuckoo`, `fireeye`{profile}, `joe`{profile}, `vmray_tcbase`), `metadata` (JSON: `source_address`, `file_dir`, `file_origin_link`, `hostname`, `filter_name`, `source_tag`, `additional_data`).
`POST /api/submit/url/`: `url` (req http/https), `crawler` (`local` default | `cloud`), `analysis`.
Response: `code` (201), `message`, `detail` {`id`, `sha1`, `user`, `created`, `filename`}. Codes 201/400/403/405 (maintenance)/413 (size)/429 (RAM/queue/quota)/503 (disk).
Legacy: **`POST /api/uploads/`** is deprecated, kept for backward compatibility; fields `file`|`url`, `analysis`, `crawler`, `archive_password`, `rl_cloud_sandbox_platform`, `comment`, `filename`, `tags`; response detail adds `href`.
Limits (file-submissions page): default max upload 10 GB (admin-configurable); dynamic analysis ≤ 400 MB; YARA not applied to extracted files > 700 MB; URL submissions ≤ 50 files × 100 MB, total 200 MB default (max 700 MB).
Example curl for /api/submit/file/: **not on page** *(constructed)*:
```
curl -X POST 'https://appliance.example.com/api/submit/file/' -H 'Authorization: Token exampletoken' -F 'file=@sample.exe' -F 'tags=blog,test' -F 'analysis={"cloud": true}'
```

### 3.3 Classification
`GET /api/samples/v3/{hash_value}/classification/` (hash = SHA1|SHA256|MD5). Query `localonly` (0|1; 1 disables Spectra Intelligence fallback), `av_scanners` (0|1). Legacy v1 `GET /api/samples/{hash}/classification/?localonly=` deprecated. Quota: 10,000 Spectra Intelligence lookups/day → 429 until 00:01 UTC.
Response: `sha1`, `sha256`, `md5`, `classification` (MALICIOUS|SUSPICIOUS|GOODWARE|UNKNOWN; example shows lowercase), `riskscore` (0–10), `first_seen`, `last_seen`, `classification_result` (threat name), `classification_origin`, `classification_reason` (UNKNOWN|THREAT REPUTATION|SIGNATURE|CERTIFICATE|FORMAT|EXPLOIT|YARA|RHA1|USER|CLOUD), `cloud_last_lookup`, `data_source`, `av_scanners` (if requested).
```
curl -X GET 'https://appliance.example.com/api/samples/v3/cf8e42c4a0862c807f0de3c656d2cd1c99cc5a27/classification/' --header 'Authorization: Token exampletoken'
```

### 3.4 Reports
- Summary: `POST /api/samples/v2/list/` JSON `hash_values[]` (same hash type), `fields[]`, `include_networkthreatintelligence`, `skip_reanalysis` (default false → fetching triggers reanalysis). Response `count,next,previous,results[]` with `id, sha1, sha256, md5, category, file_type, file_subtype, identification_name, identification_version, file_size, extracted_file_count, local_first_seen, local_last_seen, classification_origin, classification_reason, classification, riskscore, classification_result, tags, aliases, summary{indicators,unpacking_status}, ticore, ticloud, imphash, classification_source, discussion, proposed_filename, networkthreatintelligence, domainthreatintelligence, av_scanners, av_scanners_summary`. Max hashes per request: **UNCONFIRMED**.
- Full/detailed: `POST /api/samples/v2/list/details/` same params; default fields `rl_auxiliary_analysis, av_scanners, av_scanners_summary, cape, cisco_secure_malware_analytics, cuckoo, discussion, joe, fireeye, rl_cloud_sandbox, sources, sample_summary, ticore, tags, ticloud, vmray_tcbase`.
```
curl -X POST 'https://appliance.example.com/api/samples/v2/list/' --header 'Authorization: Token exampletoken' --header 'Content-Type: application/json' --data '{"hash_values":["<sha1_hash>"], "fields": ["summary"]}'
curl -X POST 'https://appliance.example.com/api/samples/v2/list/details/' --header 'Authorization: Token exampletoken' --header 'Content-Type: application/json' --data '{"hash_values":["6cadcefb80b7e757323aa46fba909d72"], "fields": ["classification_result", "sources", "av_scanners_summary"]}'
```
- Spectra Core (ticore) report: `GET /api/samples/{hash}/ticore/` (seen in tokens-page example; SDK `get_titanium_core_report_v2`).

### 3.5 YARA
`GET /api/yara/v2/rulesets/` (`type`, `status`, `source`, `page`, `page_size`); `GET /api/yara/ruleset/content/?name=`; `GET /api/yara/v2/ruleset/matches/?name=`; `POST /api/yara/ruleset/` form `name` (3–48 chars), `content`, `publish`, `ticloud` (bool; rulesets > 1 MB cannot run in cloud); `DELETE /api/yara/ruleset/`; `POST /api/yara/ruleset/{enable|disable}/`; `GET|POST /api/yara/ticloud/time/`; `POST /api/yara/revisions/matches/bulk-delete/`. Separate page for retro hunting: .../api-documentation/yara-retro-api (not fetched).

### 3.6 Advanced Search
`POST /api/samples/v3/search/` JSON `query` (req, `field:value` syntax, AND/NOT/parentheses/ranges/wildcards), `ticloud` (bool default false), `page`, `records_per_page` (default 20, max 100), `sort` (`sha1|firstseen|threatname|sampletype|filecount|size` + asc|desc), `start_search_date`/`end_search_date` (YYYY-MM-DD, cloud only). Response `rl.web_search_api` {`next_page`, `more_pages`, `sample_count`, `entries[]{sha1,sha256,md5,filename,antivirus,firstseen,lastseen,available,size,sampletype,classification,threatname,factor,filecount}`, `last_search_date`, `end_of_dataset`, `total_count`}. `POST /api/samples/v3/search/total-count` (cloud count). V2 `POST /api/samples/v2/search/` kept for compatibility.

### 3.7 Python SDK — `ReversingLabs.SDK.a1000.A1000`
Constructor `A1000(host, username, password, token, fields_v2, ticore_fields, wait_time_seconds, retries, verify, proxies, user_agent)`; token is default auth, username/password fetches a token.
Key methods: `submit_file_from_path`, `submit_file_from_handle`, `submit_file_and_get_summary_report`, `submit_file_and_get_detailed_report`, `submit_url`, `submit_url_and_get_report`, `file_analysis_status`, `get_classification_v3`, `get_summary_report_v2`, `get_detailed_report_v2`, `get_titanium_core_report_v2`, `reanalyze_samples_v2`, `list_extracted_files_v2`, `download_sample`, `download_extracted_files`, `delete_samples`, `create_pdf_report`/`download_pdf_report`, `create_dynamic_analysis_report`/`download_dynamic_analysis_report`, `set_classification`, `get_user_tags`/`post_user_tags`, YARA: `get_yara_rulesets_on_the_appliance_v2`, `get_yara_ruleset_contents`, `get_yara_ruleset_matches_v2`, `create_or_update_yara_ruleset`, `delete_yara_ruleset`, `enable_or_disable_yara_ruleset`, `start_or_stop_yara_local_retro_scan`, `start_or_stop_yara_cloud_retro_scan`; `advanced_search_v3`, `advanced_search_v3_aggregated`; network: `network_url_report`, `network_domain_report`, `network_ip_addr_report`, `network_ip_to_domain`, `network_urls_from_ip`, `network_files_from_ip`. (https://github.com/reversinglabs/reversinglabs-sdk-py3)

---

## 4. Spectra Intelligence (TitaniumCloud)

Sources:
- Overview/auth/quota: https://docs.reversinglabs.com/SpectraIntelligence/
- Index of all TCA/TCF pages: https://docs.reversinglabs.com/llms.txt
- TCA-0101: https://docs.reversinglabs.com/SpectraIntelligence/API/FileThreatIntel/tca-0101/
- TCA-0104: https://docs.reversinglabs.com/SpectraIntelligence/API/FileThreatIntel/tca-0104/
- TCA-0407: https://docs.reversinglabs.com/SpectraIntelligence/API/NetworkThreatIntel/tca-0407/
- TCA-0403: https://docs.reversinglabs.com/SpectraIntelligence/API/NetworkThreatIntel/tca-0403/
- TCA-0303 (YARA Hunting): https://docs.reversinglabs.com/SpectraIntelligence/API/MalwareHunting/tca-0303/
- TCA-0201 (File Download): https://docs.reversinglabs.com/SpectraIntelligence/API/Automation/tca-0201/
- TCA-0205 (Reanalyze/Rescan): https://docs.reversinglabs.com/SpectraIntelligence/API/Automation/tca-0205/
- TCA-0206 (Reputation & Metadata Alerts / Data Change Subscription): https://docs.reversinglabs.com/SpectraIntelligence/API/Automation/tca-0206/
- TCF-0101 (Malware detection feed): https://docs.reversinglabs.com/SpectraIntelligence/Feed/FileIndicators/tcf-0101/
- TCF-0111 (Malware presence change events): https://docs.reversinglabs.com/SpectraIntelligence/Feed/FileIndicators/tcf-0111/

### 4.1 General
Host `data.reversinglabs.com`, HTTPS required. **HTTP Basic auth** on every request (401 without). Per-API rate limits stated on each page; contract-level quotas; HTTP 429 when daily/monthly quota reached or rate limit exceeded ("Rate limit exceeded" message); daily quota resets 00:00 UTC. Bulk requests max 100 hashes (HTTP 413 if exceeded); each valid hash in a 200 bulk response counts one query; each next-page counts separately. Bulk POSTs require `Content-Type: application/octet-stream`. "u/" username prefix: **UNCONFIRMED** (not on overview page; the FIE Kubernetes page uses placeholder `u/example/fie` for Spectra Intelligence credentials).

**Correction to the task brief:** TCA-0303 is the **YARA Hunting API**, not sample download. Sample download is **TCA-0201 File Download API**.

### 4.2 TCA-0101 File Reputation (Malware Presence) — rate limit 500 req/s
- Single: `GET /api/databrowser/malware_presence/query/{hash_type}/{hash_value}?format=json&extended=true&show_hashes=true`
- Bulk: `POST /api/databrowser/malware_presence/bulk_query/{post_format}` (json|xml), optional `?extended=true&show_hashes=true`; ≤ 100 hashes; body `{"rl":{"query":{"hash_type":"sha1","hashes":[...]}}}`
- Response `rl.malware_presence`: `status` ∈ `MALICIOUS | SUSPICIOUS | KNOWN | UNKNOWN`; extended: `threat_name`, `threat_level` (0–5), `trust_factor` (0–5), `scanner_count`, `scanner_match`, `scanner_percent`, `first_seen`, `last_seen`, `reason`, `query_hash`, `classification` {`platform`, `subplatform`, `type`, `family_name`, `is_generic`}; `show_hashes` adds `md5`,`sha1`,`sha256`. Bulk: `rl.entries[]`, `invalid_hashes`.
- Example *(constructed from documented path + overview auth)*:
```
curl -u 'USER:PASS' 'https://data.reversinglabs.com/api/databrowser/malware_presence/query/sha1/a25b6db2d363eaa31de348399aedc5651280b52b?format=json&extended=true'
curl -u 'USER:PASS' -H 'Content-Type: application/octet-stream' --data-binary '{"rl":{"query":{"hash_type":"sha1","hashes":["13e40f38427a55952359bfc5f52b5841ce1b46ba"]}}}' 'https://data.reversinglabs.com/api/databrowser/malware_presence/bulk_query/json?extended=true'
```
(`?format=json` on the single endpoint: shown for TCA-0104; for TCA-0101 the page only shows `extended`/`show_hashes` — JSON default/format param for 0101 is **UNCONFIRMED**.)

### 4.3 TCA-0104 File Analysis (rldata) — rate limit 100 req/s
- `GET /api/databrowser/rldata/query/{hash_type}/{hash_value}?format=json` (default xml)
- `POST /api/databrowser/rldata/bulk_query/{post_format}` ≤ 100 hashes
- Response `rl.sample`: `sha1, md5, sha256, sha384, sha512, ripemd160, ssdeep, tlsh, sample_size, relationships{container_sample_sha1[], parent_sample_sha1[]}, analysis.entries[]{record_time, analysis_type, analysis_version, tc_report{info{file{file_type,file_subtype}, identification{name}}, metadata, interesting_strings[], story}}, xref{entries[]{record_time, scanners[]}, first_seen, last_seen, sample_type}, sources.entries[]{record_time, tag, properties[], domain}, dynamic_analysis.entries[]`. Bulk: `rl.entries[]`, `invalid_hashes[]`, `unknown_hashes[]`.

### 4.4 TCA-0407 Network Reputation
- `POST /api/networking/reputation/v1/query/{post_format}` (json|xml); ≤ 100 locations (413 if more)
- Body: `{"rl":{"query":{"network_locations":[{"network_location":"<url|ip|domain>","type":"url|ip|domain"}],"response_format":"json","private":false}}}`
  - `type` optional (auto-detected); `response_format` default xml; **`private`** (bool, default false): when true the queried location and results are not shared with third-party sources and excluded from public feeds.
- Response `rl.entries[]`: `type`, `requested_network_location`, `classification` (`malicious|suspicious|known|unknown`, lowercase), `reason` (e.g. `third_party_reputation`, `user_override`, `analyst_override`), `threat_level` (0–5), `threat_name`, `first_seen`, `last_seen`, `associated_malware` (bool), `third_party_reputations` {`total`,`undetected`,`malicious`,`suspicious`,`clean`}, `categories`.
- Rate limit: not stated on page (**UNCONFIRMED**).
```
curl -u 'USER:PASS' -H 'Content-Type: application/json' -d '{"rl":{"query":{"network_locations":[{"network_location":"http://icayus.com/wTpWgvg"}],"response_format":"json","private":true}}}' 'https://data.reversinglabs.com/api/networking/reputation/v1/query/json'   # constructed
```

### 4.5 TCA-0403 URL Threat Intelligence — overview states 5 req/s
- URL report: `POST /api/networking/url/v1/report/query/{json|xml}` body `{"rl":{"query":{"url":"https://example.org","response_format":"json"}}}`
- Bulk: `POST /api/networking/url/v1/report/bulk_query/{json|xml}` body `urls[]` ≤ 100
- Downloaded files: `POST /api/networking/url/v1/downloaded_files/query/{json|xml}` params `url`|`analysis_id`, `last_analysis`, `classification` (KNOWN|SUSPICIOUS|MALICIOUS|UNKNOWN), `limit` (default 1000), `extended`, `page`
- Feeds: `GET /api/networking/url/v1/notifications/query/latest[/page/{page}]?format=json&limit=1-1000`; `GET /api/networking/url/v1/notifications/query/from/{utc|timestamp}/{start_time}[/page/{page}]` (90-day retention)
- Response `rl`: `sha1`, `base64`, `requested_url`, `last_seen`, `classification`, `reason` (`whitelist|blacklist|file_reputation|sandbox|third_party_reputation|domain_third_party_reputation|user_override|analyst_override`, `redirect_` prefix for redirects), `threat_level` (0–5), `threat_name`, `categories`, `analysis{first_analysis, analysis_history[], last_analysis, analysis_count, statistics{total,known,suspicious,malicious,unknown}}`, `dynamic_analysis{...classification MALICIOUS|SUSPICIOUS|CLEAN|UNKNOWN, risk_score 0–10}`, `third_party_reputations{statistics{total,malicious,suspicious,clean,undetected}, sources[]{source,detection,categories,update_time,detect_time}}`.

### 4.6 TCA-0201 File Download — 100 req/min, ≤4 parallel threads suggested
- `GET /api/spex/download/v2/query/{md5|sha1|sha256}/{hash_value}` → byte stream; 403 private/unavailable (subscribe via TCA-0206 to be alerted); 409 retry/resume
- Status: `POST /api/spex/download/v2/status/bulk_query/{post_format}[?format=json]` ≤ 1000 hashes → `rl.entries[]{sha1,size}` (size −1 = not downloadable), `unknown_hashes`, `invalid_hashes`
```
curl -u 'USER:PASS' -o sample.bin 'https://data.reversinglabs.com/api/spex/download/v2/query/sha1/a25b6db2d363eaa31de348399aedc5651280b52b'   # constructed
```

### 4.7 TCA-0303 YARA Hunting
Ruleset admin: `POST /api/yara/admin/v1/ruleset` JSON `ruleset_name` (3–48, `^[a-z,A-Z,0-9,_-]*$`), `text`, `sample_available`; `GET|DELETE /api/yara/admin/v1/ruleset/{ruleset_name}`; `GET .../ruleset/{name}/text`; `GET /api/yara/admin/v1/ruleset` (list; fields `ruleset_name`, `valid`, `approved`). Matches feed: `GET /api/feed/yara/v1/query/{timestamp|utc}/{time_value}?format=json&extended=true` → `rl.feed{entries[]{sha1,file_type,timestamp,ruleset_name,rule[]{meta,identifier,tag,matched_data[]{string_identifier,match_offset,matched_string}},sample_available}, last_timestamp, name, time_range}`. Limits: ruleset ≤ 10 MB; files ≤ 200 MB scanned; 365-day retention; ≤ 1000 records/query; ≤ 24 h span; modules PE, ELF, Dex, Macho, String, Math, Hash, Time, Dotnet. Rulesets go through validation before activation. Retro hunting: TCA-0319 (not fetched).

### 4.8 TCA-0205 Reanalyze (Rescan) — 10 req/s
- `GET /api/rescan/v1/query/{hash_type}/{hash_value}` → 200 "Sample sent for rescanning" / 404 "Requested sample unavailable"
- `POST /api/rescan/v1/bulk_query/{post_format}[?format=json]` ≤ 100 hashes → `rl{sent_for_rescan[], sample_unavailable[], unknown_hashes[], invalid_hashes[]}`

### 4.9 TCA-0206 Reputation & Metadata Alerts (Data Change Subscription) — the "notification"/reclassification webhook-equivalent (pull-based; no push webhook documented)
- Subscribe: `POST /api/subscription/data_change/v1/bulk_query/subscribe/{json|xml}` body `{"rl":{"query":{"hash_type":"sha1","hashes":[...]}}}` (≤ 100/request; up to 1e9 subscribed; valid 1 year; unseen samples SHA1 only) → `rl.subscription_data_change{hash_type, subscribed[], invalid_hashes, unknown_hashes}`
- Unsubscribe: `POST /api/subscription/data_change/v1/bulk_query/unsubscribe/{json|xml}`
- Start: `PUT /api/feed/data_change/v3/start/{timestamp|utc}/{time_value}`
- Pull: `GET /api/feed/data_change/v3/pull?events=malware_presence&format=json&limit=1000` (single-threaded)
- Continuous: `GET /api/feed/data_change/v3/query/{timestamp|utc}/{time_value}` (next batch = `last_timestamp`+1)
- Entries: `record_on`, `sha1`, `sha256`, `md5`, `updated_sections` ∈ `xref | sample_available | malware_presence | sample_became_shareable | dynamic_analysis`
- Push webhooks/callback URLs from Spectra Intelligence: **UNCONFIRMED / not found** (all alerting is pull feeds; quota alerts go to contact email).

### 4.10 Feeds
- **TCF-0101 Malware detection feed**: `GET /api/feed/malware/detection/v1/query/{timestamp|utc}/{time_value}?format=json|xml|tsv&sample_available=true&limit=1000`; `GET /api/feed/malware/detection/v1/query/pull`; `PUT /api/feed/malware/detection/v1/query/start/{time_format}/{time_value}`. Response `rl.malware_detection_feed{time_range{from,to}, entries[]{sha1,md5,sha256,sample_type,sample_size,platform}, last_timestamp}`. 365-day retention; ≤ 1000 records.
- **TCF-0111 Malware presence change events feed** (reclassification): `GET /api/feed/mwp_change_events/v1/query/{timestamp|utc}/{time_value}?format=json`; `.../query/pull`; `PUT .../query/start/...`. Fields `sha1, sha256, md5, event_type (NEW_MALICIOUS | FP | THREAT_NAME_CHANGE), classification, threat_name, sample_size, sample_type, record_on, last_timestamp`. 365-day retention.
- Other feed codes (llms.txt index, not fetched): TCF-0102–0106 platform-filtered malware feeds, TCF-0107 new files (first scan), TCF-0108 new files (first and rescan), TCF-0109 daily file indicators, TCF-0201–0204 CVE feeds, TCF-0301 network indicators, TCF-0401–0406 industry sector, TCF-0501/0502 whitelisted files, TCF-0601 certificate indicators, TCF-0701 supply chain security, TCF-2001 IOC feed, TCTF-0001/0003 TAXII.
- Full TCA index (llms.txt): 0101–0106, 0201–0207, 0301–0303, 0307–0321, 0330, 0401–0408, 0501–0503, 0701, 9999.

### 4.11 Python SDK (`ReversingLabs.SDK.ticloud`) — all classes share `(host, username, password, verify, proxies, user_agent, allow_none_return)`
Classes (from README): FileReputation (`get_file_reputation`), AVScanners (`get_scan_results`), FileAnalysis (`get_analysis_results`, `extract_uri_list_from_report`, `get_file_type`), RHA1FunctionalSimilarity, RHA1Analytics, URIStatistics, URIIndex, AdvancedSearch (`search`, `search_aggregated`), FileDownload (`get_download_status`, `download_sample`), URLThreatIntelligence (`get_url_report`, `get_downloaded_files`, `get_latest_url_analysis_feed`, `get_url_analysis_feed_from_date`), AnalyzeURL (`submit_url`), FileUpload, DeleteFile, ReanalyzeFile (`reanalyze_samples`), DynamicAnalysis, CertificateIndex, CertificateAnalytics, CertificateThumbprintSearch, RansomwareIndicators, NewMalwareFilesFeed (`pull_with_timestamp`, `pull`, `set_start`), MWPChangeEventsFeed (`pull_with_timestamp`, `pull`, `set_start`), NewMalwareURIFeed, NewFilesFirstScan, NewFilesFirstAndRescan, FilesWithDetectionChanges, CvesExploitedInTheWild, NewExploitOrCveSamplesFoundInWildHourly/Daily, NewWhitelistedFiles, ChangesWhitelistedFiles, ImpHashSimilarity, YARAHunting (`create_ruleset`, `delete_ruleset`, `get_ruleset_info`, `get_ruleset_text`, `yara_matches_feed`), YARARetroHunting, FileReputationUserOverride, DomainThreatIntelligence, IPThreatIntelligence, FileAnalysisNonMalicious, DataChangeSubscription (`subscribe`, `unsubscribe`, `set_start_time`, `pull_from_feed`, `continuous_data_change_feed`), NewMalwarePlatformFiltered, CustomerUsage, **NetworkReputation (`get_network_reputation`)**, MalwareFamilyDetection, VerticalFeedsStatistics, VerticalFeedsSearch, IocDataRetrieval, NetworkReputationUserOverride, TAXIIFeed, SupplyChainIoCFeed. Base classes `TiCloudAPI`, `ContinuousFeed`. Example: `FileReputation(host=host, username=username, password=password, user_agent=user_agent)`.
Install: `pip install reversinglabs-sdk-py3` (v2.15.0, Python ≥ 3.9; https://pypi.org/project/reversinglabs-sdk-py3/).

---

## 5. Spectra Assure CLI (rl-secure) and scanner images

Sources:
- CLI home: https://docs.secure.software/cli/
- Commands index: https://docs.secure.software/cli/commands
- init: https://docs.secure.software/cli/commands/init ; scan: https://docs.secure.software/cli/commands/scan ; status: https://docs.secure.software/cli/commands/status ; checks: https://docs.secure.software/cli/commands/checks ; report: https://docs.secure.software/cli/commands/report
- Installation: https://docs.secure.software/cli/installation ; rl-deploy: https://docs.secure.software/cli/deployment/rl-deploy-quick-start
- rl-scanner image: https://docs.secure.software/cli/integrations/docker-image
- rl-scanner-cloud image: https://docs.secure.software/portal/docker-image
- Integrations: https://docs.secure.software/cli/integrations/
- Policy configuration: https://docs.secure.software/cli/configuration/policy-configuration ; policies: https://docs.secure.software/policies/overview ; threat hunting policies: https://docs.secure.software/policies/threat-hunting
- ML model scanning: https://docs.secure.software/concepts/scanning/ml-model-scan ; supported formats: https://docs.secure.software/concepts/language-coverage
- GitHub Action: https://github.com/reversinglabs/gh-action-rl-scanner-only

### 5.1 Commands (commands index)
`checks, clean, config, create, export, find, init, inspect, license, list, prune, remove, rename, report, scan, status, sync, update, vault`. Internet connection required (license/capacity check against RL cloud). `rl-safe` installed alongside.

- **init**: `rl-secure init [<rl-store>]`; `-s/--rl-store`, `--vault-key`, `--rl-level` (0–5; 0 disables SAFE Levels; default L5). Store dir is always `.rl-secure`. Return 10 if no license.
- **scan**: `rl-secure scan <file-path> <purl> [opts]` / `--file-path= --purl=`; `--replace`, `--sync-with=<ver>` (scan with same settings as a reference version, for diffing), `--work-dir`, `--concurrency`, `--keep-reference`, `--no-tracking`, `-s/--rl-store`, URL import auth `--auth-user/--auth-pass/--bearer-token`, passwords `--password`, `--password-list`, `--encoded-password-list`, `--vault-key`; `?build=repro` suffix on purl. PURL format `[pkg:type/]<project></package><@version>`; a public PURL (e.g. `pkg:npm/tslib@2.8.0`) can be the file-path. Return codes: 10 license missing, 11 invalid/expired, 12 package too large, 13 monthly capacity used. Note: `--package-path`, `--report-path`, `--report-format` are **rl-scan (Docker wrapper) options, not rl-secure scan options**.
- **status**: `rl-secure status <purl> --return-status [-s store] [--no-color]`; output like `[ L5:FAIL ] <P0> [H] 20 [M] 47 [L] 210 [SUM] 277`. Numeric exit code values for status: **UNCONFIRMED** (page says exit code = status but gives no table).
- **checks**: `rl-secure checks <purl> --return-status` → exit `0` PASS, `1` CI:FAIL, `2` DF:FAIL (diff), `3` RB:FAIL (reproducible build).
- **report**: `rl-secure report <csv-format-list> <purl> [--diff-with=<ver>] [--output-path=] [--bundle=] [--force] [-s store]`; formats `rl-json, rl-html (SAFE report), sarif (2.1.0), cyclonedx (1.6), spdx (3.0.1), rl-checks, rl-cve (CSV), rl-uri (CSV), rl-diff (JSON), all`. `--diff-with` works with `rl-diff`, `rl-html`, `all`. Example: `rl-secure report all pkg:rl/my-project/my-package@1.0.2 --diff-with=1.0.1`.
- Diff workflow: scan v2 with `--sync-with=<v1>` then `report ... --diff-with=<v1>`; `checks` shows `Diff with:` and DF:FAIL.
- Policies: three Boost-INFO files per store, `.repository-policy.info`, `.project-policy.info`, `.package-policy.info` (most specific wins); `rl_scan_level` option; run `rl-secure sync` after changes.
- License install: `rl-secure license install license.key` or `license.file --site-key=your-site-key`; `rl-secure license status`.
- rl-deploy: `python3 -m pip install rl-deploy`; `rl-deploy install <dir> --encoded-key=<base64 license> --site-key=<key> --no-tracking [--proxy-server ... --proxy-port ... --proxy-username ... --proxy-password ...]`.

### 5.2 rl-scanner Docker image (`reversinglabs/rl-scanner`, Rocky Linux 9; scans locally, talks to data.reversinglabs.com)
Env: `RLSECURE_ENCODED_LICENSE` (required, Base64 license), `RLSECURE_SITE_KEY` (required), `RLSECURE_PROXY_SERVER/PORT/USER/PASSWORD`, `RLSECURE_PACKAGE_PASSWORD`, `RLSECURE_PACKAGE_ENCODED_LIST`, `RLSECURE_PACKAGE_PASSWORD_LIST`, `RLSECURE_VAULT_KEY`.
Wrapper `rl-scan` options: `--package-path` (req), `--report-path` (req, must be empty dir), `--report-format` (req: `cyclonedx, rl-checks, rl-cve, rl-html, rl-json, rl-uri, sarif, spdx, all`), `--rl-level` (1–5, default 5; not with existing store), `--message-reporter` (`text|teamcity`), `--pack-safe`, `--password*`; store mode: `--rl-store`, `--purl` (`?build=repro`), `--diff-with`, `--replace`, `--vault-key`. Helpers `rl-prune`, `rl-scan-url`, `rl-scan-purl` (npm, gem, pypi, vsx, nuget). Container installs latest rl-secure at startup (internet needed).
Exit: `0` = CI PASS; non-zero = FAIL or analysis problem (specific numbers not listed on this page).
```
docker run --rm -u $(id -u):$(id -g) -v "$(pwd)/packages:/packages:ro" -v "$(pwd)/report:/report" \
  -e RLSECURE_ENCODED_LICENSE=<base64 encoded license file> -e RLSECURE_SITE_KEY=<site key> \
  reversinglabs/rl-scanner rl-scan --package-path=/packages/deployment_pkg.tgz --report-path=/report --report-format=rl-html
```

### 5.3 rl-scanner-cloud image (`reversinglabs/rl-scanner-cloud`; scans on the Portal)
Env: `RLPORTAL_ACCESS_TOKEN` (required), `RLSECURE_PROXY_*`. `rl-scan` options: `--rl-portal-server` (req), `--rl-portal-org` (req), `--rl-portal-group` (req), `--rl-portal-host`, `--purl` (req), `--file-path` (req, ≤ 50 GB), `--filename`, `--replace`, `--force`, `--diff-with`, `--submit-only`, `--timeout` (10–1440 min, default 20), `--message-reporter`, `--report-path`, `--report-format` (`cyclonedx, rl-checks, rl-cve, rl-json, rl-summary-pdf, rl-uri, sarif, spdx, all`; no rl-html — SAFE report viewable only in Portal), `--pack-safe`. `rl-scan-url --import-url`. Exit codes: `0` PASS (or submit-only), `1` FAIL, `2` parameter parse error, `101` timeout/Portal problem/wrong entrypoint. Does not yet support password-protected archives; applies Portal org/group policies.

### 5.4 ML model scanning
- Concept page: analyzes models statically without loading them into a framework; targets malware, tampering, embedded secrets, unsafe deserialization (Pickle-based formats "can execute code during deserialization"); covers Pickle-based `.pkl`, PyTorch `.pt/.pth`, many `.bin`, plus Safetensors, ONNX, GGUF; identified models appear in the ML-BOM (part of xBOM) and SAFE report "Bill of Materials > ML Models". (https://docs.secure.software/concepts/scanning/ml-model-scan)
- Supported ML formats (language-coverage "Machine learning"): Ollama, GGUF, NumPy NPY/NPZ, SKILL.md, ClawHub, Keras, TensorFlow, scikit-learn, PyTorch, Joblib, PKL, HDF5, ONNX, Safetensors, Parquet. Other categories: Windows, Linux, macOS, Cryptography, Development, Virtual machines (VHD, VHDX, OVA, VMDK), Containers (ISO/UDF, OCI/LXD, TAR), languages (AI skills, C/C++, .NET, VB, Delphi, Python, Node.js, Ruby, Go, Rust, Java, JavaScript, PHP, AutoIt, PowerShell, Shell).
- Policy controls (threat-hunting page, "serialized data" range): **TH19101** "Detected presence of serialized data formats that can execute code."; **TH19102** "...that have networking capabilities."; **TH19103** "...that can create new processes."; **TH19104** "...that can access system interfaces."; **TH19105** "...that can manipulate other serialized files." The docs do not label these as ML-specific; other TH ranges present: TH15xxx–TH20xxx, TH30xxx. Policy ID naming scheme beyond "TH" prefix: **UNCONFIRMED**.
- Specific rl-secure command/flags for ML models: none documented; models are scanned like any other package (**UNCONFIRMED** that any ML-specific flag exists).

### 5.5 Integrations list (cli/integrations)
GitHub Action rl-scanner-only (https://github.com/marketplace/actions/gh-action-rl-scanner-only), GitHub Action rl-scanner composite (https://github.com/marketplace/actions/gh-action-rl-scanner-composite), Jenkins (https://docs.secure.software/cli/integrations/jenkins), TeamCity (https://docs.secure.software/cli/integrations/teamcity), Azure DevOps template (https://github.com/reversinglabs/rl-scanner-ado-template), Azure DevOps extension (https://marketplace.visualstudio.com/items?itemName=ReversingLabs.rl-scanner-task), GitLab CI (https://github.com/reversinglabs/rl-scanner-gitlab-include), JFrog Artifactory (https://github.com/reversinglabs/rl-scan-artifactory), DefectDojo (https://docs.secure.software/cli/integrations/defectdojo). Portal (cloud) integrations: https://docs.secure.software/portal/integrations. Community: rl-protect, Spectra Code.
GitHub Action `reversinglabs/gh-action-rl-scanner-only@v1`: env `RLSECURE_ENCODED_LICENSE`, `RLSECURE_SITE_KEY` (secrets); inputs `artifact-to-scan` (req), `report-path` (default `MyReportDir`), `rl-store`, `rl-package-url`, `rl-diff-with`, `rl-verbose`, `rl-proxy-server/port/user/password`; outputs `description` (ends PASS/FAIL), `status` (`success|failure|error`).
```yaml
- name: Scan build artifact
  id: rl-scan
  env:
    RLSECURE_ENCODED_LICENSE: ${{ secrets.RLSECURE_ENCODED_LICENSE }}
    RLSECURE_SITE_KEY: ${{ secrets.RLSECURE_SITE_KEY }}
  uses: reversinglabs/gh-action-rl-scanner-only@v1
  with:
    artifact-to-scan: 'project-1.0.1.tgz'
```

---

## 6. ReversingLabs GitHub org — relevant public repos (65 public total; https://github.com/orgs/reversinglabs/repositories?type=public)

| Repo | URL | Description |
|---|---|---|
| reversinglabs-sdk-py3 | https://github.com/reversinglabs/reversinglabs-sdk-py3 | Python 3 SDK (ticloud, a1000, tiscale, fie, advanced modules) |
| reversinglabs-sdk-cookbook | https://github.com/reversinglabs/reversinglabs-sdk-cookbook | SDK examples |
| reversinglabs-sdk-py2 | https://github.com/reversinglabs/reversinglabs-sdk-py2 | Python 2 SDK (legacy) |
| spectra-assure-sdk | https://github.com/reversinglabs/spectra-assure-sdk | Python package for Spectra Assure Portal API |
| rl-scanner | https://github.com/reversinglabs/rl-scanner | rl-scanner Docker image |
| rl-scanner-cloud | https://github.com/reversinglabs/rl-scanner-cloud | rl-scanner-cloud Docker image |
| gh-action-rl-scanner-only | https://github.com/reversinglabs/gh-action-rl-scanner-only | GitHub Action for rl-scanner |
| gh-action-rl-scanner-composite | https://github.com/reversinglabs/gh-action-rl-scanner-composite | GitHub Action, rl-scanner + report/SARIF upload |
| gh-action-rl-scanner-cloud-only | https://github.com/reversinglabs/gh-action-rl-scanner-cloud-only | GitHub Action for rl-scanner-cloud |
| gh-action-rl-scanner-cloud-composite | https://github.com/reversinglabs/gh-action-rl-scanner-cloud-composite | |
| gh-action-rl-protect-scan | https://github.com/reversinglabs/gh-action-rl-protect-scan | scans package manifests with rl-protect CLI |
| rl-scanner-gitlab-include | https://github.com/reversinglabs/rl-scanner-gitlab-include | GitLab include for rl-scanner |
| rl-scanner-cloud-gitlab-include | https://github.com/reversinglabs/rl-scanner-cloud-gitlab-include | GitLab include for rl-scanner-cloud |
| rl-scanner-ado-template / rl-scanner-ado-extension / rl-scanner-cloud-ado-template / rl-scanner-cloud-ado-extension | https://github.com/reversinglabs/rl-scanner-ado-template etc. | Azure DevOps |
| rl-scan-artifactory | https://github.com/reversinglabs/rl-scan-artifactory | JFrog Artifactory scanning |
| rlArtifactoryPlugin | https://github.com/reversinglabs/rlArtifactoryPlugin | |
| rl-scanner-to-jira | https://github.com/reversinglabs/rl-scanner-to-jira | Jira tickets from rl-json reports |
| rl-scanner-metadata | https://github.com/reversinglabs/rl-scanner-metadata | public Spectra Assure metadata for partners |
| rl-mcp-community | https://github.com/reversinglabs/rl-mcp-community | MCP server for Spectra Assure Community |
| rl-protect-skills | https://github.com/reversinglabs/rl-protect-skills | Claude Code agents/skills for Spectra Assure Community |
| rl-cli-example-struts2showcase-{github,ado,gitlab,jenkins,jenkins-multibranch,teamcity} ; rl-cloud-example-struts2showcase-{github,ado,gitlab,jenkins} | https://github.com/reversinglabs/<name> | CI example repos |
| rl-nginx-icap-module | https://github.com/reversinglabs/rl-nginx-icap-module | Nginx ICAP dynamic module |
| rl-spectra-detect-ami-scanner | https://github.com/reversinglabs/rl-spectra-detect-ami-scanner | |
| rl-spectra-ai-soc | https://github.com/reversinglabs/rl-spectra-ai-soc | |
| postman-collections | https://github.com/reversinglabs/postman-collections | Postman collections for RL REST APIs |
| reversinglabs-yara-rules / reversinglabs-yara-hunting-rules / reversinglabs-siem-rules | https://github.com/reversinglabs/reversinglabs-yara-rules | YARA / SIEM rules |
| threat_hunting_library | https://github.com/reversinglabs/threat_hunting_library | |
| iconburst-iocs | https://github.com/reversinglabs/iconburst-iocs | IconBurst npm IOCs |
| Integrations: reversinglabs-ticloudv2, reversinglabs-a1000v2, reversinglabs-tiscalev2, reversinglabsa1000, reversinglabs-ticloud-splunk-soar, reversinglabs-tiscale-splunk-soar, cb-reversinglabs-{ticloud,tiscale,a1000}-connector, rl_assemblyline, reversinglabs-misp, misp-modules, connectors (OpenCTI), PowerPlatformConnectors, reversinglabs-MicrosoftCopilotForSecurity-content, reversinglabs-soar-conent, playbooks, Azure-Sentinel, reversinglabs-ransomware-feed-for-threatconnect, reversinglabs-amplify, content (XSOAR), dockerfiles, client-python | https://github.com/reversinglabs/<name> | SIEM/SOAR/TIP integrations |

---

## UNCONFIRMED summary
- "Spectra Detect Insight" as the product name for FIE (not on any fetched page).
- FIE: full Kubernetes Deployment manifest with probe definitions; default value of `RL_CLOUD_THREAT_DATA_SCOPE`.
- Spectra Detect: general max upload file size for Worker API; exact report-retention default (docs conflict 30 vs 90 min).
- Spectra Analyze: max hashes per `/api/samples/v2/list/` request; curl example for `/api/submit/file/` is constructed.
- Spectra Intelligence: "u/" username prefix format; TCA-0407 rate limit; `format=json` parameter on TCA-0101 single query; any push webhook (none documented; all alerting is pull-based feeds).
- Spectra Assure: numeric exit codes for `rl-secure status --return-status` and rl-scanner (CLI image) beyond 0/non-zero; whether TH19101–TH19105 are documented as ML-specific (they are described generically as "serialized data formats"); policy ID naming scheme; any ML-specific scan flag.
