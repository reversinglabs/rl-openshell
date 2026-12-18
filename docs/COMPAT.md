# Compatibility matrix

| rl-openshell | OpenShell proto commit | OpenShell release | Insight (FIE) | rl-scanner | Status |
|---|---|---|---|---|---|
| 0.1.0 (this package) | 2804f68501fc74da71ff3783b7074682a7a3e276 (2026-10-15) | pre-0.1.0 main | 3.5 / 3.6 docs | latest | unit + in-process conformance green; lab integration pending |
| lab pin (not a proto bump) | proto bundle unchanged (2804f685) | 0.1.4 (disposable lab and isolated test gateway, `values.yaml` tag) | Insight 3.7.7 (lab) | not recorded | baseline 5/5 live 2026-12-04; six-case suite offline only |

Protocol: extension protocol 1.0; contracts `openshell.supervisor-middleware.contract`, `openshell.gateway-interceptor.contract`.
