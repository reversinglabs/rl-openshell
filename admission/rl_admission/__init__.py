"""rl_admission: the admission plane for NVIDIA OpenShell.

Scans artifacts with Spectra Assure (rl-scanner container), records a
digest-keyed verdict in the shared verdict store, and promotes or quarantines
the artifact. The same verdict file is read by rl-interceptor (image digests)
and rl-inspect (prior decisions).

Commands (python -m rl_admission <cmd>):
  scan-image     scan an OCI image by reference, record its manifest digest verdict
  scan-file      scan any file/archive/model (wheel, tarball, .pt, .safetensors, .gguf, dataset archive)
  dataset        dataset admission profile: decompose, hash members, flag executables, write a dataset BOM
  promote        copy an approved image/package to the approved registry/repository (crane / curl hooks)
  revoke-hook    tiny HTTP server that receives rl-enrich revoke events and retires artifacts
"""
