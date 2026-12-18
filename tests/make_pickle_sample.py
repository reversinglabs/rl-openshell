"""Build a harmless pickle that executes code on load (calls os.getcwd).

Spectra Assure should raise TH19101 ("serialized data formats that can
execute code"); rl-inspect's fast path identifies the PROTO 0x80 0x04 header
as kind=pickle. Never unpickle untrusted data; this one only returns the cwd.
"""
import pickle
import pickletools
import sys


class CallsGetcwd:
    def __reduce__(self):
        import os
        return (os.getcwd, ())


out = sys.argv[1] if len(sys.argv) > 1 else "code_exec.pkl"
data = pickle.dumps(CallsGetcwd(), protocol=4)
with open(out, "wb") as f:
    f.write(data)
print(f"wrote {out} ({len(data)} bytes); opcodes:")
pickletools.dis(data)
