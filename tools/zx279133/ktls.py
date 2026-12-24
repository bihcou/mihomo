#!/usr/bin/env python3
"""Combine the SEC overlay with package-private Linux kTLS integration."""

import argparse
import json
import os
import shutil
import subprocess
from pathlib import Path

from overlay import generate
from relay import configure


class Overlay:
    def __init__(self, go, out):
        self.go = go
        self.out = out.resolve()
        self.tools = Path(__file__).resolve().parent
        self.source = self.tools.parents[1]
        generate(go, self.out)
        self.file = self.out / "overlay.json"
        self.mapping = json.loads(self.file.read_text())["Replace"]
        self.goroot = Path(self.run("env", "GOROOT").strip()).resolve()
        self.mod = "-modfile=" + str(self.out / "zx.mod")
        for suffix in ("mod", "sum"):
            shutil.copyfile(self.source / ("go." + suffix), self.out / ("zx." + suffix))

    def run(self, *args):
        return subprocess.check_output([self.go, *args], cwd=self.source, text=True)

    def module(self, name):
        # Go forbids overlays in GOMODCACHE. Resolve the version and checksum
        # with the core's own module files, then replace only our private copy.
        mod = json.loads(self.run("mod", "download", self.mod, "-json", name))
        if mod.get("Path") != name or "Dir" not in mod or "Sum" not in mod:
            raise SystemExit("Cannot resolve pinned Go module " + name)
        target = self.out / ("mod-" + name.rsplit("/", 1)[-1])
        if target.exists():
            shutil.rmtree(target)
        shutil.copytree(mod["Dir"], target)
        for root, _, _ in os.walk(target):
            Path(root).chmod(0o755)
        # Keep the workspace prefix out of the Go build info.
        rel = os.path.relpath(target, self.source)
        self.run("mod", "edit", self.mod, "-replace", name + "=./" + rel)
        return target

    def add(self, path):
        if path.exists() or str(path) in self.mapping:
            raise SystemExit("Unexpected kTLS overlay collision at " + str(path))
        self.mapping[str(path)] = str(self.tools / (path.name + ".in"))

    def edit(self, path, *changes):
        text = path.read_text()
        for anchor, replacement in changes:
            if text.count(anchor) != 1:
                raise SystemExit(f"Review ZX279133 kTLS overlay for {path}: {anchor!r}")
            text = text.replace(anchor, replacement)
        replacement = self.out / f"{len(self.mapping)}-{path.name}"
        replacement.write_text(text)
        self.mapping[str(path)] = str(replacement)

    def tls(self, path, *, utls=False, legacy=False):
        self.add(path / "zx_ktls.go")
        self.add(path / "zx_splice.go")
        self.add(path / "zx_ktls_test.go")
        # Retain the exact uTLS ClientHello, including the fingerprint's order.
        if not utls:
            prefer = "hasAESGCMHardwareSupport || (c.quic == nil && zxAvailable())"
            self.edit(path / "handshake_client.go",
                      ("config.cipherSuites(hasAESGCMHardwareSupport)",
                       "config.cipherSuites(" + prefer + ")"),
                      ("if hasAESGCMHardwareSupport {", "if " + prefer + " {"))

        # Install only after Finished. Let the original parser enforce alerts,
        # interleaving, retry limits and post-handshake message semantics.
        write = "func (c *Conn) writeRecordLocked(typ recordType, data []byte) (int, error) {"
        tx = "c.setWriteTrafficSecret(cipherSuite, QUICEncryptionLevelInitial, newSecret)"
        extra = "" if legacy else ", keyUpdate.updateRequested"
        rx = ("if err := c.setReadTrafficSecret(cipherSuite, QUICEncryptionLevelInitial, "
              "newSecret" + extra + "); err != nil {\n\t\treturn err\n\t}")
        self.edit(path / "conn.go",
                  ("tmp [16]byte\n}", "tmp [16]byte\n\tzx *zxTLS\n}"),
                  ("// Read header, payload.", """if handshakeComplete && c.zx != nil {
		c.zxTryRX()
		if c.zx.rx {
			return c.zxReadRecord()
		}
	}

	// Read header, payload."""),
                  ("if len(data) > maxPlaintext {", """return c.zxProcessRecord(typ, data, handshakeComplete, expectChangeCipherSpec)
}

func (c *Conn) zxProcessRecord(typ recordType, data []byte, handshakeComplete, expectChangeCipherSpec bool) error {
	// kTLS bounds each record. recvmsg can aggregate multiple application records.
	if len(data) > maxPlaintext && !(typ == recordTypeApplicationData && c.zx != nil && c.zx.rx) {"""),
                  (write, write + """
	if c.zx != nil && c.zx.tx {
		return c.zxWriteRecord(typ, data)
	}"""),
                  (tx, tx + """
		if c.zx != nil && c.zx.tx {
			if err := c.zxSetKey(zxTX, &c.out); err != nil {
				c.out.setErrorLocked(err)
				return c.in.setErrorLocked(err)
			}
		}"""),
                  (rx, rx + """
	if c.zx != nil && c.zx.rx {
		if err := c.zxSetKey(zxRX, &c.in); err != nil {
			return c.in.setErrorLocked(err)
		}
	}"""))

    def save(self):
        self.file.write_text(json.dumps({"Replace": self.mapping}, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", default="go")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    overlay = Overlay(args.go, args.out)
    configure(overlay)
    overlay.save()
