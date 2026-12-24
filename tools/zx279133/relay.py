"""Let the sing copy loop hand off plain TCP streams after protocol headers."""


def configure(overlay):
    overlay.tls(overlay.module("github.com/metacubex/tls"))
    overlay.tls(overlay.module("github.com/metacubex/utls"), utls=True, legacy=True)
    bufio = overlay.module("github.com/metacubex/sing") / "common/bufio"
    overlay.add(bufio / "zx_copy.go")
    hook = "srcSyscallConn, srcIsSyscall := source.(syscall.Conn)"
    overlay.edit(bufio / "copy.go", ("\t\t" + hook, """		if moved, handled, err := zxCopy(source, destination, readCounters, writeCounters); handled {
			return n + moved, err
		}
		""" + hook))

    root = overlay.source
    # Recheck replaceability once the request and response are consumed.
    reader = "func (vc *Conn) ReaderReplaceable() bool {"
    overlay.edit(root / "transport/vless/conn.go", (reader, """func (vc *Conn) ReaderPossiblyReplaceable() bool { return !vc.received }
func (vc *Conn) WriterPossiblyReplaceable() bool { return !vc.sent }

""" + reader))
    for proto, obj, eligible in (
        ("trojan", "t", "t.ssCipher == nil"),
        ("vless", "v", 'v.option.TLS && v.option.Flow == "" && v.encryption == nil'),
    ):
        line = f"return {obj}.streamConnContext(ctx, c, metadata)"
        overlay.edit(root / "adapter/outbound" / (proto + ".go"), (line, f"""if metadata.NetWork == C.TCP && ({obj}.option.Network == "" || {obj}.option.Network == "tcp") &&
		{obj}.realityConfig == nil && {obj}.shadowTLSConfig == nil && {obj}.restlsConfig == nil &&
		{obj}.jlsConfig == nil && {eligible} {{
		if z, ok := c.(interface{{ ZXEnableKTLS(context.Context) error }}); ok {{
			if err := z.ZXEnableKTLS(ctx); err != nil {{
				return nil, err
			}}
		}}
	}}
	{line}"""))
