# ArmanPro VPN

High-speed, zero-leak Windows VPN with Static US IP (`AmneziaWG` over Go native relay) and V2Ray support, powered by `sing-box` + native Go `armanpro-core` (4MB UDP buffers + Windows Filtering Platform DNS/IPv6 leak guard).

## Features
- **Static US IP (Immediate Connect):** Auto-races US nodes and pins your static US exit IP.
- **Native Go Core (`armanpro-core.exe`):** Zero-allocation AmneziaWG obfuscation relay + dynamic WFP DNS & IPv6 guard.
- **Zero-Leak Architecture:** `strict_route`, `hijack-dns`, `DoH 1.1.1.1 / 8.8.8.8`, `AAAA` block, and built-in live leak & speed auditor.
- **ADSL-Optimized MTU:** `1380` WG / `1400` TUN for maximum speed without packet fragmentation.
